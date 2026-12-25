//! 无头集成测试：AI-First `.replay` 失步最小复现夹具导出、Top-N 实体字段差异摘要、
//! Markdown/JSON 确定性诊断报告渲染，以及组件掩码 / `PersistentId` 前缀 / 空间 AABB / 稳定游标分页观测。

use unbound_engine_core::{
    Blake3Hasher, EngineApp, GlobalTransform, Inspectable, LayeredWorldHash, Transform, Vec2, Vec3,
};
use unbound_engine_inspector::{
    ComponentTypeMask, DEFAULT_REPRO_POST_TICKS, DEFAULT_REPRO_PRE_TICKS, DivergenceReport,
    EntityFilterQuery, EntityName, EntityPersistentId, EntityQuery, FilteredWorldSnapshot,
    HeadlessInspector, InspectorComponentRegistry, InspectorError, MinimalReproSlice,
    REPRO_SLICE_SCHEMA_VERSION, ReplayBisector, ReplayCheckpoint, ReproSliceConfig, SnapshotCursor,
    SnapshotFormat, SpatialAabb, compute_top_n_entity_diffs, format_input_window,
    summarize_top_n_entity_diffs,
};

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct TransformProxy {
    position: Vec3,
    #[inspect(min = 0.1, max = 100.0, step = 0.25)]
    scale: f32,
    #[inspect(read_only)]
    id_tag: u64,
    enabled: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct MotorConfig {
    #[inspect(min = 0.0, max = 50.0, step = 0.5)]
    speed: f32,
    direction: Vec2,
    label: String,
}

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct SensorTag {
    persistent_id: String,
    radius: f32,
    active: bool,
}

fn build_extended_registry() -> InspectorComponentRegistry {
    let mut reg = InspectorComponentRegistry::new();
    reg.register::<TransformProxy>();
    reg.register::<MotorConfig>();
    reg.register::<SensorTag>();
    reg
}

fn simulate_multi_subsystem_tick(target_tick: u64, perturb_tick: Option<u64>) -> LayeredWorldHash {
    let mut ecs_acc = 0.0_f32;
    let mut phys_vel = 2.0_f32;
    let mut nav_cost = 10_u64;
    let mut input_sig = 7_u64;
    let mut rng_state = 0xCAFE_BABE_1234_5678_u64;
    let mut anim_phase = 0.0_f32;

    for tick in 0..=target_tick {
        ecs_acc += 0.25;
        phys_vel += 0.05;
        nav_cost = nav_cost.wrapping_add(tick + 3);
        input_sig = input_sig.wrapping_mul(131).wrapping_add(tick ^ 0xA5);
        rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1);
        anim_phase = (anim_phase + 0.025) % 1.0;

        if perturb_tick == Some(tick) {
            // Simultaneous drift across physics, nav, and animation;
            // canonical attribution must select "physics" first.
            phys_vel += 1e-3;
            nav_cost = nav_cost.wrapping_add(999);
            anim_phase = (anim_phase + 0.125) % 1.0;
        }
    }

    let hash_f32 = |tag: &str, v: f32| {
        let mut h = Blake3Hasher::new();
        h.write_str(tag);
        h.write_f32(v);
        h.finalize()
    };
    let hash_u64 = |tag: &str, v: u64| {
        let mut h = Blake3Hasher::new();
        h.write_str(tag);
        h.write_u64(v);
        h.finalize()
    };

    LayeredWorldHash::from_layers(
        hash_f32("ecs", ecs_acc),
        hash_f32("physics", phys_vel),
        hash_u64("nav", nav_cost),
        hash_u64("input", input_sig),
        hash_u64("rng_clock", rng_state),
        hash_f32("animation", anim_phase),
    )
}

#[test]
fn multi_subsystem_bisect_minimal_repro_slice_export_integrity_and_replay_verification() {
    let total_ticks = 200_u64;
    let injected_tick = 120_u64;
    let checkpoints: Vec<ReplayCheckpoint> = (0..total_ticks)
        .map(|tick| ReplayCheckpoint::new(tick, simulate_multi_subsystem_tick(tick, None)))
        .collect();

    let report = ReplayBisector::bisect_against_checkpoints(&checkpoints, |tick| {
        simulate_multi_subsystem_tick(tick, Some(injected_tick))
    })
    .expect("bisect must succeed")
    .expect("must detect multi-subsystem divergence")
    .with_input_window(format_input_window(injected_tick, |tick| {
        format!(
            "steer={:.2},fire={}",
            (tick % 5) as f32 * 0.25,
            tick % 3 == 0
        )
    }));

    assert_eq!(report.first_divergent_tick, injected_tick);
    assert_eq!(report.first_divergent_subsystem, "physics");
    let divergent_names: Vec<&str> = report
        .divergent_layers
        .iter()
        .map(|l| l.layer.as_str())
        .collect();
    assert_eq!(divergent_names, vec!["physics", "nav", "animation"]);

    // Default [T*-60, T*+10] window around T*=120 within [0, 199].
    let window = report.repro_window();
    assert_eq!(window.start_tick, injected_tick - DEFAULT_REPRO_PRE_TICKS);
    assert_eq!(window.end_tick, injected_tick + DEFAULT_REPRO_POST_TICKS);
    assert_eq!(window.frame_count(), 71);

    let config = ReproSliceConfig::new("arena_multi_subsystem_desync")
        .with_seed(2026_1225)
        .with_fixed_dt_micros(16_667);

    let slice = report.export_minimal_repro_slice(
        &config,
        summarize_top_n_entity_diffs(&[], &[], 5),
        |tick| format!("cmd_tick_{tick}"),
        |tick| Some(simulate_multi_subsystem_tick(tick, None)),
        |tick| Some(simulate_multi_subsystem_tick(tick, Some(injected_tick))),
    );

    assert_eq!(slice.metadata.schema_version, REPRO_SLICE_SCHEMA_VERSION);
    assert_eq!(slice.metadata.scenario_id, "arena_multi_subsystem_desync");
    assert_eq!(slice.metadata.seed, 2026_1225);
    assert_eq!(slice.metadata.fixed_dt_micros, 16_667);
    assert_eq!(slice.metadata.slice_start_tick, 60);
    assert_eq!(slice.metadata.slice_end_tick, 130);
    assert_eq!(slice.metadata.first_divergent_tick, 120);
    assert_eq!(slice.metadata.first_divergent_subsystem, "physics");
    assert_eq!(
        slice.metadata.divergent_subsystems,
        vec![
            "physics".to_owned(),
            "nav".to_owned(),
            "animation".to_owned()
        ]
    );
    assert_eq!(slice.frames.len(), 71);
    assert_eq!(slice.frames.first().map(|f| f.tick), Some(60));
    assert_eq!(slice.frames.last().map(|f| f.tick), Some(130));
    assert!(slice.metadata.anchor_checkpoint_hash.is_some());

    // Integrity check must pass on clean slice and fail on tampered slice.
    slice.verify_integrity().expect("clean slice integrity");
    let mut tampered = slice.clone();
    tampered.frames[0].input_summary = "tampered_input".to_owned();
    let tamper_err = tampered
        .verify_integrity()
        .expect_err("tampered slice must fail integrity check");
    assert!(matches!(
        tamper_err,
        InspectorError::BisectValidation { .. }
    ));

    // Replay verification against perturbed simulation must reproduce exact T* and subsystem.
    let reproduced = slice
        .verify_replay(|tick| simulate_multi_subsystem_tick(tick, Some(injected_tick)))
        .expect("verify replay with perturbation");
    assert!(reproduced.reproduced);
    assert!(reproduced.matches_expected_tick);
    assert!(reproduced.matches_expected_subsystem);
    assert_eq!(reproduced.observed_first_divergent_tick, Some(120));
    assert_eq!(
        reproduced.observed_first_divergent_subsystem.as_deref(),
        Some("physics")
    );
    assert!(reproduced.replay_evaluations <= 8);

    // Replay verification against fixed simulation must report zero divergence.
    let fixed = slice
        .verify_replay(|tick| simulate_multi_subsystem_tick(tick, None))
        .expect("verify replay after fix");
    assert!(!fixed.reproduced);
    assert!(!fixed.matches_expected_tick);
    assert!(!fixed.matches_expected_subsystem);
    assert_eq!(fixed.observed_first_divergent_tick, None);
    assert_eq!(fixed.replay_evaluations, 1);

    // Byte-deterministic JSON / RON / Markdown exports and round-trips.
    let json_a = slice.to_json().expect("slice json a");
    let json_b = slice.to_json().expect("slice json b");
    assert_eq!(json_a, json_b);
    let parsed_json = MinimalReproSlice::from_json(&json_a).expect("slice from json");
    assert_eq!(parsed_json, slice);
    parsed_json
        .verify_integrity()
        .expect("round-tripped json integrity");

    let ron_a = slice.to_ron().expect("slice ron a");
    let ron_b = slice.to_ron().expect("slice ron b");
    assert_eq!(ron_a, ron_b);
    let parsed_ron = MinimalReproSlice::from_ron(&ron_a).expect("slice from ron");
    assert_eq!(parsed_ron, slice);

    let md_a = slice.to_markdown();
    let md_b = slice.to_markdown();
    assert_eq!(md_a, md_b);
    assert!(md_a.contains("# Divergence Diagnostic Report"));
    assert!(md_a.contains("## Minimal Repro Slice"));
    assert!(md_a.contains("`arena_multi_subsystem_desync`"));
    assert!(md_a.contains("`[60, 130]` (71 ticks)"));
    assert!(md_a.contains("| `physics` | DIVERGED |"));

    // Boundary clamping tests: T* near start (12) and near end (195).
    let early_report = ReplayBisector::bisect_against_checkpoints(&checkpoints, |tick| {
        simulate_multi_subsystem_tick(tick, Some(12))
    })
    .expect("early bisect")
    .expect("early divergence");
    let early_window = early_report.repro_window();
    assert_eq!(early_window.start_tick, 0);
    assert_eq!(early_window.end_tick, 22);
    assert_eq!(early_window.frame_count(), 23);

    let late_report = ReplayBisector::bisect_against_checkpoints(&checkpoints, |tick| {
        simulate_multi_subsystem_tick(tick, Some(195))
    })
    .expect("late bisect")
    .expect("late divergence");
    let late_window = late_report.repro_window();
    assert_eq!(late_window.start_tick, 135);
    assert_eq!(late_window.end_tick, 199);
    assert_eq!(late_window.frame_count(), 65);
}

#[test]
fn top_n_entity_diff_summary_and_ai_markdown_json_report_determinism() {
    let registry = build_extended_registry();
    let inspector = HeadlessInspector::with_registry(registry);

    let mut expected_app = EngineApp::new();
    let mut actual_app = EngineApp::new();

    // 6 entities with field diffs across TransformProxy and MotorConfig.
    for idx in 0..6_u32 {
        let _ = expected_app.world_mut().spawn((
            EntityName::new(format!("Actor_{idx}")),
            TransformProxy {
                position: Vec3::new(idx as f32, 0.0, 0.0),
                scale: 1.0,
                id_tag: u64::from(idx),
                enabled: true,
            },
            MotorConfig {
                speed: 10.0,
                direction: Vec2::new(1.0, 0.0),
                label: format!("motor_{idx}"),
            },
        ));
        let _ = actual_app.world_mut().spawn((
            EntityName::new(format!("Actor_{idx}")),
            TransformProxy {
                position: Vec3::new(idx as f32 + 0.5, 0.0, 0.0),
                scale: 1.0,
                id_tag: u64::from(idx),
                enabled: true,
            },
            MotorConfig {
                speed: if idx % 2 == 0 { 12.5 } else { 10.0 },
                direction: Vec2::new(1.0, 0.0),
                label: format!("motor_{idx}"),
            },
        ));
    }

    // Extra entity present only in expected world.
    let _ = expected_app.world_mut().spawn((
        EntityName::new("VanishedDrone"),
        TransformProxy {
            position: Vec3::new(9.0, 9.0, 9.0),
            scale: 1.0,
            id_tag: 99,
            enabled: true,
        },
    ));

    let exp_summary = inspector.snapshot_world(&expected_app, &EntityQuery::default());
    let act_summary = inspector.snapshot_world(&actual_app, &EntityQuery::default());

    // 6 position diffs + 3 speed diffs + 1 missing entity diff = 10 total diffs across 7 entities.
    let summary_top7 =
        summarize_top_n_entity_diffs(&exp_summary.entities, &act_summary.entities, 7);
    assert_eq!(summary_top7.total_diff_count, 10);
    assert_eq!(summary_top7.affected_entity_count, 7);
    assert_eq!(summary_top7.top_diffs.len(), 7);
    assert_eq!(
        summary_top7.diff_counts_by_component.get("TransformProxy"),
        Some(&6)
    );
    assert_eq!(
        summary_top7.diff_counts_by_component.get("MotorConfig"),
        Some(&3)
    );
    assert_eq!(
        summary_top7.diff_counts_by_component.get("<entity>"),
        Some(&1)
    );

    // Top-3 truncation must match prefix of Top-7 strictly in deterministic order.
    let top3 = compute_top_n_entity_diffs(&exp_summary.entities, &act_summary.entities, 3);
    assert_eq!(top3.len(), 3);
    assert_eq!(top3, summary_top7.top_diffs[..3]);

    let exp_layered = inspector.compute_layered_world_hash(&expected_app);
    let act_layered = inspector.compute_layered_world_hash(&actual_app);
    let report = DivergenceReport::from_hashes(0, 64, 42, 7, &exp_layered, &act_layered)
        .with_input_window(format_input_window(42, |t| format!("tick_input_{t}")))
        .with_top_n_entity_diffs(summary_top7.top_diffs.clone(), 7);
    assert_eq!(report.top_entity_diffs.len(), 7);

    let report_md_a = report.to_markdown();
    let report_md_b = report.to_markdown();
    assert_eq!(report_md_a, report_md_b);
    assert!(report_md_a.contains("## Top-N Entity Component Field Diffs"));
    assert!(report_md_a.contains("## Input Window (`[T*-5, T*]`)"));
    assert!(report_md_a.contains("`TransformProxy`"));
    assert!(report_md_a.contains("`MotorConfig`"));

    let config = ReproSliceConfig::new("ecs_top_n_diff_fixture").with_padding(5, 2);
    let slice = report.export_minimal_repro_slice(
        &config,
        summary_top7,
        |tick| format!("in_{tick}"),
        |_| Some(exp_layered),
        |_| Some(act_layered),
    );
    let slice_md_a = slice.to_markdown();
    let slice_md_b = slice.to_markdown();
    assert_eq!(slice_md_a, slice_md_b);
    assert!(slice_md_a.contains("Total Diffs: `10` across `7` entity(s) (showing `7`)"));
    assert!(slice_md_a.contains("Diffs By Component:"));
}

#[test]
fn filtered_world_query_component_mask_persistent_id_aabb_and_stable_cursor_pagination() {
    let registry = build_extended_registry();
    let bit_motor = registry
        .component_bit("MotorConfig")
        .expect("MotorConfig bit");
    let bit_sensor = registry.component_bit("SensorTag").expect("SensorTag bit");
    let bit_transform = registry
        .component_bit("TransformProxy")
        .expect("TransformProxy bit");
    assert_eq!(
        registry.component_mask(&["MotorConfig", "TransformProxy"]),
        bit_motor | bit_transform
    );

    let inspector = HeadlessInspector::with_registry(registry);
    let mut app = EngineApp::new();

    // Group A (5 entities): EntityPersistentId("unit:alpha_*"), TransformProxy + MotorConfig,
    // inside AABB [0..10, 0..10, 0..10] (including exact boundary point [10, 0, 0]).
    for idx in 0..5_u32 {
        let pos = Vec3::new((idx as f32) * 2.5, 1.0, 2.0);
        let _ = app.world_mut().spawn((
            EntityName::new(format!("AlphaUnit_{idx}")),
            EntityPersistentId::new(format!("unit:alpha_{idx:02}")),
            Transform::from_translation(pos),
            TransformProxy {
                position: pos,
                scale: 1.0,
                id_tag: u64::from(idx),
                enabled: true,
            },
            MotorConfig {
                speed: 10.0 + idx as f32,
                direction: Vec2::new(1.0, 0.0),
                label: format!("alpha_{idx}"),
            },
        ));
    }

    // Group B (2 entities): Fallback persistent_id via SensorTag field ("unit:beta_*"),
    // position via GlobalTransform inside AABB, has TransformProxy + MotorConfig + SensorTag.
    for idx in 0..2_u32 {
        let pos = Vec3::new(3.0 + idx as f32, 4.0, 5.0);
        let _ = app.world_mut().spawn((
            EntityName::new(format!("BetaSensor_{idx}")),
            GlobalTransform::from_transform(Transform::from_translation(pos)),
            TransformProxy {
                position: Vec3::new(999.0, 999.0, 999.0),
                scale: 1.0,
                id_tag: 100 + u64::from(idx),
                enabled: true,
            },
            MotorConfig {
                speed: 5.0,
                direction: Vec2::new(0.0, 1.0),
                label: format!("beta_{idx}"),
            },
            SensorTag {
                persistent_id: format!("unit:beta_{idx:02}"),
                radius: 4.0,
                active: true,
            },
        ));
    }

    // Group C (2 entities): Matching prefix and components, but OUTSIDE AABB.
    for idx in 0..2_u32 {
        let pos = Vec3::new(50.0 + idx as f32, 0.0, 0.0);
        let _ = app.world_mut().spawn((
            EntityName::new(format!("FarUnit_{idx}")),
            EntityPersistentId::new(format!("unit:far_{idx:02}")),
            TransformProxy {
                position: pos,
                scale: 1.0,
                id_tag: 200 + u64::from(idx),
                enabled: true,
            },
            MotorConfig {
                speed: 2.0,
                direction: Vec2::new(1.0, 0.0),
                label: "far".to_owned(),
            },
        ));
    }

    // Group D (2 entities): Inside AABB with TransformProxy + MotorConfig, but non-matching prefix.
    for idx in 0..2_u32 {
        let pos = Vec3::new(2.0, 2.0, 2.0);
        let _ = app.world_mut().spawn((
            EntityName::new(format!("Prop_{idx}")),
            EntityPersistentId::new(format!("prop:crate_{idx:02}")),
            TransformProxy {
                position: pos,
                scale: 1.0,
                id_tag: 300 + u64::from(idx),
                enabled: true,
            },
            MotorConfig {
                speed: 0.0,
                direction: Vec2::ZERO,
                label: "crate".to_owned(),
            },
        ));
    }

    // Group E (1 entity): Matching prefix, no spatial position at all (must not match AABB query).
    let _ = app.world_mut().spawn((
        EntityName::new("LogicOnly"),
        EntityPersistentId::new("unit:logic_00"),
        MotorConfig {
            speed: 1.0,
            direction: Vec2::ZERO,
            label: "logic".to_owned(),
        },
    ));

    // 1. Combined query:
    //    - component mask: required TransformProxy & MotorConfig (via bits), excluded SensorTag
    //    - persistent_id prefix: "unit:"
    //    - spatial AABB: inverted min/max to also verify automatic normalization -> [0..10]^3
    let base_query = EntityFilterQuery::new()
        .with_component_mask(
            ComponentTypeMask::new()
                .with_required_bits(bit_transform | bit_motor)
                .with_excluded_bits(bit_sensor),
        )
        .with_persistent_id_prefix("unit:")
        .with_spatial_aabb(SpatialAabb::new([10.0, 10.0, 10.0], [0.0, 0.0, 0.0]));

    let full = inspector
        .query_world(&app, &base_query)
        .expect("full combined query");
    assert_eq!(full.total_entity_count, 12);
    assert_eq!(full.matched_entity_count, 5);
    assert_eq!(full.page_size, 5);
    assert!(!full.has_more);
    assert!(full.next_cursor.is_none());
    let full_bits: Vec<u64> = full
        .entities
        .iter()
        .map(|e| e.snapshot.entity_bits)
        .collect();
    for pair in full_bits.windows(2) {
        assert!(
            pair[0] < pair[1],
            "entities must be strictly sorted by entity_bits"
        );
    }

    // 2. Include SensorTag entities too (without exclusion) to verify dual-channel persistent_id
    //    and GlobalTransform precedence over fallback TransformProxy.position.
    let dual_channel_query = EntityFilterQuery::new()
        .with_required_component("TransformProxy")
        .with_any_component("MotorConfig")
        .with_persistent_id_prefix("unit:")
        .with_spatial_aabb(SpatialAabb::new([0.0, 0.0, 0.0], [10.0, 10.0, 10.0]));
    let dual_full = inspector
        .query_world(&app, &dual_channel_query)
        .expect("dual channel query");
    assert_eq!(dual_full.matched_entity_count, 7);
    assert!(
        dual_full
            .entities
            .iter()
            .any(|e| e.persistent_id.as_deref() == Some("unit:beta_00")
                && e.world_position == Some([3.0, 4.0, 5.0]))
    );

    // 3. Stable cursor pagination with page size 2 across all 7 matched entities (2 + 2 + 2 + 1).
    let mut collected_bits = Vec::new();
    let mut cursor: Option<String> = None;
    let mut page_count = 0_usize;
    loop {
        let mut page_query = dual_channel_query.clone().with_limit(2);
        if let Some(ref token) = cursor {
            page_query = page_query.with_cursor(token.clone());
        }

        // Without stepping simulation, repeated JSON/RON exports must be 100% byte-identical.
        let json_a = inspector
            .export_filtered_world_snapshot(&app, &page_query, SnapshotFormat::Json)
            .expect("page json a");
        let json_b = inspector
            .export_filtered_world_snapshot(&app, &page_query, SnapshotFormat::Json)
            .expect("page json b");
        assert_eq!(json_a, json_b);

        let ron_a = inspector
            .export_filtered_world_snapshot(&app, &page_query, SnapshotFormat::Ron)
            .expect("page ron a");
        let ron_b = inspector
            .export_filtered_world_snapshot(&app, &page_query, SnapshotFormat::Ron)
            .expect("page ron b");
        assert_eq!(ron_a, ron_b);

        let page = FilteredWorldSnapshot::from_json(&json_a).expect("parse page json");
        assert_eq!(
            FilteredWorldSnapshot::from_ron(&ron_a).expect("parse page ron"),
            page
        );
        assert_eq!(page.matched_entity_count, 7);
        assert_eq!(page.query_fingerprint, dual_full.query_fingerprint);
        page_count += 1;

        for rec in &page.entities {
            collected_bits.push(rec.snapshot.entity_bits);
        }

        if page.has_more {
            let next = page
                .next_cursor
                .clone()
                .expect("has_more page must emit next_cursor");
            let decoded = SnapshotCursor::decode(&next).expect("decode valid cursor");
            assert_eq!(decoded.query_fingerprint, page.query_fingerprint);
            cursor = Some(next);
        } else {
            assert!(page.next_cursor.is_none());
            break;
        }
    }

    assert_eq!(page_count, 4);
    let expected_bits: Vec<u64> = dual_full
        .entities
        .iter()
        .map(|e| e.snapshot.entity_bits)
        .collect();
    assert_eq!(collected_bits, expected_bits);

    // 4. Cursor validation: malformed cursor and mismatched query fingerprint must be rejected.
    let bad_cursor_err = inspector
        .query_world(
            &app,
            &dual_channel_query.clone().with_cursor("invalid_token"),
        )
        .expect_err("malformed cursor must fail");
    assert!(matches!(
        bad_cursor_err,
        InspectorError::Serialization {
            format: "cursor",
            ..
        }
    ));

    let first_page = inspector
        .query_world(&app, &dual_channel_query.clone().with_limit(2))
        .expect("first page");
    let first_cursor = first_page.next_cursor.expect("first page cursor");
    let mismatch_err = inspector
        .query_world(&app, &base_query.with_cursor(first_cursor))
        .expect_err("cursor from different query must fail fingerprint check");
    assert!(matches!(
        mismatch_err,
        InspectorError::Serialization {
            format: "cursor",
            ..
        }
    ));

    // 5. Legacy EntityQuery conversion remains 100% consistent with snapshot_world.
    let legacy_query = EntityQuery {
        component: Some("SensorTag".to_owned()),
        entity_bits: None,
        offset: 0,
        limit: Some(10),
    };
    let legacy_summary = inspector.snapshot_world(&app, &legacy_query);
    let upgraded_snapshot = inspector
        .query_world(&app, &EntityFilterQuery::from(legacy_query))
        .expect("converted legacy query");
    assert_eq!(
        legacy_summary.matched_entity_count,
        upgraded_snapshot.matched_entity_count
    );
    assert_eq!(legacy_summary.world_hash, upgraded_snapshot.world_hash);
}

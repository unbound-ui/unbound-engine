use std::collections::BTreeSet;

use unbound_engine_core::{
    AllocSnapshot, Blake3Hasher, DeterministicMockClock, DeterministicRng, EngineApp, Entity,
    FlamegraphQuery, FoldedStackEntry, FrameRingConfig, FrameSpanRingBuffer, MAX_SPAN_DEPTH,
    NoopSpanGuard, PerfBudgetBaseline, SpanCategory, SpikeDetectionConfig, SpikeReason, Stage,
    TelemetryClock, Transform, Vec3, build_flamegraph_report, detect_spike_frames,
    evaluate_report_budgets, export_folded_stacks, format_folded_stacks_text, hash_rng_clock,
};

#[test]
fn profiler_hot_path_is_zero_allocation_after_init() {
    assert_eq!(std::mem::size_of::<NoopSpanGuard>(), 0);

    let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
        max_frames: 8,
        max_spans_per_frame: 32,
        max_total_spans: 256,
        max_interned_names: 64,
    });
    let mut clock = DeterministicMockClock::new(0);

    // Warm static name interner table once before hot-path measurement.
    let _ = ring.intern_name("FixedUpdate");
    let _ = ring.intern_name("physics_fixed_step");
    let _ = ring.intern_name("rapier_step");
    let _ = ring.intern_name("Update");
    let _ = ring.intern_name("ai_tick");

    let allocs = super::measure_thread_allocations(|| {
        for frame_idx in 1..=24u64 {
            let f_start = clock.now_ns();
            ring.begin_frame(frame_idx, frame_idx, f_start);

            let stage_tok = ring.enter_span(
                "FixedUpdate",
                SpanCategory::Stage,
                Some(Stage::FixedUpdate),
                frame_idx,
                clock.now_ns(),
                AllocSnapshot::default(),
            );
            let phys_tok = ring.enter_span(
                "physics_fixed_step",
                SpanCategory::Physics,
                Some(Stage::FixedUpdate),
                frame_idx,
                clock.now_ns(),
                AllocSnapshot::default(),
            );
            clock.advance_us(150);
            let rapier_tok = ring.enter_span(
                "rapier_step",
                SpanCategory::Physics,
                Some(Stage::FixedUpdate),
                frame_idx,
                clock.now_ns(),
                AllocSnapshot::default(),
            );
            clock.advance_us(900);
            if let Some(tok) = rapier_tok {
                ring.exit_span(tok, clock.now_ns(), AllocSnapshot::default());
            }
            clock.advance_us(100);
            if let Some(tok) = phys_tok {
                ring.exit_span(tok, clock.now_ns(), AllocSnapshot::default());
            }
            if let Some(tok) = stage_tok {
                ring.exit_span(tok, clock.now_ns(), AllocSnapshot::default());
            }

            let upd_start = clock.now_ns();
            clock.advance_us(350);
            ring.record_span(
                "ai_tick",
                SpanCategory::System,
                Some(Stage::Update),
                frame_idx,
                upd_start,
                350_000,
                AllocSnapshot::default(),
            );

            clock.advance_us(100);
            ring.end_frame(clock.now_ns(), 1, false);
        }

        ring.clear();
    });

    assert_eq!(
        allocs, 0,
        "FrameSpanRingBuffer hot path must perform zero heap allocations"
    );
}

fn build_determinism_test_app() -> EngineApp {
    let mut app = EngineApp::new();
    app.insert_resource(DeterministicRng::new(0x5EED_0007));

    for i in 0..8u32 {
        app.world_mut()
            .spawn((Transform::from_translation(Vec3::new(i as f32, 0.0, 0.0)),));
    }

    app.add_system(Stage::FixedUpdate, "deterministic_motion", |ctx| {
        let delta_x = ctx
            .resources
            .get_mut::<DeterministicRng>()
            .map_or(0.0, |rng| (rng.next_u64() % 17) as f32 * 0.01);
        for transform in ctx.world.query_mut::<&mut Transform>() {
            transform.translation.x += delta_x + ctx.time.fixed_dt;
        }
    });

    app
}

fn hash_app_state(app: &EngineApp) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    let rng = app
        .resources()
        .get::<DeterministicRng>()
        .expect("DeterministicRng resource");
    hasher.write_bytes(&hash_rng_clock(rng, app.clock()));
    for (entity, transform) in app.world().query::<(Entity, &Transform)>().iter() {
        hasher.write_u64(entity.to_bits().get());
        hasher.write_f32(transform.translation.x);
        hasher.write_f32(transform.translation.y);
        hasher.write_f32(transform.translation.z);
    }
    hasher.finalize()
}

#[test]
fn profiler_side_channel_preserves_bit_identical_simulation_determinism() {
    let mut bare_app = build_determinism_test_app();
    let mut profiled_app = build_determinism_test_app();

    assert_eq!(bare_app.schedule_hash(), profiled_app.schedule_hash());

    let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
        max_frames: 64,
        max_spans_per_frame: 32,
        max_total_spans: 1_024,
        max_interned_names: 64,
    });
    let mut clock = DeterministicMockClock::new(0);

    for _ in 0..60 {
        let bare_report = bare_app.step_frame(1.0 / 60.0);

        let frame_start = clock.now_ns();
        let next_frame = profiled_app.frame_count() + 1;
        ring.begin_frame(next_frame, profiled_app.tick(), frame_start);

        let stage_tok = ring.enter_span(
            "FixedUpdate",
            SpanCategory::Stage,
            Some(Stage::FixedUpdate),
            profiled_app.tick(),
            clock.now_ns(),
            AllocSnapshot::default(),
        );
        let prof_report = profiled_app.step_frame(1.0 / 60.0);
        clock.advance_us(1_200);
        ring.record_span(
            "deterministic_motion",
            SpanCategory::System,
            Some(Stage::FixedUpdate),
            prof_report.tick,
            frame_start,
            1_200_000,
            AllocSnapshot::default(),
        );
        if let Some(tok) = stage_tok {
            ring.exit_span(tok, clock.now_ns(), AllocSnapshot::default());
        }
        clock.advance_us(200);
        ring.end_frame(clock.now_ns(), prof_report.fixed_steps, false);

        assert_eq!(bare_report, prof_report);
    }

    assert_eq!(bare_app.schedule_hash(), profiled_app.schedule_hash());
    assert_eq!(hash_app_state(&bare_app), hash_app_state(&profiled_app));

    let report = build_flamegraph_report(
        &ring,
        &FlamegraphQuery {
            last_n_frames: Some(60),
            ..FlamegraphQuery::default()
        },
    );
    assert_eq!(report.captured_frames, 60);
    assert_eq!(report.frame_index_range, Some((1, 60)));
    assert_eq!(report.hotspots[0].name, "deterministic_motion");
    assert_eq!(report.hotspots[0].call_count, 60);
}

#[test]
fn flamegraph_folded_stacks_hotspots_and_stage_filtering_are_deterministic() {
    let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
        max_frames: 16,
        max_spans_per_frame: 64,
        max_total_spans: 512,
        max_interned_names: 64,
    });

    for frame_idx in 1..=4u64 {
        let base = frame_idx * 20_000_000;
        ring.begin_frame(frame_idx, frame_idx * 10, base);

        let fixed_tok = ring
            .enter_span(
                "FixedUpdate",
                SpanCategory::Stage,
                Some(Stage::FixedUpdate),
                frame_idx * 10,
                base,
                AllocSnapshot::default(),
            )
            .expect("FixedUpdate stage");

        let phys_tok = ring
            .enter_span(
                "physics_fixed_step",
                SpanCategory::Physics,
                Some(Stage::FixedUpdate),
                frame_idx * 10,
                base,
                AllocSnapshot::new(0, 0),
            )
            .expect("physics_fixed_step");

        ring.record_span(
            "rapier_step",
            SpanCategory::Physics,
            Some(Stage::FixedUpdate),
            frame_idx * 10,
            base + 100_000,
            2_000_000,
            AllocSnapshot::new(1, 64),
        );
        ring.exit_span(phys_tok, base + 3_000_000, AllocSnapshot::new(2, 192));

        // Intentionally tie with another span in Update to verify lexicographical tie-break.
        ring.record_span(
            "anim_fixed_step",
            SpanCategory::Animation,
            Some(Stage::FixedUpdate),
            frame_idx * 10,
            base + 3_000_000,
            1_000_000,
            AllocSnapshot::default(),
        );
        ring.exit_span(fixed_tok, base + 4_000_000, AllocSnapshot::default());

        let update_tok = ring
            .enter_span(
                "Update",
                SpanCategory::Stage,
                Some(Stage::Update),
                frame_idx * 10,
                base + 4_000_000,
                AllocSnapshot::default(),
            )
            .expect("Update stage");
        ring.record_span(
            "beta_ui_layout",
            SpanCategory::System,
            Some(Stage::Update),
            frame_idx * 10,
            base + 4_000_000,
            1_000_000,
            AllocSnapshot::default(),
        );
        ring.exit_span(update_tok, base + 5_000_000, AllocSnapshot::default());

        ring.record_span(
            "render_extract_meshes",
            SpanCategory::RenderExtract,
            Some(Stage::RenderExtract),
            frame_idx * 10,
            base + 5_000_000,
            500_000,
            AllocSnapshot::default(),
        );

        ring.end_frame(base + 6_000_000, 1, false);
    }

    // 1. Full window report
    let full_report = build_flamegraph_report(
        &ring,
        &FlamegraphQuery {
            include_frame_trees: true,
            ..FlamegraphQuery::default()
        },
    );
    assert_eq!(full_report.captured_frames, 4);
    assert_eq!(full_report.frames.len(), 4);
    assert_eq!(
        full_report
            .stage_totals_us
            .get(&Stage::FixedUpdate)
            .map(|p| p.p50_us),
        Some(4_000)
    );
    assert_eq!(
        full_report
            .stage_totals_us
            .get(&Stage::Update)
            .map(|p| p.p50_us),
        Some(1_000)
    );
    assert_eq!(
        full_report
            .stage_totals_us
            .get(&Stage::RenderExtract)
            .map(|p| p.p50_us),
        Some(500)
    );

    // Folded stacks order: 8000 (rapier_step), then 4000 tie broken alphabetically.
    assert_eq!(
        full_report.folded_stacks[0],
        FoldedStackEntry {
            stack: "Frame;FixedUpdate;physics_fixed_step;rapier_step".to_owned(),
            total_us: 8_000,
            samples: 4,
        }
    );
    let tied_4000: Vec<&str> = full_report
        .folded_stacks
        .iter()
        .filter(|e| e.total_us == 4_000)
        .map(|e| e.stack.as_str())
        .collect();
    assert_eq!(
        tied_4000,
        vec![
            "Frame;FixedUpdate;anim_fixed_step",
            "Frame;FixedUpdate;physics_fixed_step",
            "Frame;Update;beta_ui_layout",
        ]
    );

    let folded_text = format_folded_stacks_text(&full_report.folded_stacks);
    assert!(folded_text.starts_with("Frame;FixedUpdate;physics_fixed_step;rapier_step 8000\n"));

    // 2. Depth clamping folds rapier_step (depth 4) into physics_fixed_step (depth 3).
    let clamped_stacks = export_folded_stacks(
        &ring,
        &FlamegraphQuery {
            max_depth: 3,
            ..FlamegraphQuery::default()
        },
    );
    assert_eq!(
        clamped_stacks[0],
        FoldedStackEntry {
            stack: "Frame;FixedUpdate;physics_fixed_step".to_owned(),
            total_us: 12_000,
            samples: 8,
        }
    );

    // 3. Stage filter + frame_range + min_duration_us
    let mut only_update = BTreeSet::new();
    only_update.insert(Stage::Update);
    let filtered = build_flamegraph_report(
        &ring,
        &FlamegraphQuery {
            frame_range: Some((2, 3)),
            stage_filter: Some(only_update),
            min_duration_us: 1_500,
            ..FlamegraphQuery::default()
        },
    );
    assert_eq!(filtered.captured_frames, 2);
    assert_eq!(filtered.frame_index_range, Some((2, 3)));
    assert_eq!(filtered.hotspots.len(), 1);
    assert_eq!(filtered.hotspots[0].name, "beta_ui_layout");
    assert_eq!(filtered.hotspots[0].total_us, 2_000);
}

#[test]
fn spike_frame_detection_and_budget_evaluation_pipeline() {
    let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
        max_frames: 32,
        max_spans_per_frame: 32,
        max_total_spans: 512,
        max_interned_names: 32,
    });

    for idx in 1..=20u64 {
        let base = idx * 30_000_000;
        let (phys_us, frame_us, steps, clamped) = match idx {
            15 => (21_000, 24_000, 3, true),
            18 => (10_500, 12_000, 1, false),
            _ => (3_000, 5_000, 1, false),
        };

        ring.begin_frame(idx, idx * 100, base);
        let stage_tok = ring
            .enter_span(
                "FixedUpdate",
                SpanCategory::Stage,
                Some(Stage::FixedUpdate),
                idx * 100,
                base,
                AllocSnapshot::default(),
            )
            .expect("stage");
        ring.record_span(
            "physics_fixed_step",
            SpanCategory::Physics,
            Some(Stage::FixedUpdate),
            idx * 100,
            base + 100_000,
            phys_us * 1_000,
            AllocSnapshot::default(),
        );
        ring.exit_span(
            stage_tok,
            base + (phys_us + 200) * 1_000,
            AllocSnapshot::default(),
        );
        ring.end_frame(base + frame_us * 1_000, steps, clamped);
    }

    let frames = ring.completed_frames();
    let spikes = detect_spike_frames(&ring, &frames, &SpikeDetectionConfig::default());
    assert_eq!(spikes.len(), 1);
    assert_eq!(spikes[0].frame_index, 15);
    assert_eq!(spikes[0].tick, 1_500);
    assert_eq!(spikes[0].duration_us, 24_000);
    assert_eq!(spikes[0].top_span, "physics_fixed_step");
    assert_eq!(spikes[0].reason, SpikeReason::BudgetAndP95Exceeded);
    assert_eq!(spikes[0].fixed_steps, 3);
    assert!(spikes[0].clamped);

    let report = build_flamegraph_report(
        &ring,
        &FlamegraphQuery {
            last_n_frames: Some(20),
            ..FlamegraphQuery::default()
        },
    );
    let baselines = vec![
        PerfBudgetBaseline::new("frame.total", 12_000, 20_000),
        PerfBudgetBaseline::new("stage.FixedUpdate", 8_000, 15_000),
        PerfBudgetBaseline::new("system.physics_fixed_step", 6_000, 10_000),
    ];
    let evals = evaluate_report_budgets(&report, &baselines);
    assert_eq!(evals.len(), 3);
    assert!(evals[0].verdict.is_pass());
    assert!(evals[1].verdict.is_warn());
    assert!(evals[2].verdict.is_fail());
}

#[test]
fn ring_buffer_overflow_per_frame_cap_and_total_span_eviction() {
    let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
        max_frames: 4,
        max_spans_per_frame: 3,
        max_total_spans: 6,
        max_interned_names: 4,
    });

    // Frame 1: root + 2 spans fit; 3rd span hits max_spans_per_frame = 3.
    ring.begin_frame(1, 1, 0);
    assert!(
        ring.record_span(
            "alpha",
            SpanCategory::System,
            Some(Stage::Update),
            1,
            100,
            1_000,
            AllocSnapshot::default(),
        )
        .is_some()
    );
    assert!(
        ring.record_span(
            "beta",
            SpanCategory::System,
            Some(Stage::Update),
            1,
            2_000,
            1_000,
            AllocSnapshot::default(),
        )
        .is_some()
    );
    assert!(
        ring.record_span(
            "gamma_dropped",
            SpanCategory::System,
            Some(Stage::Update),
            1,
            4_000,
            1_000,
            AllocSnapshot::default(),
        )
        .is_none()
    );
    ring.end_frame(10_000, 1, false);

    // Frame 2 + Frame 3 force total span eviction of Frame 1 (max_total_spans = 6).
    for frame_idx in 2..=3u64 {
        let base = frame_idx * 100_000;
        ring.begin_frame(frame_idx, frame_idx, base);
        ring.record_span(
            "alpha",
            SpanCategory::System,
            Some(Stage::Update),
            frame_idx,
            base + 1_000,
            2_000,
            AllocSnapshot::default(),
        );
        ring.record_span(
            "beta",
            SpanCategory::System,
            Some(Stage::Update),
            frame_idx,
            base + 4_000,
            2_000,
            AllocSnapshot::default(),
        );
        ring.end_frame(base + 10_000, 1, false);
    }

    let diag = ring.diagnostics();
    assert_eq!(diag.dropped_spans, 1);
    assert_eq!(diag.evicted_frames, 1);
    assert_eq!(diag.captured_frames, 2);
    assert_eq!(diag.live_spans, 6);
    assert_eq!(MAX_SPAN_DEPTH, 64);

    let frames = ring.completed_frames();
    assert_eq!(frames[0].frame_index, 2);
    assert_eq!(frames[1].frame_index, 3);
}

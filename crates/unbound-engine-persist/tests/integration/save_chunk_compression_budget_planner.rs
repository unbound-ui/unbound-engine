use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_persist::{
    ChunkCompressionPriority, CompressionBudgetConfig, CompressionBudgetPlannerError,
    CompressionCompletionReceipt, DirtyChunkRequest, SaveChunkCompressionBudgetPlanner,
    SubmitChunkOutcome,
};

#[test]
fn deterministic_dual_run_multi_frame_budget_scheduling_and_receipts() {
    let Ok(cfg) = CompressionBudgetConfig::new(2048, 1000, 3, 2, true, 32) else {
        panic!("valid config expected");
    };
    let Ok(mut planner_a) = SaveChunkCompressionBudgetPlanner::with_config(cfg) else {
        panic!("planner_a creation failed");
    };
    let Ok(mut planner_b) = SaveChunkCompressionBudgetPlanner::with_config(cfg) else {
        panic!("planner_b creation failed");
    };

    let requests = [
        DirtyChunkRequest {
            chunk_id: String::from("world/chunk_0_0"),
            raw_bytes: 1200,
            estimated_cost_us: 400,
            priority: ChunkCompressionPriority::Normal,
            deadline_tick: Some(15),
        },
        DirtyChunkRequest {
            chunk_id: String::from("world/chunk_0_1"),
            raw_bytes: 900,
            estimated_cost_us: 350,
            priority: ChunkCompressionPriority::Critical,
            deadline_tick: Some(10),
        },
        DirtyChunkRequest {
            chunk_id: String::from("world/chunk_1_0"),
            raw_bytes: 800,
            estimated_cost_us: 300,
            priority: ChunkCompressionPriority::High,
            deadline_tick: Some(12),
        },
        DirtyChunkRequest {
            chunk_id: String::from("world/chunk_bg"),
            raw_bytes: 600,
            estimated_cost_us: 250,
            priority: ChunkCompressionPriority::Background,
            deadline_tick: None,
        },
    ];

    for planner in [&mut planner_a, &mut planner_b] {
        for req in &requests {
            assert!(planner.submit_dirty_chunk(req.clone(), 10).is_ok());
        }

        // Frame 10: chunk_0_1 (deadline urgent, 900B/350us) + chunk_1_0 (High, 800B/300us) = 1700B/650us.
        // Remaining 348B cannot fit chunk_0_0 (1200B) or chunk_bg (600B), so both are deferred.
        let batch_10 = planner.plan_frame_batch(10);
        let ids_10: Vec<&str> = batch_10
            .scheduled
            .iter()
            .map(|t| t.chunk_id.as_str())
            .collect();
        assert_eq!(ids_10, vec!["world/chunk_0_1", "world/chunk_1_0"]);
        assert!(batch_10.scheduled[0].deadline_urgent);
        assert_eq!(batch_10.allocated_raw_bytes, 1700);
        assert_eq!(batch_10.allocated_time_us, 650);
        assert_eq!(batch_10.deferred_chunk_ids.len(), 2);

        // Complete frame 10 tasks with exact integer bps verification.
        let Ok(r1) = planner.record_completion(CompressionCompletionReceipt {
            chunk_id: String::from("world/chunk_0_1"),
            compressed_bytes: 450,
            actual_time_us: 310,
            completed_tick: 11,
        }) else {
            panic!("receipt r1 should succeed");
        };
        assert_eq!(r1.compression_ratio_bps, 5000);
        assert_eq!(r1.savings_bps, 5000);

        let Ok(r2) = planner.record_completion(CompressionCompletionReceipt {
            chunk_id: String::from("world/chunk_1_0"),
            compressed_bytes: 200,
            actual_time_us: 240,
            completed_tick: 11,
        }) else {
            panic!("receipt r2 should succeed");
        };
        assert_eq!(r2.compression_ratio_bps, 2500);
        assert_eq!(r2.savings_bps, 7500);

        // Frame 11: chunk_0_0 (1200B) + chunk_bg (600B) = 1800B/650us both fit.
        let batch_11 = planner.plan_frame_batch(11);
        let ids_11: Vec<&str> = batch_11
            .scheduled
            .iter()
            .map(|t| t.chunk_id.as_str())
            .collect();
        assert_eq!(ids_11, vec!["world/chunk_0_0", "world/chunk_bg"]);
        assert_eq!(batch_11.scheduled[0].waited_frames, 1);
        assert_eq!(batch_11.scheduled[1].waited_frames, 1);

        assert!(
            planner
                .record_completion(CompressionCompletionReceipt {
                    chunk_id: String::from("world/chunk_0_0"),
                    compressed_bytes: 600,
                    actual_time_us: 390,
                    completed_tick: 12,
                })
                .is_ok()
        );
        assert!(
            planner
                .record_completion(CompressionCompletionReceipt {
                    chunk_id: String::from("world/chunk_bg"),
                    compressed_bytes: 500,
                    actual_time_us: 210,
                    completed_tick: 12,
                })
                .is_ok()
        );
    }

    assert_eq!(planner_a.state_digest(), planner_b.state_digest());
    let stats = planner_a.stats();
    assert_eq!(stats.pending_count, 0);
    assert_eq!(stats.in_flight_count, 0);
    assert_eq!(stats.total_completed, 4);
    assert_eq!(stats.total_raw_bytes_completed, 3500);
    assert_eq!(stats.total_compressed_bytes_completed, 1750);
    assert_eq!(stats.overall_compression_ratio_bps, 5000);
    assert_eq!(stats.overall_savings_bps, 5000);
    assert_eq!(stats.total_deferrals, 2);
}

#[test]
fn starvation_protection_coalescing_requeue_and_oversized_single_chunk_progress() {
    let Ok(cfg) = CompressionBudgetConfig::new(1000, 500, 1, 2, true, 4) else {
        panic!("valid config expected");
    };
    let Ok(mut planner) = SaveChunkCompressionBudgetPlanner::with_config(cfg) else {
        panic!("planner creation failed");
    };

    assert_eq!(
        planner.submit_dirty_chunk(
            DirtyChunkRequest {
                chunk_id: String::from("slow_bg"),
                raw_bytes: 800,
                estimated_cost_us: 200,
                priority: ChunkCompressionPriority::Background,
                deadline_tick: None,
            },
            1
        ),
        Ok(SubmitChunkOutcome::Enqueued { submit_seq: 1 })
    );

    // Coalesce dirty write on pending chunk preserves submit_seq and upgrades size.
    assert_eq!(
        planner.submit_dirty_chunk(
            DirtyChunkRequest {
                chunk_id: String::from("slow_bg"),
                raw_bytes: 900,
                estimated_cost_us: 250,
                priority: ChunkCompressionPriority::Background,
                deadline_tick: None,
            },
            1
        ),
        Ok(SubmitChunkOutcome::CoalescedPending { submit_seq: 1 })
    );

    // Keep feeding Critical chunks so slow_bg waits 6 frames (boosts Background -> Critical).
    for tick in 1_u64..=6 {
        assert!(
            planner
                .submit_dirty_chunk(
                    DirtyChunkRequest {
                        chunk_id: format!("crit_{tick}"),
                        raw_bytes: 900,
                        estimated_cost_us: 300,
                        priority: ChunkCompressionPriority::Critical,
                        deadline_tick: None,
                    },
                    tick
                )
                .is_ok()
        );
        let batch = planner.plan_frame_batch(tick);
        assert_eq!(batch.scheduled[0].chunk_id, format!("crit_{tick}"));
        assert!(
            planner
                .record_completion(CompressionCompletionReceipt {
                    chunk_id: format!("crit_{tick}"),
                    compressed_bytes: 450,
                    actual_time_us: 280,
                    completed_tick: tick,
                })
                .is_ok()
        );
    }

    // Now submit another Critical chunk; slow_bg has wait_frames=6 (boosted to Critical) and wins.
    assert!(
        planner
            .submit_dirty_chunk(
                DirtyChunkRequest {
                    chunk_id: String::from("crit_7"),
                    raw_bytes: 900,
                    estimated_cost_us: 300,
                    priority: ChunkCompressionPriority::Critical,
                    deadline_tick: None,
                },
                7
            )
            .is_ok()
    );
    let batch_7 = planner.plan_frame_batch(7);
    assert_eq!(batch_7.scheduled[0].chunk_id, "slow_bg");
    assert!(batch_7.scheduled[0].starvation_boosted);
    assert_eq!(
        batch_7.scheduled[0].effective_priority,
        ChunkCompressionPriority::Critical
    );

    // Reject duplicate submission while in flight, then requeue cleanly.
    assert_eq!(
        planner.submit_dirty_chunk(
            DirtyChunkRequest {
                chunk_id: String::from("slow_bg"),
                raw_bytes: 900,
                estimated_cost_us: 250,
                priority: ChunkCompressionPriority::Critical,
                deadline_tick: None,
            },
            7
        ),
        Err(CompressionBudgetPlannerError::ChunkAlreadyInFlight {
            chunk_id: String::from("slow_bg"),
        })
    );
    assert!(planner.requeue_in_flight_chunk("slow_bg", 8).is_ok());
    assert!(planner.cancel_pending_chunk("slow_bg").is_ok());

    // Drain crit_7 and verify oversized single chunk makes forward progress when batch is empty.
    let batch_8 = planner.plan_frame_batch(8);
    assert_eq!(batch_8.scheduled[0].chunk_id, "crit_7");
    assert!(
        planner
            .record_completion(CompressionCompletionReceipt {
                chunk_id: String::from("crit_7"),
                compressed_bytes: 300,
                actual_time_us: 200,
                completed_tick: 8,
            })
            .is_ok()
    );

    assert!(
        planner
            .submit_dirty_chunk(
                DirtyChunkRequest {
                    chunk_id: String::from("mega_chunk"),
                    raw_bytes: 4096,
                    estimated_cost_us: 1500,
                    priority: ChunkCompressionPriority::Normal,
                    deadline_tick: None,
                },
                9
            )
            .is_ok()
    );
    let batch_9 = planner.plan_frame_batch(9);
    assert_eq!(batch_9.scheduled.len(), 1);
    assert_eq!(batch_9.scheduled[0].chunk_id, "mega_chunk");
    assert!(batch_9.scheduled[0].oversized_override);
    assert_eq!(batch_9.remaining_byte_budget, 0);
    assert_eq!(batch_9.remaining_time_budget_us, 0);

    // History cap is bounded to 4 entries.
    assert_eq!(planner.receipt_history().len(), 4);
}

#[test]
fn pie_snapshot_rollback_covers_normal_and_panic_paths() {
    let Ok(cfg) = CompressionBudgetConfig::new(2048, 1000, 4, 2, true, 16) else {
        panic!("valid config expected");
    };
    let Ok(mut planner) = SaveChunkCompressionBudgetPlanner::with_config(cfg) else {
        panic!("planner creation failed");
    };

    assert!(
        planner
            .submit_dirty_chunk(
                DirtyChunkRequest {
                    chunk_id: String::from("editor/baseline_chunk"),
                    raw_bytes: 1024,
                    estimated_cost_us: 300,
                    priority: ChunkCompressionPriority::High,
                    deadline_tick: Some(100),
                },
                10
            )
            .is_ok()
    );

    let baseline_digest = planner.state_digest();
    assert_eq!(PieParticipant::state_hash(&planner), baseline_digest);

    // Normal PIE session: capture -> mutate -> restore.
    planner.capture_pie_snapshot();
    let batch = planner.plan_frame_batch(11);
    assert_eq!(batch.scheduled.len(), 1);
    assert!(
        planner
            .record_completion(CompressionCompletionReceipt {
                chunk_id: String::from("editor/baseline_chunk"),
                compressed_bytes: 256,
                actual_time_us: 180,
                completed_tick: 12,
            })
            .is_ok()
    );
    assert_ne!(planner.state_digest(), baseline_digest);

    planner.restore_pie_snapshot();
    assert_eq!(planner.state_digest(), baseline_digest);
    assert_eq!(planner.stats().pending_count, 1);
    assert_eq!(planner.stats().total_completed, 0);

    // Panic path PIE session: capture -> mutate + panic -> unwind -> restore.
    planner.capture_pie_snapshot();
    let unwind_result = catch_unwind(AssertUnwindSafe(|| {
        let _ = planner.submit_dirty_chunk(
            DirtyChunkRequest {
                chunk_id: String::from("pie/temp_chunk"),
                raw_bytes: 512,
                estimated_cost_us: 150,
                priority: ChunkCompressionPriority::Critical,
                deadline_tick: Some(15),
            },
            13,
        );
        let _ = planner.plan_frame_batch(13);
        panic!("simulated PIE session panic");
    }));
    assert!(unwind_result.is_err());
    assert_ne!(planner.state_digest(), baseline_digest);

    planner.restore_pie_snapshot();
    assert_eq!(planner.state_digest(), baseline_digest);
    assert_eq!(planner.stats().pending_count, 1);
    assert!(
        planner
            .pending_chunks()
            .contains_key("editor/baseline_chunk")
    );
    assert!(!planner.pending_chunks().contains_key("pie/temp_chunk"));

    // Explicit PIE reset clears runtime state while keeping config.
    planner.reset_pie_state();
    assert_eq!(planner.stats().pending_count, 0);
    assert_eq!(planner.stats().in_flight_count, 0);
    assert_eq!(planner.config(), cfg);
}

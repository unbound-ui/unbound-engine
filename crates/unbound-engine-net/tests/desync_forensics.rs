use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, HashLayer, LayeredWorldHash};
use unbound_engine_net::{
    DesyncForensicsConfig, DesyncForensicsEngine, DesyncForensicsReport, ForensicsStatus,
    FrameChecksumRecord, PlayerHandle, analyze_tick_sequences,
};

fn tagged_hash(label: &str, tick: u64, salt: u64) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(label);
    hasher.write_u64(tick);
    hasher.write_u64(salt);
    hasher.finalize()
}

fn make_layered(tick: u64, salt: u64) -> LayeredWorldHash {
    LayeredWorldHash::from_layers(
        tagged_hash("ecs", tick, salt),
        tagged_hash("physics", tick, salt),
        tagged_hash("nav", tick, salt),
        tagged_hash("input", tick, salt),
        tagged_hash("rng_clock", tick, salt),
        tagged_hash("animation", tick, salt),
    )
}

#[test]
fn consistent_sequences_produce_zero_false_positives() {
    let mut engine = DesyncForensicsEngine::with_default_config(PlayerHandle(0));
    let remote = PlayerHandle(1);

    for tick in 0..64_u64 {
        let layered = make_layered(tick, 0);
        let record = FrameChecksumRecord::from_layered(tick, layered)
            .with_subsystem("ai_crowd", tagged_hash("ai_crowd", tick, 0))
            .with_context("active_entities", format!("{}", 200 + tick));

        let local_alerts = engine.record_local_frame(record.clone()).unwrap();
        assert!(local_alerts.is_empty());

        let remote_alert = engine.record_remote_frame(remote, record).unwrap();
        assert!(remote_alert.is_none());
    }

    let report = engine.build_report(remote);
    assert_eq!(report.status, ForensicsStatus::Consistent);
    assert!(report.is_consistent());
    assert!(!report.is_diverged());
    assert_eq!(report.compared_tick_count, 64);
    assert_eq!(report.consistent_tick_count, 64);
    assert_eq!(report.divergent_tick_count, 0);
    assert_eq!(report.first_divergent_tick, None);
    assert_eq!(report.last_consistent_tick, Some(63));
    assert!(report.divergent_subsystems.is_empty());
    assert!(report.context_diffs.is_empty());
    assert!(report.layered_diagnostic.is_none());
    assert!(report.verify_digest());
}

#[test]
fn single_and_multi_subsystem_divergence_pinpoints_exact_boundary() {
    let mut engine = DesyncForensicsEngine::with_default_config(PlayerHandle(0));
    let peer_single = PlayerHandle(1);
    let peer_multi = PlayerHandle(2);

    for tick in 10..=30_u64 {
        let base_layered = make_layered(tick, 0);
        let local_rec = FrameChecksumRecord::from_layered(tick, base_layered)
            .with_subsystem("combat", tagged_hash("combat", tick, 0))
            .with_context("rng_cursor", format!("{}", tick * 7))
            .with_context("wave_id", "3");
        engine.record_local_frame(local_rec).unwrap();

        // peer_single diverges solely in `physics` starting at tick 22.
        let mut single_layered = base_layered;
        if tick >= 22 {
            single_layered.set_layer(HashLayer::Physics, tagged_hash("physics", tick, 99));
        }
        let single_rec = FrameChecksumRecord::from_layered(tick, single_layered)
            .with_subsystem("combat", tagged_hash("combat", tick, 0))
            .with_context("rng_cursor", format!("{}", tick * 7))
            .with_context("wave_id", "3");
        let single_alert = engine.record_remote_frame(peer_single, single_rec).unwrap();
        if tick < 22 {
            assert!(single_alert.is_none());
        } else {
            let alert = single_alert.expect("expected single-subsystem desync alert");
            assert_eq!(alert.first_divergent_tick, 22);
            assert_eq!(alert.last_consistent_tick, Some(21));
            assert_eq!(alert.divergent_subsystems, vec!["physics".to_string()]);
        }

        // peer_multi diverges in `combat`, `nav`, and `rng_clock` plus context starting at tick 17.
        let mut multi_layered = base_layered;
        if tick >= 17 {
            multi_layered.set_layer(HashLayer::Nav, tagged_hash("nav", tick, 42));
            multi_layered.set_layer(HashLayer::RngClock, tagged_hash("rng_clock", tick, 42));
        }
        let multi_rec = FrameChecksumRecord::from_layered(tick, multi_layered)
            .with_subsystem(
                "combat",
                tagged_hash("combat", tick, if tick >= 17 { 42 } else { 0 }),
            )
            .with_context(
                "rng_cursor",
                format!("{}", if tick >= 17 { tick * 7 + 1 } else { tick * 7 }),
            )
            .with_context("wave_id", "3");
        engine.record_remote_frame(peer_multi, multi_rec).unwrap();
    }

    let report_single = engine.build_report(peer_single);
    assert_eq!(report_single.status, ForensicsStatus::Diverged);
    assert_eq!(report_single.last_consistent_tick, Some(21));
    assert_eq!(report_single.first_divergent_tick, Some(22));
    assert_eq!(report_single.divergent_subsystems.len(), 1);
    assert_eq!(report_single.divergent_subsystems[0].subsystem, "physics");
    assert!(report_single.context_diffs.is_empty());
    let single_diag = report_single
        .layered_diagnostic
        .as_ref()
        .expect("layered diagnostic should be populated");
    assert_eq!(single_diag.first_divergent, Some(HashLayer::Physics));

    let report_multi = engine.build_report(peer_multi);
    assert_eq!(report_multi.status, ForensicsStatus::Diverged);
    assert_eq!(report_multi.last_consistent_tick, Some(16));
    assert_eq!(report_multi.first_divergent_tick, Some(17));
    let sub_names: Vec<&str> = report_multi
        .divergent_subsystems
        .iter()
        .map(|d| d.subsystem.as_str())
        .collect();
    assert_eq!(sub_names, vec!["combat", "nav", "rng_clock"]);
    assert_eq!(report_multi.context_diffs.len(), 1);
    assert_eq!(report_multi.context_diffs[0].field, "rng_cursor");
    assert_eq!(
        report_multi.context_diffs[0].local_value.as_deref(),
        Some("119")
    );
    assert_eq!(
        report_multi.context_diffs[0].remote_value.as_deref(),
        Some("120")
    );
    assert!(report_multi.verify_digest());
}

#[test]
fn out_of_order_and_delayed_remote_backfill_updates_first_divergent_tick() {
    let mut engine = DesyncForensicsEngine::with_default_config(PlayerHandle(0));
    let remote = PlayerHandle(1);

    // Local records ticks 0..=12 in order.
    for tick in 0..=12_u64 {
        let local_rec = FrameChecksumRecord::from_layered(tick, make_layered(tick, 0))
            .with_context("tick_phase", "sim");
        engine.record_local_frame(local_rec).unwrap();
    }

    // Remote arrives out-of-order: first tick 10 (diverged), then tick 8 (diverged),
    // then tick 4 (consistent), then tick 5 (diverged -> new earliest!), then tick 12 (remote ahead).
    let make_remote = |tick: u64, diverged: bool| {
        let mut lwh = make_layered(tick, 0);
        if diverged {
            lwh.set_layer(HashLayer::Ecs, tagged_hash("ecs", tick, 777));
        }
        FrameChecksumRecord::from_layered(tick, lwh)
            .with_context("tick_phase", if diverged { "rollback" } else { "sim" })
    };

    let alert_10 = engine
        .record_remote_frame(remote, make_remote(10, true))
        .unwrap()
        .expect("tick 10 should alert");
    assert_eq!(alert_10.first_divergent_tick, 10);
    assert_eq!(alert_10.last_consistent_tick, None);

    let alert_8 = engine
        .record_remote_frame(remote, make_remote(8, true))
        .unwrap()
        .expect("tick 8 backfill should move earliest divergent tick earlier");
    assert_eq!(alert_8.first_divergent_tick, 8);
    assert_eq!(alert_8.last_consistent_tick, None);

    let alert_4 = engine
        .record_remote_frame(remote, make_remote(4, false))
        .unwrap();
    assert!(alert_4.is_none());

    let alert_5 = engine
        .record_remote_frame(remote, make_remote(5, true))
        .unwrap()
        .expect("tick 5 delayed backfill should pinpoint exact boundary after tick 4");
    assert_eq!(alert_5.first_divergent_tick, 5);
    assert_eq!(alert_5.last_consistent_tick, Some(4));

    // Also verify remote-before-local arrival triggers alert when local later arrives.
    assert!(
        engine
            .record_remote_frame(remote, make_remote(15, true))
            .unwrap()
            .is_none()
    );
    let local_15_alerts = engine
        .record_local_frame(FrameChecksumRecord::from_layered(15, make_layered(15, 0)))
        .unwrap();
    assert_eq!(local_15_alerts.len(), 1);
    assert_eq!(local_15_alerts[0].tick, 15);
    assert_eq!(local_15_alerts[0].first_divergent_tick, 5);
    assert_eq!(local_15_alerts[0].last_consistent_tick, Some(4));

    let report = engine.build_report(remote);
    assert_eq!(report.first_divergent_tick, Some(5));
    assert_eq!(report.last_consistent_tick, Some(4));
    assert_eq!(report.compared_tick_count, 5);
    assert_eq!(report.consistent_tick_count, 1);
    assert_eq!(report.divergent_tick_count, 4);
    assert!(report.verify_digest());
}

#[test]
fn rolling_window_eviction_and_truncation_bound_memory_and_flag_predating_desync() {
    let config = DesyncForensicsConfig {
        window_capacity: 8,
        ..DesyncForensicsConfig::default()
    };
    let mut engine = DesyncForensicsEngine::new(PlayerHandle(0), config).unwrap();
    let remote = PlayerHandle(1);

    // Feed 20 ticks; divergence starts at tick 3 (which will be evicted once window holds 12..=19).
    for tick in 0..20_u64 {
        let local_lwh = make_layered(tick, 0);
        let mut remote_lwh = local_lwh;
        if tick >= 3 {
            remote_lwh.set_layer(HashLayer::Input, tagged_hash("input", tick, 55));
        }
        engine
            .record_local_frame(FrameChecksumRecord::from_layered(tick, local_lwh))
            .unwrap();
        engine
            .record_remote_frame(remote, FrameChecksumRecord::from_layered(tick, remote_lwh))
            .unwrap();
    }

    // Stale out-of-order arrival behind the evicted horizon must be dropped without growing window.
    let stale_alert = engine
        .record_remote_frame(
            remote,
            FrameChecksumRecord::from_layered(2, make_layered(2, 999)),
        )
        .unwrap();
    assert!(stale_alert.is_none());

    let stats = engine.window_stats(remote);
    assert_eq!(stats.local_retained_ticks, 8);
    assert_eq!(stats.remote_retained_ticks, 8);
    assert_eq!(stats.local_evicted_ticks, 12);
    assert_eq!(stats.remote_evicted_ticks, 12);
    assert_eq!(stats.dropped_stale_samples, 1);
    assert_eq!(stats.oldest_local_tick, Some(12));
    assert_eq!(stats.latest_local_tick, Some(19));

    let report = engine.build_report(remote);
    assert_eq!(report.status, ForensicsStatus::Diverged);
    assert!(report.window_truncated);
    assert!(report.divergence_may_predate_window);
    assert_eq!(report.evicted_tick_count, 12);
    assert_eq!(report.oldest_retained_tick, Some(12));
    assert_eq!(report.latest_retained_tick, Some(19));
    assert_eq!(report.first_divergent_tick, Some(12));
    assert_eq!(report.last_consistent_tick, None);
    assert!(report.verify_digest());

    // Explicit pruning trims older retained ticks cleanly.
    let pruned = engine.prune_before_tick(16);
    assert_eq!(pruned, 8); // 4 local + 4 remote
    let stats_after_prune = engine.window_stats(remote);
    assert_eq!(stats_after_prune.local_retained_ticks, 4);
    assert_eq!(stats_after_prune.oldest_local_tick, Some(16));
}

#[test]
fn dual_run_reports_are_byte_identical_and_reset_leaves_zero_residue() {
    let run_scenario = |engine: &mut DesyncForensicsEngine| -> (DesyncForensicsReport, Vec<u8>) {
        let remote = PlayerHandle(3);
        for tick in 100..120_u64 {
            let mut local_subs = BTreeMap::new();
            local_subs.insert("ecs".to_string(), tagged_hash("ecs", tick, 0));
            local_subs.insert("physics".to_string(), tagged_hash("physics", tick, 0));
            local_subs.insert("projectiles".to_string(), tagged_hash("proj", tick, 0));

            let mut remote_subs = local_subs.clone();
            if tick >= 112 {
                remote_subs.insert("projectiles".to_string(), tagged_hash("proj", tick, 1));
            }

            let local_rec = FrameChecksumRecord::from_subsystems(tick, local_subs)
                .with_context("seed", "0xCAFE")
                .with_context("proj_count", format!("{}", tick - 90));
            let remote_rec = FrameChecksumRecord::from_subsystems(tick, remote_subs)
                .with_context("seed", "0xCAFE")
                .with_context(
                    "proj_count",
                    format!("{}", if tick >= 112 { tick - 89 } else { tick - 90 }),
                );

            engine.record_local_frame(local_rec).unwrap();
            engine.record_remote_frame(remote, remote_rec).unwrap();
        }
        let report = engine.build_report(remote);
        let bytes = report.to_deterministic_bytes();
        (report, bytes)
    };

    let mut engine_a = DesyncForensicsEngine::with_default_config(PlayerHandle(0));
    let fresh_state_hash = engine_a.state_hash();

    let (report_a, bytes_a) = run_scenario(&mut engine_a);
    let active_state_hash = engine_a.state_hash();
    assert_ne!(active_state_hash, fresh_state_hash);

    // Reset must restore bit-identical initial engine state with zero residue.
    engine_a.reset();
    assert_eq!(engine_a.state_hash(), fresh_state_hash);
    assert!(engine_a.tracked_peers().is_empty());
    let empty_report = engine_a.build_report(PlayerHandle(3));
    assert_eq!(empty_report.status, ForensicsStatus::InsufficientData);
    assert_eq!(empty_report.compared_tick_count, 0);

    // Second run on reset engine AND independent fresh engine must be byte-for-byte identical.
    let (report_a_rerun, bytes_a_rerun) = run_scenario(&mut engine_a);
    let mut engine_b = DesyncForensicsEngine::with_default_config(PlayerHandle(0));
    let (report_b, bytes_b) = run_scenario(&mut engine_b);

    assert_eq!(report_a, report_a_rerun);
    assert_eq!(report_a, report_b);
    assert_eq!(bytes_a, bytes_a_rerun);
    assert_eq!(bytes_a, bytes_b);
    assert_eq!(report_a.report_digest, report_b.report_digest);
    assert_eq!(report_a.format_summary(), report_b.format_summary());

    let decoded = DesyncForensicsReport::from_deterministic_bytes(&bytes_a).unwrap();
    assert_eq!(decoded, report_a);

    // Standalone stateless analyzer produces identical digest for the same tick maps.
    let mut local_map = BTreeMap::new();
    let mut remote_map = BTreeMap::new();
    for tick in 100..120_u64 {
        let mut local_subs = BTreeMap::new();
        local_subs.insert("ecs".to_string(), tagged_hash("ecs", tick, 0));
        local_subs.insert("physics".to_string(), tagged_hash("physics", tick, 0));
        local_subs.insert("projectiles".to_string(), tagged_hash("proj", tick, 0));
        let mut remote_subs = local_subs.clone();
        if tick >= 112 {
            remote_subs.insert("projectiles".to_string(), tagged_hash("proj", tick, 1));
        }
        local_map.insert(
            tick,
            FrameChecksumRecord::from_subsystems(tick, local_subs)
                .with_context("seed", "0xCAFE")
                .with_context("proj_count", format!("{}", tick - 90)),
        );
        remote_map.insert(
            tick,
            FrameChecksumRecord::from_subsystems(tick, remote_subs)
                .with_context("seed", "0xCAFE")
                .with_context(
                    "proj_count",
                    format!("{}", if tick >= 112 { tick - 89 } else { tick - 90 }),
                ),
        );
    }
    let standalone = analyze_tick_sequences(
        PlayerHandle(0),
        PlayerHandle(3),
        &local_map,
        &remote_map,
        engine_b.config().window_capacity,
        0,
    );
    assert_eq!(standalone, report_a);
    assert_eq!(standalone.to_deterministic_bytes(), bytes_a);
}

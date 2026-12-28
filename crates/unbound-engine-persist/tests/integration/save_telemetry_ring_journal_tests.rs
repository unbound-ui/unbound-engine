use unbound_engine_core::pie::PieParticipant;
use unbound_engine_persist::{
    SAVE_TELEMETRY_RING_JOURNAL_STATE_DOMAIN, SaveOpKind, SaveOpSummary, SaveTelemetryRecord,
    SaveTelemetryRingJournal, TelemetryJournalError,
};

#[test]
fn telemetry_journal_rejects_zero_capacity() {
    assert_eq!(
        SaveTelemetryRingJournal::new(0).err(),
        Some(TelemetryJournalError::ZeroCapacity)
    );
}

#[test]
fn telemetry_journal_ring_overwrite_and_recent_records_order() {
    let Ok(mut journal) = SaveTelemetryRingJournal::new(4) else {
        panic!("expected valid journal");
    };

    let mut seqs = Vec::new();
    for i in 0_u32..7 {
        let seq = journal.record(
            i,
            SaveOpKind::Write,
            u64::from(i + 1) * 100,
            u64::from(i + 1) * 512,
            i % 2 == 0,
        );
        seqs.push(seq);
    }

    assert_eq!(seqs, vec![0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(journal.len(), 4);

    let all_recent = journal.recent_records(10);
    assert_eq!(
        all_recent,
        vec![
            SaveTelemetryRecord {
                seq: 6,
                slot_id: 6,
                op: SaveOpKind::Write,
                duration_us: 700,
                bytes: 3584,
                succeeded: true,
            },
            SaveTelemetryRecord {
                seq: 5,
                slot_id: 5,
                op: SaveOpKind::Write,
                duration_us: 600,
                bytes: 3072,
                succeeded: false,
            },
            SaveTelemetryRecord {
                seq: 4,
                slot_id: 4,
                op: SaveOpKind::Write,
                duration_us: 500,
                bytes: 2560,
                succeeded: true,
            },
            SaveTelemetryRecord {
                seq: 3,
                slot_id: 3,
                op: SaveOpKind::Write,
                duration_us: 400,
                bytes: 2048,
                succeeded: false,
            },
        ]
    );
    assert_eq!(journal.recent_records(2).len(), 2);
    assert!(journal.recent_records(0).is_empty());
}

#[test]
fn telemetry_journal_summarizes_by_operation_and_handles_empty_and_overflow() {
    let Ok(mut journal) = SaveTelemetryRingJournal::new(128) else {
        panic!("expected valid journal");
    };

    for op in [
        SaveOpKind::Write,
        SaveOpKind::Read,
        SaveOpKind::Migrate,
        SaveOpKind::Verify,
        SaveOpKind::Delete,
    ] {
        assert_eq!(journal.summarize(op), SaveOpSummary::default());
    }

    for i in 1_u64..=100 {
        let succeeded = i > 7;
        let _ = journal.record(10, SaveOpKind::Read, i * 5, 1000, succeeded);
    }
    let _ = journal.record(20, SaveOpKind::Verify, u64::MAX, u64::MAX, false);
    let _ = journal.record(20, SaveOpKind::Verify, u64::MAX - 2, 100, true);

    let read_summary = journal.summarize(SaveOpKind::Read);
    assert_eq!(read_summary.total_ops, 100);
    assert_eq!(read_summary.failed_ops, 7);
    assert_eq!(read_summary.failure_rate_bps, 700);
    assert_eq!(read_summary.total_bytes, 100_000);
    assert_eq!(read_summary.avg_duration_us, 252);
    assert_eq!(read_summary.p95_duration_us, 475);
    assert_eq!(read_summary.max_duration_us, 500);

    let verify_summary = journal.summarize(SaveOpKind::Verify);
    assert_eq!(verify_summary.total_ops, 2);
    assert_eq!(verify_summary.failed_ops, 1);
    assert_eq!(verify_summary.failure_rate_bps, 5000);
    assert_eq!(verify_summary.total_bytes, u64::MAX);
    assert_eq!(verify_summary.avg_duration_us, u64::MAX - 1);
    assert_eq!(verify_summary.p95_duration_us, u64::MAX);
    assert_eq!(verify_summary.max_duration_us, u64::MAX);

    assert_eq!(
        journal.summarize(SaveOpKind::Delete),
        SaveOpSummary::default()
    );
}

#[test]
fn telemetry_journal_dual_run_determinism_and_pie_zero_residue() {
    assert_eq!(
        SAVE_TELEMETRY_RING_JOURNAL_STATE_DOMAIN,
        b"unbound.persist.save_telemetry_ring_journal.v1"
    );

    let Ok(mut journal_a) = SaveTelemetryRingJournal::new(6) else {
        panic!("expected valid journal A");
    };
    let Ok(mut journal_b) = SaveTelemetryRingJournal::new(6) else {
        panic!("expected valid journal B");
    };
    let fresh_hash = journal_a.state_hash();
    assert_eq!(fresh_hash, journal_b.state_hash());

    let ops = [
        (1_u32, SaveOpKind::Write, 120_u64, 4096_u64, true),
        (1, SaveOpKind::Verify, 40, 4096, true),
        (2, SaveOpKind::Read, 80, 2048, false),
        (3, SaveOpKind::Migrate, 950, 8192, true),
        (4, SaveOpKind::Delete, 15, 0, true),
    ];

    for (slot_id, op, duration_us, bytes, succeeded) in ops {
        let seq_a = journal_a.record(slot_id, op, duration_us, bytes, succeeded);
        let seq_b = journal_b.record(slot_id, op, duration_us, bytes, succeeded);
        assert_eq!(seq_a, seq_b);
    }

    let snapshot_hash = journal_a.state_hash();
    assert_eq!(snapshot_hash, journal_b.state_hash());
    assert_ne!(snapshot_hash, fresh_hash);

    journal_a.capture_pie_snapshot();
    let _ = journal_a.record(9, SaveOpKind::Write, 333, 999, false);
    let _ = journal_a.record(10, SaveOpKind::Write, 444, 1111, true);
    assert_ne!(journal_a.state_hash(), snapshot_hash);

    journal_a.reset_pie_state();
    assert!(journal_a.is_empty());
    assert_eq!(journal_a.state_hash(), fresh_hash);

    journal_a.restore_pie_snapshot();
    assert_eq!(journal_a.len(), 5);
    assert_eq!(journal_a.state_hash(), snapshot_hash);
    assert_eq!(journal_a.recent_records(5), journal_b.recent_records(5));

    journal_a.restore_pie_snapshot();
    assert!(journal_a.is_empty());
    assert_eq!(journal_a.state_hash(), fresh_hash);
}

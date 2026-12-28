use unbound_engine_core::pie::PieParticipant;
use unbound_engine_persist::{SaveBranchId, SaveBranchLineageTracker};

#[test]
fn save_branch_lineage_tracker_pie_rollback_and_reset_zero_residue() {
    let fresh = SaveBranchLineageTracker::new();
    let fresh_hash = fresh.state_hash();

    let mut tracker = SaveBranchLineageTracker::new();
    let root = tracker
        .commit_save(SaveBranchId(1), None, [0x11; 32], 512)
        .expect("root commit");
    tracker.capture_pie_snapshot();
    let pre_pie_hash = tracker.state_hash();

    let _transient = tracker
        .commit_save(SaveBranchId(1), Some(root), [0x22; 32], 1024)
        .expect("transient pie commit");
    assert_ne!(tracker.state_hash(), pre_pie_hash);

    tracker.restore_pie_snapshot();
    assert_eq!(tracker.state_hash(), pre_pie_hash);

    tracker.reset_pie_state();
    assert_eq!(tracker.state_hash(), fresh_hash);
}

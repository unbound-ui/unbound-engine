use unbound_engine_assets::{
    ASSET_BUNDLE_DELTA_DIFF_PLANNER_STATE_HASH_DOMAIN, AssetBundleDeltaDiffPlanner,
    AssetBundleEntry, BundleDeltaError, BundleDeltaPlan, DeltaAction, DeltaBatch,
};
use unbound_engine_core::pie::PieParticipant;

fn entry(asset_id: u64, digest_tag: u8, compressed_bytes: u64, priority: u16) -> AssetBundleEntry {
    AssetBundleEntry {
        asset_id,
        content_digest: [digest_tag; 32],
        compressed_bytes,
        priority,
    }
}

#[test]
fn end_to_end_delta_diff_classification_priority_ordering_and_batching() {
    let mut planner = AssetBundleDeltaDiffPlanner::new(1000).expect("valid budget");

    planner
        .set_local_manifest(vec![
            entry(10, 0x10, 250, 10),
            entry(20, 0x20, 400, 10),
            entry(30, 0x30, 350, 10),
            entry(40, 0x40, 150, 10),
        ])
        .expect("set local");

    planner
        .set_target_manifest(vec![
            entry(10, 0x10, 250, 5),
            entry(20, 0x21, 600, 100),
            entry(50, 0x50, 400, 100),
            entry(60, 0x60, 300, 200),
            entry(70, 0x70, 350, 100),
            entry(80, 0x80, 100, 50),
        ])
        .expect("set target");

    assert_eq!(planner.classify_asset(10), Some(DeltaAction::Reuse));
    assert_eq!(
        planner.classify_asset(20),
        Some(DeltaAction::DownloadUpdated)
    );
    assert_eq!(planner.classify_asset(30), Some(DeltaAction::Obsolete));
    assert_eq!(planner.classify_asset(40), Some(DeltaAction::Obsolete));
    assert_eq!(planner.classify_asset(50), Some(DeltaAction::DownloadNew));
    assert_eq!(planner.classify_asset(60), Some(DeltaAction::DownloadNew));
    assert_eq!(planner.classify_asset(999), None);

    let plan = planner.compute_plan();
    assert_eq!(
        plan,
        BundleDeltaPlan {
            to_download: vec![60, 20, 50, 70, 80],
            reused: vec![10],
            obsolete: vec![30, 40],
            total_download_bytes: 1750,
            saved_reuse_bytes: 250,
            batches: vec![
                DeltaBatch {
                    batch_index: 0,
                    asset_ids: vec![60, 20],
                    total_bytes: 900,
                },
                DeltaBatch {
                    batch_index: 1,
                    asset_ids: vec![50, 70, 80],
                    total_bytes: 850,
                },
            ],
        }
    );
}

#[test]
fn rejects_zero_budget_and_duplicate_ids_without_corrupting_state() {
    assert_eq!(
        AssetBundleDeltaDiffPlanner::new(0),
        Err(BundleDeltaError::ZeroBatchBudget)
    );

    let mut planner = AssetBundleDeltaDiffPlanner::new(512).expect("valid budget");
    planner
        .set_local_manifest(vec![entry(1, 0x01, 100, 10)])
        .expect("local");
    planner
        .set_target_manifest(vec![entry(2, 0x02, 200, 20)])
        .expect("target");
    let stable_hash = planner.state_hash();

    assert_eq!(
        planner.set_local_manifest(vec![entry(5, 0x05, 50, 1), entry(5, 0x06, 60, 2)]),
        Err(BundleDeltaError::DuplicateAssetId(5))
    );
    assert_eq!(planner.state_hash(), stable_hash);

    assert_eq!(
        planner.set_target_manifest(vec![
            entry(7, 0x07, 70, 1),
            entry(8, 0x08, 80, 2),
            entry(7, 0x09, 90, 3),
        ]),
        Err(BundleDeltaError::DuplicateAssetId(7))
    );
    assert_eq!(planner.state_hash(), stable_hash);
}

#[test]
fn oversized_assets_and_zero_byte_assets_pack_safely() {
    let mut planner = AssetBundleDeltaDiffPlanner::new(500).expect("valid budget");
    planner
        .set_target_manifest(vec![
            entry(1, 0x01, 2000, 300),
            entry(2, 0x02, 0, 250),
            entry(3, 0x03, 500, 200),
            entry(4, 0x04, 1500, 150),
            entry(5, 0x05, 100, 100),
        ])
        .expect("target");

    let plan = planner.compute_plan();
    assert_eq!(plan.to_download, vec![1, 2, 3, 4, 5]);
    assert_eq!(plan.total_download_bytes, 4100);
    assert_eq!(
        plan.batches,
        vec![
            DeltaBatch {
                batch_index: 0,
                asset_ids: vec![1],
                total_bytes: 2000,
            },
            DeltaBatch {
                batch_index: 1,
                asset_ids: vec![2, 3],
                total_bytes: 500,
            },
            DeltaBatch {
                batch_index: 2,
                asset_ids: vec![4],
                total_bytes: 1500,
            },
            DeltaBatch {
                batch_index: 3,
                asset_ids: vec![5],
                total_bytes: 100,
            },
        ]
    );
}

#[test]
fn u64_max_budget_and_saturating_byte_totals_do_not_overflow() {
    let mut planner = AssetBundleDeltaDiffPlanner::new(u64::MAX).expect("valid max budget");
    planner
        .set_local_manifest(vec![
            entry(1, 0x11, u64::MAX - 100, 10),
            entry(2, 0x22, 500, 10),
        ])
        .expect("local");
    planner
        .set_target_manifest(vec![
            entry(1, 0x11, u64::MAX - 100, 10),
            entry(2, 0x22, 500, 10),
            entry(3, 0x33, u64::MAX - 50, 90),
            entry(4, 0x44, 100, 80),
        ])
        .expect("target");

    let plan = planner.compute_plan();
    assert_eq!(plan.saved_reuse_bytes, u64::MAX);
    assert_eq!(plan.total_download_bytes, u64::MAX);
    assert_eq!(plan.batches.len(), 2);
    assert_eq!(plan.batches[0].asset_ids, vec![3]);
    assert_eq!(plan.batches[0].total_bytes, u64::MAX - 50);
    assert_eq!(plan.batches[1].asset_ids, vec![4]);
    assert_eq!(plan.batches[1].total_bytes, 100);
}

#[test]
fn state_hash_is_domain_separated_and_input_order_independent() {
    assert_eq!(
        ASSET_BUNDLE_DELTA_DIFF_PLANNER_STATE_HASH_DOMAIN,
        b"unbound.assets.asset_bundle_delta_diff_planner.v1"
    );

    let local_a = vec![
        entry(1, 0x01, 100, 10),
        entry(2, 0x02, 200, 20),
        entry(3, 0x03, 300, 30),
    ];
    let local_b = vec![
        entry(3, 0x03, 300, 30),
        entry(1, 0x01, 100, 10),
        entry(2, 0x02, 200, 20),
    ];
    let target_a = vec![
        entry(2, 0x02, 200, 20),
        entry(4, 0x04, 400, 40),
        entry(5, 0x05, 500, 50),
    ];
    let target_b = vec![
        entry(5, 0x05, 500, 50),
        entry(2, 0x02, 200, 20),
        entry(4, 0x04, 400, 40),
    ];

    let mut planner_a = AssetBundleDeltaDiffPlanner::new(1024).expect("a");
    planner_a.set_local_manifest(local_a).expect("local a");
    planner_a.set_target_manifest(target_a).expect("target a");

    let mut planner_b = AssetBundleDeltaDiffPlanner::new(1024).expect("b");
    planner_b.set_local_manifest(local_b).expect("local b");
    planner_b.set_target_manifest(target_b).expect("target b");

    assert_eq!(planner_a.state_hash(), planner_b.state_hash());
    assert_eq!(planner_a.compute_plan(), planner_b.compute_plan());

    let mut planner_other_budget = AssetBundleDeltaDiffPlanner::new(2048).expect("c");
    planner_other_budget
        .set_local_manifest(vec![
            entry(1, 0x01, 100, 10),
            entry(2, 0x02, 200, 20),
            entry(3, 0x03, 300, 30),
        ])
        .expect("local c");
    planner_other_budget
        .set_target_manifest(vec![
            entry(2, 0x02, 200, 20),
            entry(4, 0x04, 400, 40),
            entry(5, 0x05, 500, 50),
        ])
        .expect("target c");

    assert_ne!(planner_a.state_hash(), planner_other_budget.state_hash());
}

#[test]
fn pie_participant_contract_snapshot_reset_restore_zero_residue() {
    let mut planner = AssetBundleDeltaDiffPlanner::new(4096).expect("valid budget");
    assert_eq!(
        planner.participant_name(),
        "assets.asset_bundle_delta_diff_planner"
    );

    let initial_hash = PieParticipant::state_hash(&planner);

    planner
        .set_local_manifest(vec![entry(1, 0xAA, 1024, 10)])
        .expect("baseline local");
    planner
        .set_target_manifest(vec![entry(1, 0xAA, 1024, 10), entry(2, 0xBB, 2048, 50)])
        .expect("baseline target");
    let baseline_hash = PieParticipant::state_hash(&planner);
    assert_ne!(baseline_hash, initial_hash);

    planner.capture_pie_snapshot();
    planner
        .set_local_manifest(vec![entry(9, 0x99, 512, 1)])
        .expect("pie local");
    planner
        .set_target_manifest(vec![entry(10, 0x98, 4096, 99)])
        .expect("pie target");
    assert_ne!(PieParticipant::state_hash(&planner), baseline_hash);

    planner.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&planner), initial_hash);
    assert_eq!(planner.batch_budget_bytes(), 4096);
    let after_reset = planner.compute_plan();
    assert!(after_reset.to_download.is_empty());
    assert!(after_reset.reused.is_empty());
    assert!(after_reset.obsolete.is_empty());
    assert!(after_reset.batches.is_empty());
    assert_eq!(after_reset.total_download_bytes, 0);
    assert_eq!(after_reset.saved_reuse_bytes, 0);

    planner.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&planner), baseline_hash);
    let restored = planner.compute_plan();
    assert_eq!(restored.reused, vec![1]);
    assert_eq!(restored.to_download, vec![2]);
    assert_eq!(restored.total_download_bytes, 2048);
    assert_eq!(restored.saved_reuse_bytes, 1024);
}

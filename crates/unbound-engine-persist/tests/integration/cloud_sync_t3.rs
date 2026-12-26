use std::collections::BTreeMap;
use std::fs;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use unbound_engine_persist::{
    ChecksumKind, CloudSyncAdapter, CloudSyncDecision, ConflictRecommendation, ConflictResolution,
    InMemoryCloudSyncAdapter, MAX_LINEAGE_ANCESTORS, PayloadEncoding, PersistError, SaveCodec,
    SaveLineage, SaveSlotManager, SlotPreview, verify_envelope_integrity,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CampaignSave {
    chapter: u32,
    gold: u32,
    location: String,
}

fn preview(label: &str, playtime_ticks: u64, saved_epoch_secs: u64) -> SlotPreview {
    SlotPreview {
        label: label.to_owned(),
        playtime_ticks,
        saved_epoch_secs,
        tags: BTreeMap::new(),
    }
}

fn make_codec() -> SaveCodec<CampaignSave> {
    SaveCodec::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3)
}

#[test]
fn t3_normal_saves_advance_lamport_clock_and_bound_ancestors_to_eight() {
    let dir = TempDir::new().expect("create tempdir");
    let mut manager =
        SaveSlotManager::with_device_id(dir.path(), "device_alpha01").expect("create manager");
    let codec = make_codec();

    let mut digests = Vec::new();
    for step in 1..=10_u32 {
        let state = CampaignSave {
            chapter: step,
            gold: step * 100,
            location: format!("zone_{step}"),
        };
        let report = manager
            .save_slot(
                "slot_main",
                &codec,
                &state,
                &preview(&format!("step_{step}"), u64::from(step) * 60, 1_000),
            )
            .expect("save slot");
        let snap = manager
            .slot_cloud_snapshot("slot_main")
            .expect("snapshot after save");
        assert_eq!(snap.lineage.device_id, "device_alpha01");
        assert_eq!(snap.lineage.lamport_clock, u64::from(step));
        assert_eq!(snap.content_digest_hex.len(), 64);
        assert_eq!(report.content_digest.len(), 32);
        digests.push(snap.content_digest_hex);
    }

    let final_snap = manager
        .slot_cloud_snapshot("slot_main")
        .expect("final snapshot");
    assert_eq!(final_snap.lineage.lamport_clock, 10);
    assert_eq!(final_snap.lineage.ancestors.len(), MAX_LINEAGE_ANCESTORS);
    assert_eq!(
        final_snap.lineage.parent_digest_hex.as_deref(),
        Some(digests[8].as_str())
    );
    assert_eq!(final_snap.lineage.ancestors[0], digests[8]);
    assert_eq!(final_snap.lineage.ancestors[7], digests[1]);
    assert!(!final_snap.lineage.contains_ancestor(&digests[0]));

    let indexed = manager.list_slots_indexed().expect("list indexed");
    assert_eq!(indexed.len(), 1);
    assert!(!indexed[0].conflict_pending);
    assert_eq!(indexed[0].lineage, final_snap.lineage);
}

#[test]
fn t3_lineage_canonical_ron_roundtrip_and_unknown_field_rejection() {
    let base = SaveLineage::genesis("device_ron_01").expect("genesis");
    let next = base
        .advance("device_ron_01", "a".repeat(64))
        .expect("advance");
    let encoded_a = next.to_canonical_ron_string().expect("encode a");
    let decoded = SaveLineage::from_ron_bytes(encoded_a.as_bytes(), "lineage.ron").expect("decode");
    assert_eq!(decoded, next);
    let encoded_b = decoded.to_canonical_ron_string().expect("encode b");
    assert_eq!(encoded_a, encoded_b);

    let bad_ron = r#"(
        device_id: "device_ron_01",
        lamport_clock: 2,
        parent_digest_hex: None,
        ancestors: [],
        unexpected: true,
    )"#;
    assert!(matches!(
        SaveLineage::from_ron_str(bad_ron, "lineage.ron"),
        Err(PersistError::RonDecode { .. })
    ));
}

#[test]
fn t3_cloud_sync_four_decisions_and_fast_forward_paths() {
    let dir_a = TempDir::new().expect("dir_a");
    let dir_b = TempDir::new().expect("dir_b");
    let mut mgr_a = SaveSlotManager::with_device_id(dir_a.path(), "pc_home").expect("mgr_a");
    let mut mgr_b = SaveSlotManager::with_device_id(dir_b.path(), "pc_deck").expect("mgr_b");
    let mut cloud = InMemoryCloudSyncAdapter::new();
    let codec = make_codec();

    let v1 = CampaignSave {
        chapter: 1,
        gold: 50,
        location: String::from("village"),
    };
    mgr_a
        .save_slot("slot_1", &codec, &v1, &preview("Ch1", 100, 1_000))
        .expect("save v1 on A");

    let first_upload = mgr_a
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("initial upload");
    assert_eq!(first_upload.decision, CloudSyncDecision::FastForwardLocal);
    assert!(first_upload.uploaded_to_remote);

    let already = mgr_a
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("already synced");
    assert_eq!(already.decision, CloudSyncDecision::AlreadySynced);
    assert!(!already.uploaded_to_remote);
    assert!(!already.applied_remote_to_local);

    let pull_to_b = mgr_b
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("pull v1 to B");
    assert_eq!(pull_to_b.decision, CloudSyncDecision::FastForwardRemote);
    assert!(pull_to_b.applied_remote_to_local);

    let v2_b = CampaignSave {
        chapter: 2,
        gold: 300,
        location: String::from("citadel"),
    };
    mgr_b
        .save_slot("slot_1", &codec, &v2_b, &preview("Ch2", 420, 2_000))
        .expect("save v2 on B");
    let push_b = mgr_b
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("push v2 from B");
    assert_eq!(push_b.decision, CloudSyncDecision::FastForwardLocal);
    assert!(push_b.uploaded_to_remote);

    let ff_a = mgr_a
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("fast forward A from cloud");
    assert_eq!(ff_a.decision, CloudSyncDecision::FastForwardRemote);
    assert!(ff_a.applied_remote_to_local);
    assert!(ff_a.staged_conflict.is_none());

    let loaded_a = mgr_a.load_slot("slot_1", &codec).expect("load A");
    assert_eq!(loaded_a.loaded.data, v2_b);
    assert!(
        mgr_a.backup_path("slot_1").expect("bak path").exists()
            || mgr_a
                .primary_backup_alias_path("slot_1")
                .expect("bak1 path")
                .exists()
    );
}

fn setup_diverged_pair(
    local_epoch: u64,
    remote_epoch: u64,
) -> (
    TempDir,
    TempDir,
    SaveSlotManager,
    SaveSlotManager,
    InMemoryCloudSyncAdapter,
    CampaignSave,
    CampaignSave,
) {
    let dir_local = TempDir::new().expect("dir_local");
    let dir_remote = TempDir::new().expect("dir_remote");
    let mut local_mgr =
        SaveSlotManager::with_device_id(dir_local.path(), "dev_local").expect("local_mgr");
    let mut remote_mgr =
        SaveSlotManager::with_device_id(dir_remote.path(), "dev_remote").expect("remote_mgr");
    let mut cloud = InMemoryCloudSyncAdapter::new();
    let codec = make_codec();

    let base = CampaignSave {
        chapter: 1,
        gold: 100,
        location: String::from("camp"),
    };
    local_mgr
        .save_slot("slot_1", &codec, &base, &preview("Base", 100, 1_000))
        .expect("save base");
    let _ = local_mgr
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("upload base");
    let _ = remote_mgr
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("download base");

    let local_branch = CampaignSave {
        chapter: 2,
        gold: 250,
        location: String::from("forest"),
    };
    let remote_branch = CampaignSave {
        chapter: 3,
        gold: 900,
        location: String::from("volcano"),
    };

    local_mgr
        .save_slot(
            "slot_1",
            &codec,
            &local_branch,
            &preview("LocalForest", 300, local_epoch),
        )
        .expect("save local fork");
    remote_mgr
        .save_slot(
            "slot_1",
            &codec,
            &remote_branch,
            &preview("RemoteVolcano", 520, remote_epoch),
        )
        .expect("save remote fork");
    let _ = remote_mgr
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("upload remote fork");

    (
        dir_local,
        dir_remote,
        local_mgr,
        remote_mgr,
        cloud,
        local_branch,
        remote_branch,
    )
}

#[test]
fn t3_true_conflict_never_overwrites_by_mtime_and_resolves_keep_local() {
    let (_d1, _d2, mut local_mgr, _remote_mgr, mut cloud, local_branch, _remote_branch) =
        setup_diverged_pair(9_999, 500);
    let codec = make_codec();

    let outcome = local_mgr
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("sync should detect TrueConflict");
    assert_eq!(outcome.decision, CloudSyncDecision::TrueConflict);
    assert!(!outcome.uploaded_to_remote);
    assert!(!outcome.applied_remote_to_local);

    let staged = outcome.staged_conflict.expect("staged conflict");
    assert!(staged.conflict_path.exists());
    assert_eq!(
        staged.conflict_path.file_name().and_then(|s| s.to_str()),
        Some("slot_1.conflict.dev_remote.2.ubnd")
    );
    let conflict_bytes = fs::read(&staged.conflict_path).expect("read conflict file");
    assert!(verify_envelope_integrity(&conflict_bytes).is_ok());
    assert_eq!(staged.comparison.playtime_delta_ticks, 220);
    assert_eq!(
        staged.comparison.recommended_choice,
        ConflictRecommendation::AcceptRemote
    );

    let indexed_before = local_mgr.list_slots_indexed().expect("indexed before");
    assert!(indexed_before[0].conflict_pending);

    let report = local_mgr
        .resolve_cloud_conflict("slot_1", ConflictResolution::KeepLocal)
        .expect("resolve KeepLocal");
    assert!(report.upload_required);
    assert_eq!(report.resulting_lineage.lamport_clock, 3);
    assert!(
        local_mgr
            .list_pending_conflicts("slot_1")
            .expect("list")
            .is_empty()
    );
    assert!(!staged.conflict_path.exists());

    let loaded = local_mgr.load_slot("slot_1", &codec).expect("load local");
    assert_eq!(loaded.loaded.data, local_branch);

    let indexed_after = local_mgr.list_slots_indexed().expect("indexed after");
    assert!(!indexed_after[0].conflict_pending);

    let post_sync = local_mgr
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("post resolution sync");
    assert_eq!(post_sync.decision, CloudSyncDecision::FastForwardLocal);
    assert!(post_sync.uploaded_to_remote);
}

#[test]
fn t3_true_conflict_resolves_accept_remote_and_rotates_local_to_backup() {
    let (_d1, _d2, mut local_mgr, _remote_mgr, mut cloud, local_branch, remote_branch) =
        setup_diverged_pair(100, 5_000);
    let codec = make_codec();

    let outcome = local_mgr
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("detect TrueConflict");
    assert_eq!(outcome.decision, CloudSyncDecision::TrueConflict);

    let report = local_mgr
        .resolve_cloud_conflict("slot_1", ConflictResolution::AcceptRemote)
        .expect("resolve AcceptRemote");
    assert_eq!(report.resulting_lineage.lamport_clock, 3);
    assert!(
        local_mgr
            .list_pending_conflicts("slot_1")
            .expect("list")
            .is_empty()
    );

    let loaded = local_mgr.load_slot("slot_1", &codec).expect("load primary");
    assert_eq!(loaded.loaded.data, remote_branch);

    let bak_path = local_mgr.backup_path("slot_1").expect("bak path");
    let bak1_path = local_mgr
        .primary_backup_alias_path("slot_1")
        .expect("bak1 path");
    let preserved_backup = if bak1_path.exists() {
        bak1_path
    } else {
        bak_path
    };
    let backup_bytes = fs::read(preserved_backup).expect("read rotated backup");
    let backup_loaded = codec.decode(&backup_bytes).expect("decode backup");
    assert_eq!(backup_loaded.data, local_branch);
}

#[test]
fn t3_true_conflict_resolves_keep_both_fork_new_slot_preserving_both_branches() {
    let (_d1, _d2, mut local_mgr, _remote_mgr, mut cloud, local_branch, remote_branch) =
        setup_diverged_pair(2_000, 2_000);
    let codec = make_codec();

    let outcome = local_mgr
        .sync_slot_with_adapter("slot_1", &mut cloud)
        .expect("detect TrueConflict");
    assert_eq!(outcome.decision, CloudSyncDecision::TrueConflict);

    assert!(
        local_mgr
            .resolve_cloud_conflict(
                "slot_1",
                ConflictResolution::KeepBothForkNewSlot {
                    new_slot_name: String::from("../illegal"),
                },
            )
            .is_err()
    );
    assert!(
        local_mgr
            .resolve_cloud_conflict(
                "slot_1",
                ConflictResolution::KeepBothForkNewSlot {
                    new_slot_name: String::from("slot_1"),
                },
            )
            .is_err()
    );

    let report = local_mgr
        .resolve_cloud_conflict(
            "slot_1",
            ConflictResolution::KeepBothForkNewSlot {
                new_slot_name: String::from("slot_1_remote_fork"),
            },
        )
        .expect("resolve KeepBothForkNewSlot");
    assert_eq!(report.resulting_lineage.lamport_clock, 3);
    assert_eq!(
        report.forked_slot_name.as_deref(),
        Some("slot_1_remote_fork")
    );
    assert!(report.forked_digest_hex.is_some());
    assert!(
        local_mgr
            .list_pending_conflicts("slot_1")
            .expect("list")
            .is_empty()
    );

    let loaded_local = local_mgr.load_slot("slot_1", &codec).expect("load local");
    let loaded_fork = local_mgr
        .load_slot("slot_1_remote_fork", &codec)
        .expect("load fork");
    assert_eq!(loaded_local.loaded.data, local_branch);
    assert_eq!(loaded_fork.loaded.data, remote_branch);

    let fork_snap = local_mgr
        .slot_cloud_snapshot("slot_1_remote_fork")
        .expect("fork snapshot");
    assert_eq!(fork_snap.lineage.lamport_clock, 3);

    let remote_slots = cloud.list_remote_slots().expect("list remote");
    assert_eq!(remote_slots, vec![String::from("slot_1")]);
}

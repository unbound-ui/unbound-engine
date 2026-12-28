use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

pub const ASSET_BUNDLE_DELTA_DIFF_PLANNER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.assets.asset_bundle_delta_diff_planner.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AssetBundleEntry {
    pub asset_id: u64,
    pub content_digest: [u8; 32],
    pub compressed_bytes: u64,
    pub priority: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DeltaAction {
    Reuse,
    DownloadNew,
    DownloadUpdated,
    Obsolete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaBatch {
    pub batch_index: u32,
    pub asset_ids: Vec<u64>,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleDeltaPlan {
    pub to_download: Vec<u64>,
    pub reused: Vec<u64>,
    pub obsolete: Vec<u64>,
    pub total_download_bytes: u64,
    pub saved_reuse_bytes: u64,
    pub batches: Vec<DeltaBatch>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BundleDeltaError {
    ZeroBatchBudget,
    DuplicateAssetId(u64),
}

impl fmt::Display for BundleDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroBatchBudget => write!(f, "batch budget bytes must be greater than zero"),
            Self::DuplicateAssetId(asset_id) => {
                write!(f, "duplicate asset_id in manifest: {asset_id}")
            }
        }
    }
}

impl Error for BundleDeltaError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BundleDeltaPlannerSnapshot {
    local_manifest: BTreeMap<u64, AssetBundleEntry>,
    target_manifest: BTreeMap<u64, AssetBundleEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetBundleDeltaDiffPlanner {
    batch_budget_bytes: u64,
    local_manifest: BTreeMap<u64, AssetBundleEntry>,
    target_manifest: BTreeMap<u64, AssetBundleEntry>,
    pie_snapshot: Option<BundleDeltaPlannerSnapshot>,
}

impl AssetBundleDeltaDiffPlanner {
    pub fn new(batch_budget_bytes: u64) -> Result<Self, BundleDeltaError> {
        if batch_budget_bytes == 0 {
            return Err(BundleDeltaError::ZeroBatchBudget);
        }
        Ok(Self {
            batch_budget_bytes,
            local_manifest: BTreeMap::new(),
            target_manifest: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn batch_budget_bytes(&self) -> u64 {
        self.batch_budget_bytes
    }

    pub fn set_local_manifest(
        &mut self,
        entries: Vec<AssetBundleEntry>,
    ) -> Result<(), BundleDeltaError> {
        self.local_manifest = build_manifest_map(entries)?;
        Ok(())
    }

    pub fn set_target_manifest(
        &mut self,
        entries: Vec<AssetBundleEntry>,
    ) -> Result<(), BundleDeltaError> {
        self.target_manifest = build_manifest_map(entries)?;
        Ok(())
    }

    #[must_use]
    pub fn classify_asset(&self, asset_id: u64) -> Option<DeltaAction> {
        match (
            self.local_manifest.get(&asset_id),
            self.target_manifest.get(&asset_id),
        ) {
            (Some(local), Some(target)) => {
                if local.content_digest == target.content_digest {
                    Some(DeltaAction::Reuse)
                } else {
                    Some(DeltaAction::DownloadUpdated)
                }
            }
            (None, Some(_)) => Some(DeltaAction::DownloadNew),
            (Some(_), None) => Some(DeltaAction::Obsolete),
            (None, None) => None,
        }
    }

    #[must_use]
    pub fn compute_plan(&self) -> BundleDeltaPlan {
        let mut download_candidates: Vec<AssetBundleEntry> = Vec::new();
        let mut reused: Vec<u64> = Vec::new();
        let mut obsolete: Vec<u64> = Vec::new();
        let mut total_download_bytes: u64 = 0;
        let mut saved_reuse_bytes: u64 = 0;

        for (&asset_id, &target_entry) in &self.target_manifest {
            if let Some(local_entry) = self.local_manifest.get(&asset_id)
                && local_entry.content_digest == target_entry.content_digest
            {
                reused.push(asset_id);
                saved_reuse_bytes = saved_reuse_bytes.saturating_add(target_entry.compressed_bytes);
            } else {
                download_candidates.push(target_entry);
                total_download_bytes =
                    total_download_bytes.saturating_add(target_entry.compressed_bytes);
            }
        }

        for &asset_id in self.local_manifest.keys() {
            if !self.target_manifest.contains_key(&asset_id) {
                obsolete.push(asset_id);
            }
        }

        download_candidates.sort_by_key(|entry| (Reverse(entry.priority), entry.asset_id));

        let to_download: Vec<u64> = download_candidates
            .iter()
            .map(|entry| entry.asset_id)
            .collect();

        let batches = pack_batches(&download_candidates, self.batch_budget_bytes);

        BundleDeltaPlan {
            to_download,
            reused,
            obsolete,
            total_download_bytes,
            saved_reuse_bytes,
            batches,
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_BUNDLE_DELTA_DIFF_PLANNER_STATE_HASH_DOMAIN);
        hasher.update(&self.batch_budget_bytes.to_le_bytes());
        hash_manifest(&mut hasher, &self.local_manifest);
        hash_manifest(&mut hasher, &self.target_manifest);
        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.local_manifest.clear();
        self.target_manifest.clear();
    }
}

impl PieParticipant for AssetBundleDeltaDiffPlanner {
    fn participant_name(&self) -> &'static str {
        "assets.asset_bundle_delta_diff_planner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(BundleDeltaPlannerSnapshot {
            local_manifest: self.local_manifest.clone(),
            target_manifest: self.target_manifest.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.local_manifest = snapshot.local_manifest;
            self.target_manifest = snapshot.target_manifest;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn build_manifest_map(
    entries: Vec<AssetBundleEntry>,
) -> Result<BTreeMap<u64, AssetBundleEntry>, BundleDeltaError> {
    let mut map = BTreeMap::new();
    for entry in entries {
        if map.contains_key(&entry.asset_id) {
            return Err(BundleDeltaError::DuplicateAssetId(entry.asset_id));
        }
        map.insert(entry.asset_id, entry);
    }
    Ok(map)
}

fn pack_batches(candidates: &[AssetBundleEntry], batch_budget_bytes: u64) -> Vec<DeltaBatch> {
    let mut batches: Vec<DeltaBatch> = Vec::new();
    let mut current_ids: Vec<u64> = Vec::new();
    let mut current_bytes: u64 = 0;

    for &entry in candidates {
        if entry.compressed_bytes > batch_budget_bytes {
            if !current_ids.is_empty() {
                batches.push(DeltaBatch {
                    batch_index: u32::try_from(batches.len()).unwrap_or(u32::MAX),
                    asset_ids: std::mem::take(&mut current_ids),
                    total_bytes: current_bytes,
                });
                current_bytes = 0;
            }
            batches.push(DeltaBatch {
                batch_index: u32::try_from(batches.len()).unwrap_or(u32::MAX),
                asset_ids: vec![entry.asset_id],
                total_bytes: entry.compressed_bytes,
            });
            continue;
        }

        let exceeds_budget = !current_ids.is_empty()
            && current_bytes
                .checked_add(entry.compressed_bytes)
                .is_none_or(|sum| sum > batch_budget_bytes);

        if exceeds_budget {
            batches.push(DeltaBatch {
                batch_index: u32::try_from(batches.len()).unwrap_or(u32::MAX),
                asset_ids: std::mem::take(&mut current_ids),
                total_bytes: current_bytes,
            });
            current_bytes = 0;
        }

        current_ids.push(entry.asset_id);
        current_bytes = current_bytes.saturating_add(entry.compressed_bytes);
    }

    if !current_ids.is_empty() {
        batches.push(DeltaBatch {
            batch_index: u32::try_from(batches.len()).unwrap_or(u32::MAX),
            asset_ids: current_ids,
            total_bytes: current_bytes,
        });
    }

    batches
}

fn hash_manifest(hasher: &mut blake3::Hasher, manifest: &BTreeMap<u64, AssetBundleEntry>) {
    let count = u64::try_from(manifest.len()).unwrap_or(u64::MAX);
    hasher.update(&count.to_le_bytes());
    for (&asset_id, entry) in manifest {
        hasher.update(&asset_id.to_le_bytes());
        hasher.update(&entry.content_digest);
        hasher.update(&entry.compressed_bytes.to_le_bytes());
        hasher.update(&entry.priority.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_entry(
        asset_id: u64,
        digest_byte: u8,
        compressed_bytes: u64,
        priority: u16,
    ) -> AssetBundleEntry {
        AssetBundleEntry {
            asset_id,
            content_digest: [digest_byte; 32],
            compressed_bytes,
            priority,
        }
    }

    #[test]
    fn rejects_zero_batch_budget() {
        assert_eq!(
            AssetBundleDeltaDiffPlanner::new(0),
            Err(BundleDeltaError::ZeroBatchBudget)
        );
    }

    #[test]
    fn rejects_duplicate_asset_ids_atomically() {
        let mut planner = AssetBundleDeltaDiffPlanner::new(1024).expect("valid budget");
        planner
            .set_local_manifest(vec![make_entry(1, 1, 100, 10)])
            .expect("initial local");
        let before_hash = planner.state_hash();

        assert_eq!(
            planner.set_local_manifest(vec![make_entry(2, 1, 100, 10), make_entry(2, 2, 200, 20)]),
            Err(BundleDeltaError::DuplicateAssetId(2))
        );
        assert_eq!(planner.state_hash(), before_hash);

        assert_eq!(
            planner.set_target_manifest(vec![make_entry(9, 1, 100, 10), make_entry(9, 3, 50, 5)]),
            Err(BundleDeltaError::DuplicateAssetId(9))
        );
        assert_eq!(planner.state_hash(), before_hash);
    }

    #[test]
    fn classifies_all_delta_actions_and_packs_by_priority_then_id() {
        let mut planner = AssetBundleDeltaDiffPlanner::new(1000).expect("valid budget");
        planner
            .set_local_manifest(vec![
                make_entry(1, 0xAA, 400, 10),
                make_entry(2, 0xBB, 500, 10),
                make_entry(3, 0xCC, 300, 10),
            ])
            .expect("local");
        planner
            .set_target_manifest(vec![
                make_entry(1, 0xAA, 400, 10),
                make_entry(2, 0xDD, 600, 50),
                make_entry(4, 0xEE, 300, 50),
                make_entry(5, 0xFF, 200, 80),
            ])
            .expect("target");

        assert_eq!(planner.classify_asset(1), Some(DeltaAction::Reuse));
        assert_eq!(
            planner.classify_asset(2),
            Some(DeltaAction::DownloadUpdated)
        );
        assert_eq!(planner.classify_asset(3), Some(DeltaAction::Obsolete));
        assert_eq!(planner.classify_asset(4), Some(DeltaAction::DownloadNew));
        assert_eq!(planner.classify_asset(999), None);

        let plan = planner.compute_plan();
        assert_eq!(plan.reused, vec![1]);
        assert_eq!(plan.obsolete, vec![3]);
        assert_eq!(plan.to_download, vec![5, 2, 4]);
        assert_eq!(plan.total_download_bytes, 1100);
        assert_eq!(plan.saved_reuse_bytes, 400);
        assert_eq!(
            plan.batches,
            vec![
                DeltaBatch {
                    batch_index: 0,
                    asset_ids: vec![5, 2],
                    total_bytes: 800,
                },
                DeltaBatch {
                    batch_index: 1,
                    asset_ids: vec![4],
                    total_bytes: 300,
                },
            ]
        );
    }

    #[test]
    fn oversized_asset_gets_own_batch_without_dropping_or_looping() {
        let mut planner = AssetBundleDeltaDiffPlanner::new(500).expect("valid budget");
        planner
            .set_target_manifest(vec![
                make_entry(10, 1, 200, 100),
                make_entry(20, 2, 1200, 90),
                make_entry(30, 3, 250, 80),
            ])
            .expect("target");

        let plan = planner.compute_plan();
        assert_eq!(plan.to_download, vec![10, 20, 30]);
        assert_eq!(plan.total_download_bytes, 1650);
        assert_eq!(
            plan.batches,
            vec![
                DeltaBatch {
                    batch_index: 0,
                    asset_ids: vec![10],
                    total_bytes: 200,
                },
                DeltaBatch {
                    batch_index: 1,
                    asset_ids: vec![20],
                    total_bytes: 1200,
                },
                DeltaBatch {
                    batch_index: 2,
                    asset_ids: vec![30],
                    total_bytes: 250,
                },
            ]
        );
    }

    #[test]
    fn saturating_totals_handle_u64_max_without_overflow() {
        let mut planner = AssetBundleDeltaDiffPlanner::new(1000).expect("valid budget");
        planner
            .set_local_manifest(vec![
                make_entry(1, 1, u64::MAX - 10, 10),
                make_entry(2, 2, 100, 10),
            ])
            .expect("local");
        planner
            .set_target_manifest(vec![
                make_entry(1, 1, u64::MAX - 10, 10),
                make_entry(2, 2, 100, 10),
                make_entry(3, 3, u64::MAX - 5, 50),
                make_entry(4, 4, 100, 40),
            ])
            .expect("target");

        let plan = planner.compute_plan();
        assert_eq!(plan.saved_reuse_bytes, u64::MAX);
        assert_eq!(plan.total_download_bytes, u64::MAX);
        assert_eq!(plan.batches.len(), 2);
        assert_eq!(plan.batches[0].asset_ids, vec![3]);
        assert_eq!(plan.batches[0].total_bytes, u64::MAX - 5);
        assert_eq!(plan.batches[1].asset_ids, vec![4]);
        assert_eq!(plan.batches[1].total_bytes, 100);
    }

    #[test]
    fn state_hash_is_order_independent() {
        let mut a = AssetBundleDeltaDiffPlanner::new(4096).expect("budget");
        a.set_local_manifest(vec![make_entry(1, 1, 100, 1), make_entry(2, 2, 200, 2)])
            .expect("local a");
        a.set_target_manifest(vec![make_entry(2, 3, 250, 5), make_entry(3, 4, 300, 10)])
            .expect("target a");

        let mut b = AssetBundleDeltaDiffPlanner::new(4096).expect("budget");
        b.set_local_manifest(vec![make_entry(2, 2, 200, 2), make_entry(1, 1, 100, 1)])
            .expect("local b");
        b.set_target_manifest(vec![make_entry(3, 4, 300, 10), make_entry(2, 3, 250, 5)])
            .expect("target b");

        assert_eq!(a.state_hash(), b.state_hash());
        assert_eq!(a.compute_plan(), b.compute_plan());
    }

    #[test]
    fn pie_lifecycle_resets_and_restores_without_residue() {
        let mut planner = AssetBundleDeltaDiffPlanner::new(2048).expect("budget");
        let empty_hash = planner.state_hash();

        planner
            .set_local_manifest(vec![make_entry(1, 1, 100, 10)])
            .expect("local");
        planner
            .set_target_manifest(vec![make_entry(2, 2, 300, 20)])
            .expect("target");
        let pre_pie_hash = planner.state_hash();
        assert_ne!(pre_pie_hash, empty_hash);

        planner.capture_pie_snapshot();
        planner
            .set_target_manifest(vec![make_entry(99, 9, 999, 99)])
            .expect("pie target");
        assert_ne!(planner.state_hash(), pre_pie_hash);

        planner.reset_pie_state();
        assert_eq!(planner.state_hash(), empty_hash);
        assert_eq!(planner.batch_budget_bytes(), 2048);
        let empty_plan = planner.compute_plan();
        assert!(empty_plan.to_download.is_empty());
        assert!(empty_plan.reused.is_empty());
        assert!(empty_plan.obsolete.is_empty());
        assert!(empty_plan.batches.is_empty());

        planner.restore_pie_snapshot();
        assert_eq!(planner.state_hash(), pre_pie_hash);
        assert_eq!(planner.compute_plan().to_download, vec![2]);
    }
}

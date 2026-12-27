use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::canonical_ron::{
    parse_ron_strict_bytes, parse_ron_strict_with_depth, to_canonical_ron_string,
};
use crate::envelope::{
    DEFAULT_MAX_NESTING_DEPTH, DEFAULT_MAX_PAYLOAD_BYTES, SlotPreview, encode_hex, encode_hex_into,
    verify_envelope_integrity, verify_envelope_integrity_without_hex,
};
use crate::error::{PersistError, PersistResult};
use crate::index::DEFAULT_DEVICE_ID;
use crate::slot_manager::SLOT_LOGICAL_VERSION_TAG;
use crate::storage::validate_slot_name;

pub const MAX_LINEAGE_ANCESTORS: usize = 8;

pub const CONFLICTS_DIR_NAME: &str = "conflicts";

pub const SLOT_LINEAGE_TAG: &str = "unbound.lineage";

pub const CONFLICT_FILE_EXTENSION: &str = ".ubnd";

const MAX_DEVICE_ID_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveLineage {
    pub device_id: String,
    pub lamport_clock: u64,
    pub parent_digest_hex: Option<String>,
    pub ancestors: Vec<String>,
}

impl Default for SaveLineage {
    fn default() -> Self {
        Self {
            device_id: String::from(DEFAULT_DEVICE_ID),
            lamport_clock: 0,
            parent_digest_hex: None,
            ancestors: Vec::new(),
        }
    }
}

impl SaveLineage {
    pub fn genesis(device_id: impl Into<String>) -> PersistResult<Self> {
        let device_id = device_id.into();
        validate_device_id(&device_id)?;
        Ok(Self {
            device_id,
            lamport_clock: 1,
            parent_digest_hex: None,
            ancestors: Vec::new(),
        })
    }

    pub fn validate(&self) -> PersistResult<()> {
        validate_device_id(&self.device_id)?;
        if self.ancestors.len() > MAX_LINEAGE_ANCESTORS {
            return Err(PersistError::MalformedPayload(format!(
                "lineage ancestors length {} exceeds maximum {MAX_LINEAGE_ANCESTORS}",
                self.ancestors.len()
            )));
        }
        if let Some(parent) = &self.parent_digest_hex
            && parent.is_empty()
        {
            return Err(PersistError::MalformedPayload(String::from(
                "lineage parent_digest_hex cannot be empty",
            )));
        }
        for ancestor in &self.ancestors {
            if ancestor.is_empty() {
                return Err(PersistError::MalformedPayload(String::from(
                    "lineage ancestor digest cannot be empty",
                )));
            }
        }
        Ok(())
    }

    pub fn advance(
        &self,
        device_id: impl Into<String>,
        previous_digest_hex: impl Into<String>,
    ) -> PersistResult<Self> {
        let device_id = device_id.into();
        let previous_digest_hex = previous_digest_hex.into();
        validate_device_id(&device_id)?;
        if previous_digest_hex.is_empty() {
            return Err(PersistError::MalformedPayload(String::from(
                "previous_digest_hex cannot be empty when advancing lineage",
            )));
        }

        let mut ancestors = Vec::with_capacity(MAX_LINEAGE_ANCESTORS);
        ancestors.push(previous_digest_hex.clone());
        for existing in &self.ancestors {
            if ancestors.len() >= MAX_LINEAGE_ANCESTORS {
                break;
            }
            if !existing.is_empty() && !ancestors.iter().any(|item| item == existing) {
                ancestors.push(existing.clone());
            }
        }

        Ok(Self {
            device_id,
            lamport_clock: self.lamport_clock.saturating_add(1).max(1),
            parent_digest_hex: Some(previous_digest_hex),
            ancestors,
        })
    }

    pub fn advance_merged(
        &self,
        device_id: impl Into<String>,
        primary_parent_digest_hex: impl Into<String>,
        merged_branch_digest_hex: impl Into<String>,
        other_lineage: &Self,
    ) -> PersistResult<Self> {
        let device_id = device_id.into();
        let primary_parent_digest_hex = primary_parent_digest_hex.into();
        let merged_branch_digest_hex = merged_branch_digest_hex.into();
        validate_device_id(&device_id)?;
        if primary_parent_digest_hex.is_empty() || merged_branch_digest_hex.is_empty() {
            return Err(PersistError::MalformedPayload(String::from(
                "merged lineage parent digests cannot be empty",
            )));
        }

        let mut ancestors = Vec::with_capacity(MAX_LINEAGE_ANCESTORS);
        push_unique_bounded(&mut ancestors, &primary_parent_digest_hex);
        push_unique_bounded(&mut ancestors, &merged_branch_digest_hex);
        for existing in &self.ancestors {
            push_unique_bounded(&mut ancestors, existing);
        }
        for existing in &other_lineage.ancestors {
            push_unique_bounded(&mut ancestors, existing);
        }

        let next_clock = self
            .lamport_clock
            .max(other_lineage.lamport_clock)
            .saturating_add(1)
            .max(1);

        Ok(Self {
            device_id,
            lamport_clock: next_clock,
            parent_digest_hex: Some(primary_parent_digest_hex),
            ancestors,
        })
    }

    pub fn advance_in_place(
        &mut self,
        device_id: &str,
        previous_digest_hex: &str,
    ) -> PersistResult<()> {
        validate_device_id(device_id)?;
        if previous_digest_hex.is_empty() {
            return Err(PersistError::MalformedPayload(String::from(
                "previous_digest_hex cannot be empty when advancing lineage",
            )));
        }

        self.device_id.clear();
        self.device_id.push_str(device_id);
        self.lamport_clock = self.lamport_clock.saturating_add(1).max(1);

        match &mut self.parent_digest_hex {
            Some(parent) => {
                parent.clear();
                parent.push_str(previous_digest_hex);
            }
            None => {
                self.parent_digest_hex = Some(previous_digest_hex.to_owned());
            }
        }

        if let Some(existing_idx) = self
            .ancestors
            .iter()
            .position(|item| item == previous_digest_hex)
        {
            self.ancestors[..=existing_idx].rotate_right(1);
        } else if self.ancestors.len() >= MAX_LINEAGE_ANCESTORS {
            self.ancestors.truncate(MAX_LINEAGE_ANCESTORS);
            self.ancestors.rotate_right(1);
            self.ancestors[0].clear();
            self.ancestors[0].push_str(previous_digest_hex);
        } else {
            self.ancestors.insert(0, previous_digest_hex.to_owned());
        }

        Ok(())
    }

    pub fn compute_lineage_digest(&self) -> PersistResult<[u8; 32]> {
        self.validate()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"unbound-lineage-v1\0");
        hasher.update(&(self.device_id.len() as u64).to_le_bytes());
        hasher.update(self.device_id.as_bytes());
        hasher.update(&self.lamport_clock.to_le_bytes());
        match &self.parent_digest_hex {
            Some(parent) => {
                hasher.update(&[1_u8]);
                hasher.update(&(parent.len() as u64).to_le_bytes());
                hasher.update(parent.as_bytes());
            }
            None => {
                hasher.update(&[0_u8]);
            }
        }
        hasher.update(&(self.ancestors.len() as u64).to_le_bytes());
        for ancestor in &self.ancestors {
            hasher.update(&(ancestor.len() as u64).to_le_bytes());
            hasher.update(ancestor.as_bytes());
        }
        Ok(*hasher.finalize().as_bytes())
    }

    pub fn compute_lineage_digest_hex_into(&self, out: &mut String) -> PersistResult<()> {
        let digest = self.compute_lineage_digest()?;
        encode_hex_into(&digest, out);
        Ok(())
    }

    #[must_use]
    pub fn contains_ancestor(&self, digest_hex: &str) -> bool {
        if digest_hex.is_empty() {
            return false;
        }
        self.parent_digest_hex.as_deref() == Some(digest_hex)
            || self.ancestors.iter().any(|item| item == digest_hex)
    }

    pub fn to_canonical_ron_string(&self) -> PersistResult<String> {
        self.validate()?;
        to_canonical_ron_string(self)
    }

    pub fn from_ron_str(input: &str, context: &str) -> PersistResult<Self> {
        let lineage: Self = parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)?;
        lineage.validate()?;
        Ok(lineage)
    }

    pub fn from_ron_bytes(bytes: &[u8], context: &str) -> PersistResult<Self> {
        let lineage: Self = parse_ron_strict_bytes(bytes, context)?;
        lineage.validate()?;
        Ok(lineage)
    }

    pub fn from_preview(preview: &SlotPreview) -> PersistResult<Option<Self>> {
        let Some(raw) = preview.tags.get(SLOT_LINEAGE_TAG) else {
            return Ok(None);
        };
        let lineage = Self::from_ron_str(raw, SLOT_LINEAGE_TAG)?;
        Ok(Some(lineage))
    }

    pub fn stamp_into_preview(&self, preview: &mut SlotPreview) -> PersistResult<()> {
        let encoded = self.to_canonical_ron_string()?;
        if let Some(existing) = preview.tags.get_mut(SLOT_LINEAGE_TAG) {
            existing.clear();
            existing.push_str(&encoded);
        } else {
            preview.tags.insert(String::from(SLOT_LINEAGE_TAG), encoded);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudSlotSnapshot {
    pub slot_name: String,
    pub content_digest_hex: String,
    pub schema_version: u32,
    pub logical_version: u64,
    pub byte_len: usize,
    pub lineage: SaveLineage,
    pub preview: SlotPreview,
}

impl CloudSlotSnapshot {
    pub fn from_envelope_bytes(slot_name: impl Into<String>, bytes: &[u8]) -> PersistResult<Self> {
        let slot_name = slot_name.into();
        validate_slot_name(&slot_name)?;
        let (header, content_digest, total_bytes) =
            verify_envelope_integrity_without_hex(bytes, DEFAULT_MAX_PAYLOAD_BYTES)?;
        let logical_version = header
            .preview
            .tags
            .get(SLOT_LOGICAL_VERSION_TAG)
            .and_then(|raw| raw.parse::<u64>().ok())
            .unwrap_or(0);
        let lineage = SaveLineage::from_preview(&header.preview)?.unwrap_or_default();
        Ok(Self {
            slot_name,
            content_digest_hex: encode_hex(&content_digest),
            schema_version: header.schema_version,
            logical_version,
            byte_len: total_bytes,
            lineage,
            preview: header.preview,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloudSyncDecision {
    AlreadySynced,
    FastForwardRemote,
    FastForwardLocal,
    TrueConflict,
}

#[must_use]
pub fn evaluate_cloud_sync(
    local: &CloudSlotSnapshot,
    remote: &CloudSlotSnapshot,
) -> CloudSyncDecision {
    if local.content_digest_hex == remote.content_digest_hex {
        return CloudSyncDecision::AlreadySynced;
    }

    let remote_descends_from_local = remote.lineage.contains_ancestor(&local.content_digest_hex);
    let local_descends_from_remote = local.lineage.contains_ancestor(&remote.content_digest_hex);

    match (remote_descends_from_local, local_descends_from_remote) {
        (true, false) => CloudSyncDecision::FastForwardRemote,
        (false, true) => CloudSyncDecision::FastForwardLocal,
        _ => CloudSyncDecision::TrueConflict,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictSideSummary {
    pub label: String,
    pub playtime_ticks: u64,
    pub logical_version: u64,
    pub lamport_clock: u64,
    pub saved_epoch_secs: u64,
    pub schema_version: u32,
    pub device_id: String,
}

impl ConflictSideSummary {
    #[must_use]
    pub fn from_snapshot(snapshot: &CloudSlotSnapshot) -> Self {
        Self {
            label: snapshot.preview.label.clone(),
            playtime_ticks: snapshot.preview.playtime_ticks,
            logical_version: snapshot.logical_version,
            lamport_clock: snapshot.lineage.lamport_clock,
            saved_epoch_secs: snapshot.preview.saved_epoch_secs,
            schema_version: snapshot.schema_version,
            device_id: snapshot.lineage.device_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictRecommendation {
    KeepLocal,
    AcceptRemote,
    ManualChoice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictComparison {
    pub slot_name: String,
    pub local: ConflictSideSummary,
    pub remote: ConflictSideSummary,
    pub playtime_delta_ticks: i128,
    pub recommended_choice: ConflictRecommendation,
}

impl ConflictComparison {
    #[must_use]
    pub fn from_snapshots(local: &CloudSlotSnapshot, remote: &CloudSlotSnapshot) -> Self {
        let local_summary = ConflictSideSummary::from_snapshot(local);
        let remote_summary = ConflictSideSummary::from_snapshot(remote);
        let playtime_delta_ticks =
            i128::from(remote_summary.playtime_ticks) - i128::from(local_summary.playtime_ticks);
        let recommended_choice = if remote_summary.playtime_ticks > local_summary.playtime_ticks {
            ConflictRecommendation::AcceptRemote
        } else if local_summary.playtime_ticks > remote_summary.playtime_ticks {
            ConflictRecommendation::KeepLocal
        } else if remote_summary.lamport_clock > local_summary.lamport_clock {
            ConflictRecommendation::AcceptRemote
        } else if local_summary.lamport_clock > remote_summary.lamport_clock {
            ConflictRecommendation::KeepLocal
        } else {
            ConflictRecommendation::ManualChoice
        };

        Self {
            slot_name: local.slot_name.clone(),
            local: local_summary,
            remote: remote_summary,
            playtime_delta_ticks,
            recommended_choice,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictResolution {
    KeepLocal,
    AcceptRemote,
    KeepBothForkNewSlot { new_slot_name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedCloudConflict {
    pub slot_name: String,
    pub conflict_path: PathBuf,
    pub remote_snapshot: CloudSlotSnapshot,
    pub comparison: ConflictComparison,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictResolutionReport {
    pub slot_name: String,
    pub resolution: ConflictResolution,
    pub resulting_lineage: SaveLineage,
    pub resulting_digest_hex: String,
    pub forked_slot_name: Option<String>,
    pub forked_digest_hex: Option<String>,
    pub cleared_conflict_files: Vec<PathBuf>,
    pub upload_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudSyncSlotOutcome {
    pub slot_name: String,
    pub decision: CloudSyncDecision,
    pub uploaded_to_remote: bool,
    pub applied_remote_to_local: bool,
    pub staged_conflict: Option<StagedCloudConflict>,
}

pub trait CloudSyncAdapter {
    fn list_remote_slots(&self) -> PersistResult<Vec<String>>;

    fn fetch_remote_envelope(&self, slot_name: &str) -> PersistResult<Option<Vec<u8>>>;

    fn upload_local_envelope(
        &mut self,
        slot_name: &str,
        envelope_bytes: &[u8],
    ) -> PersistResult<()>;
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InMemoryCloudSyncAdapter {
    slots: BTreeMap<String, Vec<u8>>,
}

impl InMemoryCloudSyncAdapter {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: BTreeMap::new(),
        }
    }

    pub fn seed_remote_envelope(
        &mut self,
        slot_name: impl Into<String>,
        envelope_bytes: Vec<u8>,
    ) -> PersistResult<()> {
        let slot_name = slot_name.into();
        validate_slot_name(&slot_name)?;
        let _ = verify_envelope_integrity(&envelope_bytes)?;
        self.slots.insert(slot_name, envelope_bytes);
        Ok(())
    }

    #[must_use]
    pub fn remote_envelope(&self, slot_name: &str) -> Option<&[u8]> {
        self.slots.get(slot_name).map(Vec::as_slice)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}

impl CloudSyncAdapter for InMemoryCloudSyncAdapter {
    fn list_remote_slots(&self) -> PersistResult<Vec<String>> {
        Ok(self.slots.keys().cloned().collect())
    }

    fn fetch_remote_envelope(&self, slot_name: &str) -> PersistResult<Option<Vec<u8>>> {
        validate_slot_name(slot_name)?;
        Ok(self.slots.get(slot_name).cloned())
    }

    fn upload_local_envelope(
        &mut self,
        slot_name: &str,
        envelope_bytes: &[u8],
    ) -> PersistResult<()> {
        validate_slot_name(slot_name)?;
        let _ = verify_envelope_integrity(envelope_bytes)?;
        self.slots
            .insert(slot_name.to_owned(), envelope_bytes.to_vec());
        Ok(())
    }
}

pub fn validate_device_id(device_id: &str) -> PersistResult<()> {
    if device_id.is_empty() || device_id.len() > MAX_DEVICE_ID_LEN {
        return Err(PersistError::MalformedPayload(format!(
            "invalid device_id length: {device_id:?}"
        )));
    }
    if !device_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(PersistError::MalformedPayload(format!(
            "invalid device_id characters: {device_id:?}"
        )));
    }
    Ok(())
}

#[must_use]
pub fn conflicts_dir_for(root: &Path) -> PathBuf {
    root.join(CONFLICTS_DIR_NAME)
}

pub fn conflict_file_name(
    slot_name: &str,
    remote_device_id: &str,
    remote_clock: u64,
) -> PersistResult<String> {
    validate_slot_name(slot_name)?;
    validate_device_id(remote_device_id)?;
    let name =
        format!("{slot_name}.conflict.{remote_device_id}.{remote_clock}{CONFLICT_FILE_EXTENSION}");
    let mut components = Path::new(&name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(name),
        _ => Err(PersistError::InvalidSlotName(slot_name.to_owned())),
    }
}

pub fn conflict_file_path(
    root: &Path,
    slot_name: &str,
    remote_device_id: &str,
    remote_clock: u64,
) -> PersistResult<PathBuf> {
    let file_name = conflict_file_name(slot_name, remote_device_id, remote_clock)?;
    let dir = conflicts_dir_for(root);
    let resolved = dir.join(&file_name);
    if resolved.parent() != Some(dir.as_path()) {
        return Err(PersistError::InvalidSlotName(slot_name.to_owned()));
    }
    Ok(resolved)
}

pub fn list_conflict_files_for_slot(root: &Path, slot_name: &str) -> PersistResult<Vec<PathBuf>> {
    validate_slot_name(slot_name)?;
    let dir = conflicts_dir_for(root);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let prefix = format!("{slot_name}.conflict.");
    let entries = fs::read_dir(&dir).map_err(|err| PersistError::io("read_dir", &dir, err))?;
    let mut file_names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| PersistError::io("read_dir_entry", &dir, err))?;
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if name_str.starts_with(&prefix) && name_str.ends_with(CONFLICT_FILE_EXTENSION) {
            file_names.push(name_str.to_owned());
        }
    }
    file_names.sort();
    Ok(file_names.into_iter().map(|name| dir.join(name)).collect())
}

pub fn has_pending_conflicts(root: &Path, slot_name: &str) -> PersistResult<bool> {
    Ok(!list_conflict_files_for_slot(root, slot_name)?.is_empty())
}

fn push_unique_bounded(ancestors: &mut Vec<String>, candidate: &str) {
    if candidate.is_empty() || ancestors.len() >= MAX_LINEAGE_ANCESTORS {
        return;
    }
    if !ancestors.iter().any(|existing| existing == candidate) {
        ancestors.push(candidate.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        CloudSlotSnapshot, CloudSyncDecision, ConflictComparison, ConflictRecommendation,
        MAX_LINEAGE_ANCESTORS, SaveLineage, conflict_file_name, evaluate_cloud_sync,
    };
    use crate::envelope::SlotPreview;
    use crate::error::PersistError;

    fn make_snapshot(
        slot_name: &str,
        digest_hex: &str,
        lineage: SaveLineage,
        playtime_ticks: u64,
        saved_epoch_secs: u64,
    ) -> CloudSlotSnapshot {
        CloudSlotSnapshot {
            slot_name: slot_name.to_owned(),
            content_digest_hex: digest_hex.to_owned(),
            schema_version: 1,
            logical_version: lineage.lamport_clock,
            byte_len: 128,
            lineage,
            preview: SlotPreview {
                label: format!("save_{slot_name}"),
                playtime_ticks,
                saved_epoch_secs,
                tags: BTreeMap::new(),
            },
        }
    }

    #[test]
    fn lineage_advances_and_truncates_at_eight_generations() {
        let Ok(mut lineage) = SaveLineage::genesis("dev_a001") else {
            panic!("genesis failed");
        };
        assert_eq!(lineage.lamport_clock, 1);
        assert!(lineage.parent_digest_hex.is_none());
        assert!(lineage.ancestors.is_empty());

        for step in 1..=10_u64 {
            let digest = format!("{step:064x}");
            let Ok(next) = lineage.advance("dev_a001", digest) else {
                panic!("advance failed");
            };
            lineage = next;
        }

        assert_eq!(lineage.lamport_clock, 11);
        assert_eq!(lineage.ancestors.len(), MAX_LINEAGE_ANCESTORS);
        assert_eq!(
            lineage.parent_digest_hex.as_deref(),
            Some(format!("{:064x}", 10_u64).as_str())
        );
        assert_eq!(lineage.ancestors[0], format!("{:064x}", 10_u64));
        assert_eq!(lineage.ancestors[7], format!("{:064x}", 3_u64));
        assert!(!lineage.contains_ancestor(&format!("{:064x}", 2_u64)));
        assert!(!lineage.contains_ancestor(&format!("{:064x}", 1_u64)));
    }

    #[test]
    fn lineage_canonical_ron_roundtrip_and_unknown_field_rejection() {
        let Ok(base) = SaveLineage::genesis("pc_alpha") else {
            panic!("genesis failed");
        };
        let Ok(next) = base.advance("pc_alpha", "a".repeat(64)) else {
            panic!("advance failed");
        };
        let Ok(ron_text) = next.to_canonical_ron_string() else {
            panic!("canonical ron encode failed");
        };
        let Ok(decoded) = SaveLineage::from_ron_str(&ron_text, "lineage") else {
            panic!("canonical ron decode failed");
        };
        assert_eq!(decoded, next);
        let Ok(reencoded) = decoded.to_canonical_ron_string() else {
            panic!("reencode failed");
        };
        assert_eq!(ron_text, reencoded);

        let unknown_field_ron = r#"(
            device_id: "pc_alpha",
            lamport_clock: 2,
            parent_digest_hex: None,
            ancestors: [],
            rogue_field: 42,
        )"#;
        assert!(matches!(
            SaveLineage::from_ron_str(unknown_field_ron, "lineage"),
            Err(PersistError::RonDecode { .. })
        ));
    }

    #[test]
    fn evaluate_cloud_sync_covers_all_four_decisions_and_ignores_mtime() {
        let Ok(base) = SaveLineage::genesis("dev_a") else {
            panic!("genesis failed");
        };
        let d1 = "1".repeat(64);
        let d2_local = "2".repeat(64);
        let d2_remote = "3".repeat(64);

        let snap_base = make_snapshot("slot_1", &d1, base.clone(), 100, 1_000);
        assert_eq!(
            evaluate_cloud_sync(&snap_base, &snap_base),
            CloudSyncDecision::AlreadySynced
        );

        let Ok(remote_ff_lineage) = base.advance("dev_b", &d1) else {
            panic!("advance remote failed");
        };
        let snap_remote_ff = make_snapshot("slot_1", &d2_remote, remote_ff_lineage, 250, 900);
        assert_eq!(
            evaluate_cloud_sync(&snap_base, &snap_remote_ff),
            CloudSyncDecision::FastForwardRemote
        );
        assert_eq!(
            evaluate_cloud_sync(&snap_remote_ff, &snap_base),
            CloudSyncDecision::FastForwardLocal
        );

        let Ok(local_fork_lineage) = base.advance("dev_a", &d1) else {
            panic!("advance local failed");
        };
        let snap_local_older_mtime =
            make_snapshot("slot_1", &d2_local, local_fork_lineage.clone(), 180, 500);
        let snap_local_newer_mtime =
            make_snapshot("slot_1", &d2_local, local_fork_lineage, 180, 9_999);
        assert_eq!(
            evaluate_cloud_sync(&snap_local_older_mtime, &snap_remote_ff),
            CloudSyncDecision::TrueConflict
        );
        assert_eq!(
            evaluate_cloud_sync(&snap_local_newer_mtime, &snap_remote_ff),
            CloudSyncDecision::TrueConflict
        );

        let comparison =
            ConflictComparison::from_snapshots(&snap_local_newer_mtime, &snap_remote_ff);
        assert_eq!(comparison.playtime_delta_ticks, 70);
        assert_eq!(
            comparison.recommended_choice,
            ConflictRecommendation::AcceptRemote
        );
    }

    #[test]
    fn conflict_file_name_formats_deterministically_and_blocks_traversal() {
        let Ok(name) = conflict_file_name("slot_1", "dev_b99", 14) else {
            panic!("conflict_file_name failed");
        };
        assert_eq!(name, "slot_1.conflict.dev_b99.14.ubnd");
        assert!(conflict_file_name("../escape", "dev_b", 1).is_err());
        assert!(conflict_file_name("slot_1", "../evil", 1).is_err());
    }
}

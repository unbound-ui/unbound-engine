use std::fmt;

use unbound_engine_assets::{ActiveModRecord, ModStackSnapshot};
use unbound_engine_input::{
    REPLAY_MAX_ACTIVE_MODS, ReplayHeader, ReplayModEntryFingerprint, ReplayModMismatchKind,
    ReplayModMismatchPolicy, ReplayModMismatchReport, ReplayModStackFingerprint,
    compare_replay_mod_fingerprints, validate_replay_mod_id, validate_replay_mod_version,
};
use unbound_engine_persist::{
    MAX_ACTIVE_MODS, ModCompatibilityReport, ModFingerprintEntry, ModMismatchKind,
    ModMismatchPolicy, ModStackFingerprint, SlotPreview, compare_mod_fingerprints,
    parse_digest_hex_32, validate_mod_id, validate_mod_version,
};

/// 跨子系统 Mod 失配处理策略，统一对齐持久化层（SaveGame）与输入重放层（`.replay`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EngineModMismatchPolicy {
    #[default]
    Strict,
    Warn,
}

impl EngineModMismatchPolicy {
    #[must_use]
    pub const fn to_persist_policy(self) -> ModMismatchPolicy {
        match self {
            Self::Strict => ModMismatchPolicy::Strict,
            Self::Warn => ModMismatchPolicy::Warn,
        }
    }

    #[must_use]
    pub const fn to_replay_policy(self) -> ReplayModMismatchPolicy {
        match self {
            Self::Strict => ReplayModMismatchPolicy::Strict,
            Self::Warn => ReplayModMismatchPolicy::Warn,
        }
    }
}

impl From<EngineModMismatchPolicy> for ModMismatchPolicy {
    fn from(value: EngineModMismatchPolicy) -> Self {
        value.to_persist_policy()
    }
}

impl From<EngineModMismatchPolicy> for ReplayModMismatchPolicy {
    fn from(value: EngineModMismatchPolicy) -> Self {
        value.to_replay_policy()
    }
}

impl From<ModMismatchPolicy> for EngineModMismatchPolicy {
    fn from(value: ModMismatchPolicy) -> Self {
        match value {
            ModMismatchPolicy::Strict => Self::Strict,
            ModMismatchPolicy::Warn => Self::Warn,
        }
    }
}

impl From<ReplayModMismatchPolicy> for EngineModMismatchPolicy {
    fn from(value: ReplayModMismatchPolicy) -> Self {
        match value {
            ReplayModMismatchPolicy::Strict => Self::Strict,
            ReplayModMismatchPolicy::Warn => Self::Warn,
        }
    }
}

/// 跨子系统对齐的五类核心 Mod 失配诊断。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum EngineCoreModMismatch {
    MissingMod {
        mod_id: String,
        expected_version: String,
        expected_manifest_sha256: [u8; 32],
    },
    ExtraMod {
        mod_id: String,
        actual_version: String,
        actual_manifest_sha256: [u8; 32],
    },
    VersionMismatch {
        mod_id: String,
        expected_version: String,
        actual_version: String,
    },
    ManifestDigestMismatch {
        mod_id: String,
        expected_manifest_sha256: [u8; 32],
        actual_manifest_sha256: [u8; 32],
    },
    VfsSnapshotHashMismatch {
        expected_vfs_snapshot_blake3: [u8; 32],
        actual_vfs_snapshot_blake3: [u8; 32],
    },
}

impl EngineCoreModMismatch {
    #[must_use]
    pub fn from_persist(kind: &ModMismatchKind) -> Self {
        match kind {
            ModMismatchKind::MissingMod {
                mod_id,
                expected_version,
                expected_manifest_sha256,
            } => Self::MissingMod {
                mod_id: mod_id.clone(),
                expected_version: expected_version.clone(),
                expected_manifest_sha256: *expected_manifest_sha256,
            },
            ModMismatchKind::ExtraMod {
                mod_id,
                actual_version,
                actual_manifest_sha256,
            } => Self::ExtraMod {
                mod_id: mod_id.clone(),
                actual_version: actual_version.clone(),
                actual_manifest_sha256: *actual_manifest_sha256,
            },
            ModMismatchKind::VersionMismatch {
                mod_id,
                expected_version,
                actual_version,
            } => Self::VersionMismatch {
                mod_id: mod_id.clone(),
                expected_version: expected_version.clone(),
                actual_version: actual_version.clone(),
            },
            ModMismatchKind::ManifestDigestMismatch {
                mod_id,
                expected_manifest_sha256,
                actual_manifest_sha256,
            } => Self::ManifestDigestMismatch {
                mod_id: mod_id.clone(),
                expected_manifest_sha256: *expected_manifest_sha256,
                actual_manifest_sha256: *actual_manifest_sha256,
            },
            ModMismatchKind::VfsSnapshotHashMismatch {
                expected_vfs_snapshot_blake3,
                actual_vfs_snapshot_blake3,
            } => Self::VfsSnapshotHashMismatch {
                expected_vfs_snapshot_blake3: *expected_vfs_snapshot_blake3,
                actual_vfs_snapshot_blake3: *actual_vfs_snapshot_blake3,
            },
        }
    }

    #[must_use]
    pub fn from_replay(kind: &ReplayModMismatchKind) -> Option<Self> {
        match kind {
            ReplayModMismatchKind::MissingMod {
                mod_id,
                expected_version,
                expected_manifest_sha256,
                ..
            } => Some(Self::MissingMod {
                mod_id: mod_id.clone(),
                expected_version: expected_version.clone(),
                expected_manifest_sha256: *expected_manifest_sha256,
            }),
            ReplayModMismatchKind::ExtraMod {
                mod_id,
                actual_version,
                actual_manifest_sha256,
                ..
            } => Some(Self::ExtraMod {
                mod_id: mod_id.clone(),
                actual_version: actual_version.clone(),
                actual_manifest_sha256: *actual_manifest_sha256,
            }),
            ReplayModMismatchKind::VersionMismatch {
                mod_id,
                expected_version,
                actual_version,
            } => Some(Self::VersionMismatch {
                mod_id: mod_id.clone(),
                expected_version: expected_version.clone(),
                actual_version: actual_version.clone(),
            }),
            ReplayModMismatchKind::ManifestDigestMismatch {
                mod_id,
                expected_manifest_sha256,
                actual_manifest_sha256,
            } => Some(Self::ManifestDigestMismatch {
                mod_id: mod_id.clone(),
                expected_manifest_sha256: *expected_manifest_sha256,
                actual_manifest_sha256: *actual_manifest_sha256,
            }),
            ReplayModMismatchKind::LoadOrderMismatch { .. } => None,
            ReplayModMismatchKind::VfsSnapshotHashMismatch {
                expected_vfs_snapshot_blake3,
                actual_vfs_snapshot_blake3,
            } => Some(Self::VfsSnapshotHashMismatch {
                expected_vfs_snapshot_blake3: *expected_vfs_snapshot_blake3,
                actual_vfs_snapshot_blake3: *actual_vfs_snapshot_blake3,
            }),
        }
    }
}

/// 统一有序 Mod 条目描述符（保留加载顺序语义，可直接派生持久化与重放双端指纹）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineModDescriptor {
    pub mod_id: String,
    pub version: String,
    pub manifest_sha256: [u8; 32],
}

impl EngineModDescriptor {
    pub fn new(
        mod_id: impl Into<String>,
        version: impl Into<String>,
        manifest_sha256: [u8; 32],
    ) -> Result<Self, ModBridgeError> {
        let entry = Self {
            mod_id: mod_id.into(),
            version: version.into(),
            manifest_sha256,
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn from_hex(
        mod_id: impl Into<String>,
        version: impl Into<String>,
        manifest_sha256_hex: &str,
    ) -> Result<Self, ModBridgeError> {
        let manifest_sha256 = parse_digest_hex_32(manifest_sha256_hex, "manifest_sha256")
            .map_err(|err| ModBridgeError::InvalidDescriptor(err.to_string()))?;
        Self::new(mod_id, version, manifest_sha256)
    }

    pub fn from_active_record(record: &ActiveModRecord) -> Result<Self, ModBridgeError> {
        let manifest_sha256 = parse_digest_hex_32(&record.manifest_sha256, "manifest_sha256")
            .map_err(|err| ModBridgeError::InvalidDescriptor(err.to_string()))?;
        Self::new(
            record.id.as_str(),
            record.version.to_string(),
            manifest_sha256,
        )
    }

    pub fn validate(&self) -> Result<(), ModBridgeError> {
        validate_mod_id(&self.mod_id)
            .map_err(|err| ModBridgeError::InvalidDescriptor(err.to_string()))?;
        validate_replay_mod_id(&self.mod_id)
            .map_err(|err| ModBridgeError::InvalidDescriptor(err.to_string()))?;
        validate_mod_version(&self.version)
            .map_err(|err| ModBridgeError::InvalidDescriptor(err.to_string()))?;
        validate_replay_mod_version(&self.version)
            .map_err(|err| ModBridgeError::InvalidDescriptor(err.to_string()))?;
        Ok(())
    }
}

/// 统一有序 Mod 栈描述符：作为 L3 门面层的单一真相源，同步派生 `persist` 与 `input` 双端指纹。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineModStackDescriptor {
    pub active_mods: Vec<EngineModDescriptor>,
    pub vfs_snapshot_blake3: [u8; 32],
}

impl EngineModStackDescriptor {
    pub fn new(
        active_mods: Vec<EngineModDescriptor>,
        vfs_snapshot_blake3: [u8; 32],
    ) -> Result<Self, ModBridgeError> {
        let descriptor = Self {
            active_mods,
            vfs_snapshot_blake3,
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    #[must_use]
    pub const fn vanilla(vfs_snapshot_blake3: [u8; 32]) -> Self {
        Self {
            active_mods: Vec::new(),
            vfs_snapshot_blake3,
        }
    }

    pub fn from_assets_snapshot(snapshot: &ModStackSnapshot) -> Result<Self, ModBridgeError> {
        let mut active_mods = Vec::with_capacity(snapshot.active_mods.len());
        for record in &snapshot.active_mods {
            active_mods.push(EngineModDescriptor::from_active_record(record)?);
        }
        Self::new(active_mods, snapshot.vfs_snapshot_blake3)
    }

    pub fn from_replay_fingerprint(
        fingerprint: &ReplayModStackFingerprint,
    ) -> Result<Self, ModBridgeError> {
        fingerprint
            .validate()
            .map_err(|err| ModBridgeError::Input(err.to_string()))?;
        let mut active_mods = Vec::with_capacity(fingerprint.active_mods.len());
        for entry in &fingerprint.active_mods {
            active_mods.push(EngineModDescriptor {
                mod_id: entry.mod_id.clone(),
                version: entry.version.clone(),
                manifest_sha256: entry.manifest_sha256,
            });
        }
        Self::new(active_mods, fingerprint.vfs_snapshot_blake3)
    }

    pub fn from_persist_fingerprint(
        fingerprint: &ModStackFingerprint,
    ) -> Result<Self, ModBridgeError> {
        fingerprint
            .validate()
            .map_err(|err| ModBridgeError::Persist(err.to_string()))?;
        let mut active_mods = Vec::with_capacity(fingerprint.active_mods.len());
        for entry in &fingerprint.active_mods {
            active_mods.push(EngineModDescriptor {
                mod_id: entry.id.clone(),
                version: entry.version.clone(),
                manifest_sha256: entry.manifest_sha256,
            });
        }
        Self::new(active_mods, fingerprint.vfs_snapshot_blake3)
    }

    #[must_use]
    pub fn is_vanilla(&self) -> bool {
        self.active_mods.is_empty()
    }

    #[must_use]
    pub fn active_mod_count(&self) -> usize {
        self.active_mods.len()
    }

    pub fn validate(&self) -> Result<(), ModBridgeError> {
        let max_mods = MAX_ACTIVE_MODS.min(REPLAY_MAX_ACTIVE_MODS);
        if self.active_mods.len() > max_mods {
            return Err(ModBridgeError::InvalidDescriptor(format!(
                "active_mods count {} exceeds cross-subsystem limit ({max_mods})",
                self.active_mods.len()
            )));
        }
        for (idx, entry) in self.active_mods.iter().enumerate() {
            entry.validate()?;
            for prev in &self.active_mods[..idx] {
                if prev.mod_id == entry.mod_id {
                    return Err(ModBridgeError::InvalidDescriptor(format!(
                        "duplicate mod id {:?} in EngineModStackDescriptor",
                        entry.mod_id
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn to_persist_fingerprint(&self) -> Result<ModStackFingerprint, ModBridgeError> {
        self.validate()?;
        let mut entries = Vec::with_capacity(self.active_mods.len());
        for entry in &self.active_mods {
            entries.push(ModFingerprintEntry {
                id: entry.mod_id.clone(),
                version: entry.version.clone(),
                manifest_sha256: entry.manifest_sha256,
            });
        }
        entries.sort_by(|lhs, rhs| lhs.id.cmp(&rhs.id));
        ModStackFingerprint::new(entries, self.vfs_snapshot_blake3)
            .map_err(|err| ModBridgeError::Persist(err.to_string()))
    }

    pub fn to_replay_fingerprint(&self) -> Result<ReplayModStackFingerprint, ModBridgeError> {
        self.validate()?;
        let mut entries = Vec::with_capacity(self.active_mods.len());
        for entry in &self.active_mods {
            entries.push(ReplayModEntryFingerprint {
                mod_id: entry.mod_id.clone(),
                version: entry.version.clone(),
                manifest_sha256: entry.manifest_sha256,
            });
        }
        ReplayModStackFingerprint::new(entries, self.vfs_snapshot_blake3)
            .map_err(|err| ModBridgeError::Input(err.to_string()))
    }

    pub fn derive_fingerprints(&self) -> Result<EngineModFingerprintPair, ModBridgeError> {
        let persist = self.to_persist_fingerprint()?;
        let replay = self.to_replay_fingerprint()?;
        Ok(EngineModFingerprintPair { persist, replay })
    }
}

/// 由同一有序 Mod 栈同步派生的持久化层与输入重放层指纹对。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineModFingerprintPair {
    pub persist: ModStackFingerprint,
    pub replay: ReplayModStackFingerprint,
}

impl EngineModFingerprintPair {
    #[must_use]
    pub fn vanilla(vfs_snapshot_blake3: [u8; 32]) -> Self {
        Self {
            persist: ModStackFingerprint::vanilla(vfs_snapshot_blake3),
            replay: ReplayModStackFingerprint::vanilla(vfs_snapshot_blake3),
        }
    }

    pub fn from_assets_snapshot(snapshot: &ModStackSnapshot) -> Result<Self, ModBridgeError> {
        derive_mod_fingerprints_from_snapshot(snapshot)
    }

    #[must_use]
    pub fn is_vanilla(&self) -> bool {
        self.persist.is_vanilla() && self.replay.is_vanilla()
    }

    pub fn stamp_into_preview(&self, preview: &mut SlotPreview) -> Result<(), ModBridgeError> {
        self.persist
            .stamp_into_preview(preview)
            .map_err(|err| ModBridgeError::Persist(err.to_string()))
    }

    #[must_use]
    pub fn attach_to_replay_header(&self, header: ReplayHeader) -> ReplayHeader {
        header.with_mod_fingerprint(self.replay.clone())
    }

    pub fn verify_equivalence(&self) -> Result<bool, ModBridgeError> {
        verify_fingerprint_pair_equivalence(&self.persist, &self.replay)
    }
}

/// 跨子系统 Mod 兼容性联合报告：汇总 SaveGame 与 `.replay` 的裁决与五类失配对齐状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossSubsystemModReport {
    pub persist_report: ModCompatibilityReport,
    pub replay_report: ReplayModMismatchReport,
    pub persist_compatible: bool,
    pub replay_compatible: bool,
    pub verdict_consistent: bool,
    pub five_kind_diagnostics_aligned: bool,
    pub legacy_baseline: bool,
}

impl CrossSubsystemModReport {
    #[must_use]
    pub const fn is_compatible(&self) -> bool {
        self.persist_compatible && self.replay_compatible
    }

    #[must_use]
    pub fn has_load_order_mismatch(&self) -> bool {
        self.replay_report
            .mismatches
            .iter()
            .any(|kind| matches!(kind, ReplayModMismatchKind::LoadOrderMismatch { .. }))
    }

    #[must_use]
    pub fn core_mismatches(&self) -> Vec<EngineCoreModMismatch> {
        let mut out: Vec<EngineCoreModMismatch> = self
            .persist_report
            .mismatches
            .iter()
            .map(EngineCoreModMismatch::from_persist)
            .collect();
        out.sort();
        out
    }

    pub fn enforce(&self, policy: EngineModMismatchPolicy) -> Result<(), ModBridgeError> {
        let persist_res = self.persist_report.enforce(policy.to_persist_policy());
        let replay_res = self.replay_report.enforce(policy.to_replay_policy());
        if persist_res.is_err() || replay_res.is_err() {
            return Err(ModBridgeError::CrossSubsystemIncompatible(Box::new(
                self.clone(),
            )));
        }
        Ok(())
    }
}

impl fmt::Display for CrossSubsystemModReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cross-subsystem mod report (persist_compatible={}, replay_compatible={}, verdict_consistent={}, five_kind_aligned={}): persist=[{}], replay=[{}]",
            self.persist_compatible,
            self.replay_compatible,
            self.verdict_consistent,
            self.five_kind_diagnostics_aligned,
            self.persist_report,
            self.replay_report
        )
    }
}

/// 跨子系统 Mod 桥接错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModBridgeError {
    InvalidDescriptor(String),
    Persist(String),
    Input(String),
    CrossSubsystemIncompatible(Box<CrossSubsystemModReport>),
}

impl fmt::Display for ModBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDescriptor(msg) => write!(f, "invalid mod stack descriptor: {msg}"),
            Self::Persist(msg) => write!(f, "persist mod fingerprint error: {msg}"),
            Self::Input(msg) => write!(f, "input replay mod fingerprint error: {msg}"),
            Self::CrossSubsystemIncompatible(report) => write!(f, "{report}"),
        }
    }
}

impl std::error::Error for ModBridgeError {}

/// 直接从资产层 `ModStackSnapshot` 同步派生持久化层与重放层双端指纹（零中间映射分配）。
pub fn derive_mod_fingerprints_from_snapshot(
    snapshot: &ModStackSnapshot,
) -> Result<EngineModFingerprintPair, ModBridgeError> {
    let count = snapshot.active_mods.len();
    let max_mods = MAX_ACTIVE_MODS.min(REPLAY_MAX_ACTIVE_MODS);
    if count > max_mods {
        return Err(ModBridgeError::InvalidDescriptor(format!(
            "active_mods count {count} exceeds cross-subsystem limit ({max_mods})"
        )));
    }

    let mut persist_entries = Vec::with_capacity(count);
    let mut replay_entries = Vec::with_capacity(count);

    for record in &snapshot.active_mods {
        let mod_id = record.id.as_str();
        let version = record.version.to_string();
        let manifest_sha256 = parse_digest_hex_32(&record.manifest_sha256, "manifest_sha256")
            .map_err(|err| ModBridgeError::InvalidDescriptor(err.to_string()))?;

        persist_entries.push(ModFingerprintEntry {
            id: mod_id.to_owned(),
            version: version.clone(),
            manifest_sha256,
        });
        replay_entries.push(ReplayModEntryFingerprint {
            mod_id: mod_id.to_owned(),
            version,
            manifest_sha256,
        });
    }

    persist_entries.sort_by(|lhs, rhs| lhs.id.cmp(&rhs.id));
    let persist = ModStackFingerprint::new(persist_entries, snapshot.vfs_snapshot_blake3)
        .map_err(|err| ModBridgeError::Persist(err.to_string()))?;
    let replay = ReplayModStackFingerprint::new(replay_entries, snapshot.vfs_snapshot_blake3)
        .map_err(|err| ModBridgeError::Input(err.to_string()))?;

    Ok(EngineModFingerprintPair { persist, replay })
}

/// 校验一对 `persist` 与 `input` 指纹是否描述完全等价的 Mod 集合与 VFS 快照哈希。
pub fn verify_fingerprint_pair_equivalence(
    persist: &ModStackFingerprint,
    replay: &ReplayModStackFingerprint,
) -> Result<bool, ModBridgeError> {
    persist
        .validate()
        .map_err(|err| ModBridgeError::Persist(err.to_string()))?;
    replay
        .validate()
        .map_err(|err| ModBridgeError::Input(err.to_string()))?;

    if persist.vfs_snapshot_blake3 != replay.vfs_snapshot_blake3
        || persist.active_mods.len() != replay.active_mods.len()
    {
        return Ok(false);
    }

    for entry in &replay.active_mods {
        let Ok(idx) = persist
            .active_mods
            .binary_search_by(|candidate| candidate.id.as_str().cmp(entry.mod_id.as_str()))
        else {
            return Ok(false);
        };
        let matched = &persist.active_mods[idx];
        if matched.version != entry.version || matched.manifest_sha256 != entry.manifest_sha256 {
            return Ok(false);
        }
    }

    Ok(true)
}

/// 同步比对持久化层与重放层 Mod 指纹，并验证两者裁决及五类失配诊断是否严格一致。
pub fn compare_cross_subsystem_mod_fingerprints(
    saved_persist: Option<&ModStackFingerprint>,
    recorded_replay: Option<&ReplayModStackFingerprint>,
    current: Option<&EngineModFingerprintPair>,
) -> Result<CrossSubsystemModReport, ModBridgeError> {
    let persist_report =
        compare_mod_fingerprints(saved_persist, current.map(|pair| &pair.persist))
            .map_err(|err| ModBridgeError::Persist(err.to_string()))?;
    let replay_report =
        compare_replay_mod_fingerprints(recorded_replay, current.map(|pair| &pair.replay))
            .map_err(|err| ModBridgeError::Input(err.to_string()))?;

    let persist_compatible = persist_report.is_compatible();
    let replay_compatible = replay_report.is_compatible();
    let verdict_consistent = persist_compatible == replay_compatible;
    let five_kind_diagnostics_aligned =
        are_five_kind_diagnostics_aligned(&persist_report, &replay_report);
    let legacy_baseline = persist_report.legacy_baseline && replay_report.legacy_baseline;

    Ok(CrossSubsystemModReport {
        persist_report,
        replay_report,
        persist_compatible,
        replay_compatible,
        verdict_consistent,
        five_kind_diagnostics_aligned,
        legacy_baseline,
    })
}

/// 同步比对并按统一策略执行兼容性裁决（Strict 拦截，Warn 透传报告）。
pub fn check_cross_subsystem_mod_compatibility(
    saved_persist: Option<&ModStackFingerprint>,
    recorded_replay: Option<&ReplayModStackFingerprint>,
    current: Option<&EngineModFingerprintPair>,
    policy: EngineModMismatchPolicy,
) -> Result<CrossSubsystemModReport, ModBridgeError> {
    let report =
        compare_cross_subsystem_mod_fingerprints(saved_persist, recorded_replay, current)?;
    report.enforce(policy)?;
    Ok(report)
}

/// 直接从存档 `SlotPreview` 与重放 `ReplayHeader` 同步校验跨子系统 Mod 兼容性。
pub fn check_save_preview_and_replay_mod_compatibility(
    save_preview: &SlotPreview,
    replay_header: &ReplayHeader,
    current: Option<&EngineModFingerprintPair>,
    policy: EngineModMismatchPolicy,
) -> Result<CrossSubsystemModReport, ModBridgeError> {
    let saved_persist = ModStackFingerprint::from_preview(save_preview)
        .map_err(|err| ModBridgeError::Persist(err.to_string()))?;
    check_cross_subsystem_mod_compatibility(
        saved_persist.as_ref(),
        replay_header.mod_fingerprint.as_ref(),
        current,
        policy,
    )
}

fn are_five_kind_diagnostics_aligned(
    persist_report: &ModCompatibilityReport,
    replay_report: &ReplayModMismatchReport,
) -> bool {
    let mut persist_core: Vec<EngineCoreModMismatch> = persist_report
        .mismatches
        .iter()
        .map(EngineCoreModMismatch::from_persist)
        .collect();
    let mut replay_core: Vec<EngineCoreModMismatch> = replay_report
        .mismatches
        .iter()
        .filter_map(EngineCoreModMismatch::from_replay)
        .collect();
    persist_core.sort();
    replay_core.sort();
    persist_core == replay_core
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_core::Blake3Hasher;

    fn sample_digest(seed: u8) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&[seed, seed.wrapping_add(17), seed.wrapping_mul(3)]);
        hasher.finalize()
    }

    #[test]
    fn descriptor_derives_consistent_persist_and_replay_fingerprints() -> Result<(), ModBridgeError>
    {
        let descriptor = EngineModStackDescriptor::new(
            vec![
                EngineModDescriptor::new("zeta.overhaul", "1.2.0", sample_digest(1))?,
                EngineModDescriptor::new("alpha.core", "0.9.1", sample_digest(2))?,
            ],
            sample_digest(99),
        )?;

        let pair = descriptor.derive_fingerprints()?;
        assert!(pair.verify_equivalence()?);
        assert_eq!(pair.persist.active_mods[0].id, "alpha.core");
        assert_eq!(pair.persist.active_mods[1].id, "zeta.overhaul");
        assert_eq!(pair.replay.active_mods[0].mod_id, "zeta.overhaul");
        assert_eq!(pair.replay.active_mods[1].mod_id, "alpha.core");

        let report = check_cross_subsystem_mod_compatibility(
            Some(&pair.persist),
            Some(&pair.replay),
            Some(&pair),
            EngineModMismatchPolicy::Strict,
        )?;
        assert!(report.is_compatible());
        assert!(report.verdict_consistent);
        assert!(report.five_kind_diagnostics_aligned);
        assert!(!report.legacy_baseline);
        Ok(())
    }

    #[test]
    fn descriptor_rejects_duplicate_and_invalid_entries() {
        let valid_entry = EngineModDescriptor::new("alpha.mod", "1.0.0", sample_digest(1));
        assert!(valid_entry.is_ok());

        let invalid_id = EngineModDescriptor::new("InvalidUpper", "1.0.0", sample_digest(1));
        assert!(matches!(
            invalid_id,
            Err(ModBridgeError::InvalidDescriptor(_))
        ));

        let invalid_ver = EngineModDescriptor::new("alpha.mod", "v1.0", sample_digest(1));
        assert!(matches!(
            invalid_ver,
            Err(ModBridgeError::InvalidDescriptor(_))
        ));

        if let Ok(entry) = valid_entry {
            let dup = EngineModStackDescriptor::new(vec![entry.clone(), entry], sample_digest(9));
            assert!(matches!(dup, Err(ModBridgeError::InvalidDescriptor(_))));
        }
    }
}

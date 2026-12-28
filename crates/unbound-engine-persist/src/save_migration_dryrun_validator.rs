use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

pub const SAVE_MIGRATION_DRYRUN_VALIDATOR_STATE_DOMAIN: &[u8] =
    b"unbound.persist.save_migration_dryrun_validator.v1";

const DRYRUN_REPORT_HASH_DOMAIN: &[u8] =
    b"unbound.persist.save_migration_dryrun_validator.report.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MigrationFieldChangeKind {
    Added,
    Removed,
    Renamed,
    TypeChanged,
    DefaultBackfilled,
}

impl MigrationFieldChangeKind {
    #[must_use]
    const fn hash_tag(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Removed => 1,
            Self::Renamed => 2,
            Self::TypeChanged => 3,
            Self::DefaultBackfilled => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MigrationFieldChange {
    pub field_path: String,
    pub kind: MigrationFieldChangeKind,
    pub lossy: bool,
}

impl MigrationFieldChange {
    #[must_use]
    pub fn new(field_path: impl Into<String>, kind: MigrationFieldChangeKind, lossy: bool) -> Self {
        Self {
            field_path: field_path.into(),
            kind,
            lossy,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationStepSpec {
    pub from_version: u32,
    pub to_version: u32,
    pub reversible: bool,
    pub field_changes: Vec<MigrationFieldChange>,
    pub min_reserve_bytes: u64,
}

impl MigrationStepSpec {
    #[must_use]
    pub fn new(
        from_version: u32,
        to_version: u32,
        reversible: bool,
        min_reserve_bytes: u64,
        field_changes: Vec<MigrationFieldChange>,
    ) -> Self {
        Self {
            from_version,
            to_version,
            reversible,
            field_changes,
            min_reserve_bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RollbackRiskLevel {
    None,
    Low,
    Medium,
    High,
    Blocked,
}

impl RollbackRiskLevel {
    #[must_use]
    const fn hash_tag(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Blocked => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DryrunVerdict {
    Approved,
    ApprovedWithWarnings,
    Blocked,
}

impl DryrunVerdict {
    #[must_use]
    const fn hash_tag(self) -> u8 {
        match self {
            Self::Approved => 0,
            Self::ApprovedWithWarnings => 1,
            Self::Blocked => 2,
        }
    }

    #[must_use]
    pub const fn is_executable(self) -> bool {
        !matches!(self, Self::Blocked)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DryrunBlockReason {
    DisconnectedPath {
        stuck_at_version: u32,
        target_version: u32,
    },
    CycleDetected {
        cycle_versions: Vec<u32>,
    },
    InsufficientSpace {
        required_bytes: u64,
        available_bytes: u64,
        deficit_bytes: u64,
    },
    IrreversiblePolicyBlocked {
        irreversible_count: u32,
    },
    MaxHopsExceeded {
        actual_hops: u32,
        max_hops: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryrunPolicy {
    pub allow_irreversible: bool,
    pub max_hops: Option<u32>,
}

impl Default for DryrunPolicy {
    fn default() -> Self {
        Self {
            allow_irreversible: true,
            max_hops: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryrunStepSummary {
    pub from_version: u32,
    pub to_version: u32,
    pub reversible: bool,
    pub min_reserve_bytes: u64,
    pub field_changes: Vec<MigrationFieldChange>,
    pub lossy_change_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryrunAuditReport {
    pub source_version: u32,
    pub target_version: u32,
    pub verdict: DryrunVerdict,
    pub risk_level: RollbackRiskLevel,
    pub path_versions: Vec<u32>,
    pub steps: Vec<DryrunStepSummary>,
    pub irreversible_step_edges: Vec<(u32, u32)>,
    pub total_field_changes: u32,
    pub lossy_change_count: u32,
    pub peak_step_reserve_bytes: u64,
    pub total_required_reserve_bytes: u64,
    pub available_bytes: u64,
    pub remaining_bytes_after_reserve: u64,
    pub block_reasons: Vec<DryrunBlockReason>,
    pub warnings: Vec<String>,
    pub report_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DryrunValidatorError {
    SelfLoopStep { version: u32 },
    DuplicateStep { from_version: u32, to_version: u32 },
    EmptyFieldPath { from_version: u32, to_version: u32 },
}

impl fmt::Display for DryrunValidatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SelfLoopStep { version } => {
                write!(f, "migration step cannot be a self-loop on v{version}")
            }
            Self::DuplicateStep {
                from_version,
                to_version,
            } => write!(
                f,
                "duplicate migration step already registered for v{from_version} -> v{to_version}"
            ),
            Self::EmptyFieldPath {
                from_version,
                to_version,
            } => write!(
                f,
                "migration step v{from_version} -> v{to_version} contains an empty field_path"
            ),
        }
    }
}

impl std::error::Error for DryrunValidatorError {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SaveMigrationDryrunValidatorState {
    steps: BTreeMap<(u32, u32), MigrationStepSpec>,
}

#[derive(Debug, Clone, Default)]
pub struct SaveMigrationDryrunValidator {
    state: SaveMigrationDryrunValidatorState,
    pie_snapshot: Option<SaveMigrationDryrunValidatorState>,
}

impl SaveMigrationDryrunValidator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_step(
        &mut self,
        mut spec: MigrationStepSpec,
    ) -> Result<(), DryrunValidatorError> {
        if spec.from_version == spec.to_version {
            return Err(DryrunValidatorError::SelfLoopStep {
                version: spec.from_version,
            });
        }
        let key = (spec.from_version, spec.to_version);
        if self.state.steps.contains_key(&key) {
            return Err(DryrunValidatorError::DuplicateStep {
                from_version: spec.from_version,
                to_version: spec.to_version,
            });
        }

        let mut canonical_changes = BTreeSet::new();
        for change in spec.field_changes.drain(..) {
            if change.field_path.trim().is_empty() {
                return Err(DryrunValidatorError::EmptyFieldPath {
                    from_version: spec.from_version,
                    to_version: spec.to_version,
                });
            }
            let _ = canonical_changes.insert(change);
        }
        spec.field_changes = canonical_changes.into_iter().collect();

        let _ = self.state.steps.insert(key, spec);
        Ok(())
    }

    pub fn remove_step(&mut self, from_version: u32, to_version: u32) -> Option<MigrationStepSpec> {
        self.state.steps.remove(&(from_version, to_version))
    }

    #[must_use]
    pub fn step(&self, from_version: u32, to_version: u32) -> Option<&MigrationStepSpec> {
        self.state.steps.get(&(from_version, to_version))
    }

    #[must_use]
    pub fn step_count(&self) -> usize {
        self.state.steps.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state.steps.is_empty()
    }

    #[must_use]
    pub fn has_cycle(&self) -> bool {
        let adjacency = self.build_adjacency();
        let mut color: BTreeMap<u32, u8> = BTreeMap::new();
        let mut stack: Vec<u32> = Vec::new();
        for &node in adjacency.keys() {
            if color.get(&node).copied().unwrap_or(0) == 0
                && dfs_find_cycle(node, &adjacency, &mut color, &mut stack).is_some()
            {
                return true;
            }
        }
        false
    }

    #[must_use]
    pub fn detect_reachable_cycle(&self, start_version: u32) -> Option<Vec<u32>> {
        let adjacency = self.build_adjacency();
        let mut color: BTreeMap<u32, u8> = BTreeMap::new();
        let mut stack: Vec<u32> = Vec::new();
        dfs_find_cycle(start_version, &adjacency, &mut color, &mut stack)
    }

    #[must_use]
    pub fn dryrun(
        &self,
        source_version: u32,
        target_version: u32,
        available_bytes: u64,
    ) -> DryrunAuditReport {
        self.dryrun_with_policy(
            source_version,
            target_version,
            available_bytes,
            DryrunPolicy::default(),
        )
    }

    #[must_use]
    pub fn dryrun_with_policy(
        &self,
        source_version: u32,
        target_version: u32,
        available_bytes: u64,
        policy: DryrunPolicy,
    ) -> DryrunAuditReport {
        if source_version == target_version {
            return finalize_report(DryrunAuditReport {
                source_version,
                target_version,
                verdict: DryrunVerdict::Approved,
                risk_level: RollbackRiskLevel::None,
                path_versions: vec![source_version],
                steps: Vec::new(),
                irreversible_step_edges: Vec::new(),
                total_field_changes: 0,
                lossy_change_count: 0,
                peak_step_reserve_bytes: 0,
                total_required_reserve_bytes: 0,
                available_bytes,
                remaining_bytes_after_reserve: available_bytes,
                block_reasons: Vec::new(),
                warnings: Vec::new(),
                report_hash: [0_u8; 32],
            });
        }

        if let Some(cycle_versions) = self.detect_reachable_cycle(source_version) {
            return finalize_report(DryrunAuditReport {
                source_version,
                target_version,
                verdict: DryrunVerdict::Blocked,
                risk_level: RollbackRiskLevel::Blocked,
                path_versions: Vec::new(),
                steps: Vec::new(),
                irreversible_step_edges: Vec::new(),
                total_field_changes: 0,
                lossy_change_count: 0,
                peak_step_reserve_bytes: 0,
                total_required_reserve_bytes: 0,
                available_bytes,
                remaining_bytes_after_reserve: available_bytes,
                block_reasons: vec![DryrunBlockReason::CycleDetected { cycle_versions }],
                warnings: Vec::new(),
                report_hash: [0_u8; 32],
            });
        }

        let adjacency = self.build_adjacency();
        let Some(path_versions) =
            find_shortest_path_bfs(source_version, target_version, &adjacency)
        else {
            let stuck_at_version = furthest_reachable_version(source_version, &adjacency);
            return finalize_report(DryrunAuditReport {
                source_version,
                target_version,
                verdict: DryrunVerdict::Blocked,
                risk_level: RollbackRiskLevel::Blocked,
                path_versions: Vec::new(),
                steps: Vec::new(),
                irreversible_step_edges: Vec::new(),
                total_field_changes: 0,
                lossy_change_count: 0,
                peak_step_reserve_bytes: 0,
                total_required_reserve_bytes: 0,
                available_bytes,
                remaining_bytes_after_reserve: available_bytes,
                block_reasons: vec![DryrunBlockReason::DisconnectedPath {
                    stuck_at_version,
                    target_version,
                }],
                warnings: Vec::new(),
                report_hash: [0_u8; 32],
            });
        };

        let mut steps = Vec::new();
        let mut irreversible_step_edges = Vec::new();
        let mut total_field_changes: u32 = 0;
        let mut lossy_change_count: u32 = 0;
        let mut peak_step_reserve_bytes: u64 = 0;
        let mut total_required_reserve_bytes: u64 = 0;
        let mut warnings = Vec::new();
        let mut block_reasons = Vec::new();

        for window in path_versions.windows(2) {
            let (Some(&from_v), Some(&to_v)) = (window.first(), window.get(1)) else {
                continue;
            };
            let Some(spec) = self.state.steps.get(&(from_v, to_v)) else {
                continue;
            };

            let step_lossy = u32::try_from(
                spec.field_changes
                    .iter()
                    .filter(|change| change.lossy)
                    .count(),
            )
            .unwrap_or(u32::MAX);
            let step_changes = u32::try_from(spec.field_changes.len()).unwrap_or(u32::MAX);

            total_field_changes = total_field_changes.saturating_add(step_changes);
            lossy_change_count = lossy_change_count.saturating_add(step_lossy);
            if spec.min_reserve_bytes > peak_step_reserve_bytes {
                peak_step_reserve_bytes = spec.min_reserve_bytes;
            }
            total_required_reserve_bytes =
                total_required_reserve_bytes.saturating_add(spec.min_reserve_bytes);

            if !spec.reversible {
                irreversible_step_edges.push((from_v, to_v));
                warnings.push(format!(
                    "irreversible migration step v{from_v} -> v{to_v}: rollback to v{from_v} requires pre-migration archive"
                ));
            }
            if step_lossy > 0 {
                warnings.push(format!(
                    "migration step v{from_v} -> v{to_v} contains {step_lossy} lossy field change(s)"
                ));
            }

            steps.push(DryrunStepSummary {
                from_version: from_v,
                to_version: to_v,
                reversible: spec.reversible,
                min_reserve_bytes: spec.min_reserve_bytes,
                field_changes: spec.field_changes.clone(),
                lossy_change_count: step_lossy,
            });
        }

        let hop_count = u32::try_from(steps.len()).unwrap_or(u32::MAX);
        if let Some(max_hops) = policy.max_hops
            && hop_count > max_hops
        {
            block_reasons.push(DryrunBlockReason::MaxHopsExceeded {
                actual_hops: hop_count,
                max_hops,
            });
        }

        if available_bytes < total_required_reserve_bytes {
            let deficit_bytes = total_required_reserve_bytes.saturating_sub(available_bytes);
            block_reasons.push(DryrunBlockReason::InsufficientSpace {
                required_bytes: total_required_reserve_bytes,
                available_bytes,
                deficit_bytes,
            });
        }

        if !policy.allow_irreversible && !irreversible_step_edges.is_empty() {
            let irreversible_count =
                u32::try_from(irreversible_step_edges.len()).unwrap_or(u32::MAX);
            block_reasons.push(DryrunBlockReason::IrreversiblePolicyBlocked { irreversible_count });
        }

        let (verdict, risk_level) = if !block_reasons.is_empty() {
            (DryrunVerdict::Blocked, RollbackRiskLevel::Blocked)
        } else if irreversible_step_edges.is_empty() && lossy_change_count == 0 {
            (DryrunVerdict::Approved, RollbackRiskLevel::Low)
        } else if irreversible_step_edges.len() >= 2
            || (!irreversible_step_edges.is_empty() && lossy_change_count > 0)
        {
            (DryrunVerdict::ApprovedWithWarnings, RollbackRiskLevel::High)
        } else {
            (
                DryrunVerdict::ApprovedWithWarnings,
                RollbackRiskLevel::Medium,
            )
        };

        let remaining_bytes_after_reserve =
            available_bytes.saturating_sub(total_required_reserve_bytes);

        finalize_report(DryrunAuditReport {
            source_version,
            target_version,
            verdict,
            risk_level,
            path_versions,
            steps,
            irreversible_step_edges,
            total_field_changes,
            lossy_change_count,
            peak_step_reserve_bytes,
            total_required_reserve_bytes,
            available_bytes,
            remaining_bytes_after_reserve,
            block_reasons,
            warnings,
            report_hash: [0_u8; 32],
        })
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAVE_MIGRATION_DRYRUN_VALIDATOR_STATE_DOMAIN);

        let step_count = u64::try_from(self.state.steps.len()).unwrap_or(u64::MAX);
        hasher.update(&step_count.to_le_bytes());

        for spec in self.state.steps.values() {
            hasher.update(&spec.from_version.to_le_bytes());
            hasher.update(&spec.to_version.to_le_bytes());
            hasher.update(&[u8::from(spec.reversible)]);
            hasher.update(&spec.min_reserve_bytes.to_le_bytes());

            let change_count = u64::try_from(spec.field_changes.len()).unwrap_or(u64::MAX);
            hasher.update(&change_count.to_le_bytes());
            for change in &spec.field_changes {
                hash_string(&mut hasher, &change.field_path);
                hasher.update(&[change.kind.hash_tag()]);
                hasher.update(&[u8::from(change.lossy)]);
            }
        }

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.state = SaveMigrationDryrunValidatorState::default();
    }

    fn build_adjacency(&self) -> BTreeMap<u32, BTreeSet<u32>> {
        let mut adjacency: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for &(from_v, to_v) in self.state.steps.keys() {
            let _ = adjacency.entry(from_v).or_default().insert(to_v);
            let _ = adjacency.entry(to_v).or_default();
        }
        adjacency
    }
}

impl PieParticipant for SaveMigrationDryrunValidator {
    fn participant_name(&self) -> &'static str {
        "SaveMigrationDryrunValidator"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.state.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.state = saved;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn dfs_find_cycle(
    node: u32,
    adjacency: &BTreeMap<u32, BTreeSet<u32>>,
    color: &mut BTreeMap<u32, u8>,
    stack: &mut Vec<u32>,
) -> Option<Vec<u32>> {
    let _ = color.insert(node, 1);
    stack.push(node);

    if let Some(neighbors) = adjacency.get(&node) {
        for &next in neighbors {
            match color.get(&next).copied().unwrap_or(0) {
                1 => {
                    if let Some(pos) = stack.iter().position(|&v| v == next) {
                        let mut cycle = stack.get(pos..).map(<[u32]>::to_vec).unwrap_or_default();
                        cycle.push(next);
                        return Some(cycle);
                    }
                    return Some(vec![next, next]);
                }
                0 => {
                    if let Some(cycle) = dfs_find_cycle(next, adjacency, color, stack) {
                        return Some(cycle);
                    }
                }
                _ => {}
            }
        }
    }

    let _ = stack.pop();
    let _ = color.insert(node, 2);
    None
}

fn find_shortest_path_bfs(
    source: u32,
    target: u32,
    adjacency: &BTreeMap<u32, BTreeSet<u32>>,
) -> Option<Vec<u32>> {
    let mut visited = BTreeSet::new();
    let mut parent: BTreeMap<u32, u32> = BTreeMap::new();
    let mut queue = VecDeque::new();

    let _ = visited.insert(source);
    queue.push_back(source);

    while let Some(curr) = queue.pop_front() {
        if curr == target {
            let mut path = vec![target];
            let mut cursor = target;
            while let Some(&prev) = parent.get(&cursor) {
                path.push(prev);
                cursor = prev;
                if cursor == source {
                    break;
                }
            }
            path.reverse();
            return Some(path);
        }

        if let Some(neighbors) = adjacency.get(&curr) {
            for &next in neighbors {
                if visited.insert(next) {
                    let _ = parent.insert(next, curr);
                    queue.push_back(next);
                }
            }
        }
    }

    None
}

fn furthest_reachable_version(source: u32, adjacency: &BTreeMap<u32, BTreeSet<u32>>) -> u32 {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut furthest = source;

    let _ = visited.insert(source);
    queue.push_back(source);

    while let Some(curr) = queue.pop_front() {
        if curr > furthest {
            furthest = curr;
        }
        if let Some(neighbors) = adjacency.get(&curr) {
            for &next in neighbors {
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }

    furthest
}

fn hash_string(hasher: &mut blake3::Hasher, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(value.as_bytes());
}

fn finalize_report(mut report: DryrunAuditReport) -> DryrunAuditReport {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DRYRUN_REPORT_HASH_DOMAIN);
    hasher.update(&report.source_version.to_le_bytes());
    hasher.update(&report.target_version.to_le_bytes());
    hasher.update(&[report.verdict.hash_tag()]);
    hasher.update(&[report.risk_level.hash_tag()]);

    let path_len = u64::try_from(report.path_versions.len()).unwrap_or(u64::MAX);
    hasher.update(&path_len.to_le_bytes());
    for &version in &report.path_versions {
        hasher.update(&version.to_le_bytes());
    }

    let step_len = u64::try_from(report.steps.len()).unwrap_or(u64::MAX);
    hasher.update(&step_len.to_le_bytes());
    for step in &report.steps {
        hasher.update(&step.from_version.to_le_bytes());
        hasher.update(&step.to_version.to_le_bytes());
        hasher.update(&[u8::from(step.reversible)]);
        hasher.update(&step.min_reserve_bytes.to_le_bytes());
        hasher.update(&step.lossy_change_count.to_le_bytes());
        let changes_len = u64::try_from(step.field_changes.len()).unwrap_or(u64::MAX);
        hasher.update(&changes_len.to_le_bytes());
        for change in &step.field_changes {
            hash_string(&mut hasher, &change.field_path);
            hasher.update(&[change.kind.hash_tag()]);
            hasher.update(&[u8::from(change.lossy)]);
        }
    }

    hasher.update(&report.total_field_changes.to_le_bytes());
    hasher.update(&report.lossy_change_count.to_le_bytes());
    hasher.update(&report.peak_step_reserve_bytes.to_le_bytes());
    hasher.update(&report.total_required_reserve_bytes.to_le_bytes());
    hasher.update(&report.available_bytes.to_le_bytes());
    hasher.update(&report.remaining_bytes_after_reserve.to_le_bytes());

    let block_len = u64::try_from(report.block_reasons.len()).unwrap_or(u64::MAX);
    hasher.update(&block_len.to_le_bytes());
    for reason in &report.block_reasons {
        match reason {
            DryrunBlockReason::DisconnectedPath {
                stuck_at_version,
                target_version,
            } => {
                hasher.update(&[0]);
                hasher.update(&stuck_at_version.to_le_bytes());
                hasher.update(&target_version.to_le_bytes());
            }
            DryrunBlockReason::CycleDetected { cycle_versions } => {
                hasher.update(&[1]);
                let clen = u64::try_from(cycle_versions.len()).unwrap_or(u64::MAX);
                hasher.update(&clen.to_le_bytes());
                for &version in cycle_versions {
                    hasher.update(&version.to_le_bytes());
                }
            }
            DryrunBlockReason::InsufficientSpace {
                required_bytes,
                available_bytes,
                deficit_bytes,
            } => {
                hasher.update(&[2]);
                hasher.update(&required_bytes.to_le_bytes());
                hasher.update(&available_bytes.to_le_bytes());
                hasher.update(&deficit_bytes.to_le_bytes());
            }
            DryrunBlockReason::IrreversiblePolicyBlocked { irreversible_count } => {
                hasher.update(&[3]);
                hasher.update(&irreversible_count.to_le_bytes());
            }
            DryrunBlockReason::MaxHopsExceeded {
                actual_hops,
                max_hops,
            } => {
                hasher.update(&[4]);
                hasher.update(&actual_hops.to_le_bytes());
                hasher.update(&max_hops.to_le_bytes());
            }
        }
    }

    let warning_len = u64::try_from(report.warnings.len()).unwrap_or(u64::MAX);
    hasher.update(&warning_len.to_le_bytes());
    for warning in &report.warnings {
        hash_string(&mut hasher, warning);
    }

    report.report_hash = *hasher.finalize().as_bytes();
    report
}

#[cfg(test)]
mod tests {
    use super::{
        DryrunBlockReason, DryrunPolicy, DryrunValidatorError, DryrunVerdict, MigrationFieldChange,
        MigrationFieldChangeKind, MigrationStepSpec, RollbackRiskLevel,
        SaveMigrationDryrunValidator,
    };
    use unbound_engine_core::pie::PieParticipant;

    #[test]
    fn multi_hop_reversible_dryrun_succeeds() {
        let mut validator = SaveMigrationDryrunValidator::new();
        assert!(
            validator
                .register_step(MigrationStepSpec::new(
                    1,
                    2,
                    true,
                    1024,
                    vec![MigrationFieldChange::new(
                        "player.stamina",
                        MigrationFieldChangeKind::Added,
                        false,
                    )],
                ))
                .is_ok()
        );
        assert!(
            validator
                .register_step(MigrationStepSpec::new(
                    2,
                    3,
                    true,
                    2048,
                    vec![MigrationFieldChange::new(
                        "inventory.slots",
                        MigrationFieldChangeKind::Renamed,
                        false,
                    )],
                ))
                .is_ok()
        );

        let report = validator.dryrun(1, 3, 4096);
        assert_eq!(report.verdict, DryrunVerdict::Approved);
        assert!(report.verdict.is_executable());
        assert_eq!(report.risk_level, RollbackRiskLevel::Low);
        assert_eq!(report.path_versions, vec![1, 2, 3]);
        assert_eq!(report.steps.len(), 2);
        assert_eq!(report.total_field_changes, 2);
        assert_eq!(report.lossy_change_count, 0);
        assert_eq!(report.peak_step_reserve_bytes, 2048);
        assert_eq!(report.total_required_reserve_bytes, 3072);
        assert_eq!(report.remaining_bytes_after_reserve, 1024);
        assert!(report.block_reasons.is_empty());
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn disconnected_chain_and_cycle_are_blocked() {
        let mut disconnected = SaveMigrationDryrunValidator::new();
        assert!(
            disconnected
                .register_step(MigrationStepSpec::new(1, 2, true, 512, Vec::new()))
                .is_ok()
        );
        assert!(
            disconnected
                .register_step(MigrationStepSpec::new(3, 4, true, 512, Vec::new()))
                .is_ok()
        );

        let gap_report = disconnected.dryrun(1, 4, 8192);
        assert_eq!(gap_report.verdict, DryrunVerdict::Blocked);
        assert_eq!(gap_report.risk_level, RollbackRiskLevel::Blocked);
        assert_eq!(
            gap_report.block_reasons,
            vec![DryrunBlockReason::DisconnectedPath {
                stuck_at_version: 2,
                target_version: 4,
            }]
        );

        let mut cyclic = SaveMigrationDryrunValidator::new();
        assert!(
            cyclic
                .register_step(MigrationStepSpec::new(1, 2, true, 256, Vec::new()))
                .is_ok()
        );
        assert!(
            cyclic
                .register_step(MigrationStepSpec::new(2, 3, true, 256, Vec::new()))
                .is_ok()
        );
        assert!(
            cyclic
                .register_step(MigrationStepSpec::new(3, 2, true, 256, Vec::new()))
                .is_ok()
        );
        assert!(cyclic.has_cycle());

        let cycle_report = cyclic.dryrun(1, 4, 8192);
        assert_eq!(cycle_report.verdict, DryrunVerdict::Blocked);
        assert_eq!(cycle_report.risk_level, RollbackRiskLevel::Blocked);
        assert_eq!(
            cycle_report.block_reasons,
            vec![DryrunBlockReason::CycleDetected {
                cycle_versions: vec![2, 3, 2],
            }]
        );
    }

    #[test]
    fn irreversible_warnings_and_space_quota_blocking() {
        let mut validator = SaveMigrationDryrunValidator::new();
        assert!(
            validator
                .register_step(MigrationStepSpec::new(
                    1,
                    2,
                    false,
                    4096,
                    vec![MigrationFieldChange::new(
                        "legacy.blob",
                        MigrationFieldChangeKind::Removed,
                        true,
                    )],
                ))
                .is_ok()
        );
        assert!(
            validator
                .register_step(MigrationStepSpec::new(2, 3, true, 2048, Vec::new()))
                .is_ok()
        );

        let warn_report = validator.dryrun(1, 3, 8192);
        assert_eq!(warn_report.verdict, DryrunVerdict::ApprovedWithWarnings);
        assert_eq!(warn_report.risk_level, RollbackRiskLevel::High);
        assert_eq!(warn_report.irreversible_step_edges, vec![(1, 2)]);
        assert_eq!(warn_report.lossy_change_count, 1);
        assert_eq!(warn_report.warnings.len(), 2);

        let tight_report = validator.dryrun(1, 3, 5000);
        assert_eq!(tight_report.verdict, DryrunVerdict::Blocked);
        assert_eq!(tight_report.risk_level, RollbackRiskLevel::Blocked);
        assert_eq!(
            tight_report.block_reasons,
            vec![DryrunBlockReason::InsufficientSpace {
                required_bytes: 6144,
                available_bytes: 5000,
                deficit_bytes: 1144,
            }]
        );

        let strict_report = validator.dryrun_with_policy(
            1,
            3,
            16_384,
            DryrunPolicy {
                allow_irreversible: false,
                max_hops: Some(4),
            },
        );
        assert_eq!(strict_report.verdict, DryrunVerdict::Blocked);
        assert_eq!(
            strict_report.block_reasons,
            vec![DryrunBlockReason::IrreversiblePolicyBlocked {
                irreversible_count: 1,
            }]
        );
    }

    #[test]
    fn registration_validation_and_order_independent_state_hash() {
        let mut validator_a = SaveMigrationDryrunValidator::new();
        assert_eq!(
            validator_a.register_step(MigrationStepSpec::new(2, 2, true, 0, Vec::new())),
            Err(DryrunValidatorError::SelfLoopStep { version: 2 })
        );
        assert_eq!(
            validator_a.register_step(MigrationStepSpec::new(
                1,
                2,
                true,
                100,
                vec![MigrationFieldChange::new(
                    "   ",
                    MigrationFieldChangeKind::Added,
                    false,
                )],
            )),
            Err(DryrunValidatorError::EmptyFieldPath {
                from_version: 1,
                to_version: 2,
            })
        );

        let step_1_2 = MigrationStepSpec::new(
            1,
            2,
            true,
            1024,
            vec![
                MigrationFieldChange::new("z.field", MigrationFieldChangeKind::Added, false),
                MigrationFieldChange::new("a.field", MigrationFieldChangeKind::Renamed, false),
            ],
        );
        let step_2_3 = MigrationStepSpec::new(2, 3, false, 2048, Vec::new());

        assert!(validator_a.register_step(step_1_2.clone()).is_ok());
        assert_eq!(
            validator_a.register_step(step_1_2),
            Err(DryrunValidatorError::DuplicateStep {
                from_version: 1,
                to_version: 2,
            })
        );
        assert!(validator_a.register_step(step_2_3.clone()).is_ok());

        let mut validator_b = SaveMigrationDryrunValidator::new();
        assert!(validator_b.register_step(step_2_3).is_ok());
        assert!(
            validator_b
                .register_step(MigrationStepSpec::new(
                    1,
                    2,
                    true,
                    1024,
                    vec![
                        MigrationFieldChange::new(
                            "a.field",
                            MigrationFieldChangeKind::Renamed,
                            false,
                        ),
                        MigrationFieldChange::new(
                            "z.field",
                            MigrationFieldChangeKind::Added,
                            false
                        ),
                    ],
                ))
                .is_ok()
        );

        assert_eq!(validator_a.state_hash(), validator_b.state_hash());
        assert_eq!(
            validator_a.dryrun(1, 3, 4096).report_hash,
            validator_b.dryrun(1, 3, 4096).report_hash
        );
    }

    #[test]
    fn pie_participant_snapshot_reset_and_restore() {
        let mut validator = SaveMigrationDryrunValidator::new();
        let empty_hash = validator.state_hash();

        assert!(
            validator
                .register_step(MigrationStepSpec::new(1, 2, true, 512, Vec::new()))
                .is_ok()
        );
        let baseline_hash = validator.state_hash();
        assert_ne!(baseline_hash, empty_hash);

        validator.capture_pie_snapshot();
        assert!(
            validator
                .register_step(MigrationStepSpec::new(2, 3, false, 1024, Vec::new()))
                .is_ok()
        );
        assert_ne!(validator.state_hash(), baseline_hash);

        validator.reset_pie_state();
        assert!(validator.is_empty());
        assert_eq!(validator.state_hash(), empty_hash);

        validator.restore_pie_snapshot();
        assert_eq!(validator.step_count(), 1);
        assert_eq!(validator.state_hash(), baseline_hash);
        assert_eq!(validator.participant_name(), "SaveMigrationDryrunValidator");
    }
}

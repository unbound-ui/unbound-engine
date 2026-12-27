use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_assets::{
    ConfigPatchConflict, ConfigPatchConflictKind, ConfigPatchError, ConfigPatchMergeReport,
    ConfigPatchOrigin, ConfigPatchValue, ModConfigPatch,
    ModStackFingerprint as AssetsModStackFingerprint, ModStackSnapshot,
    merge_mod_config_patches_for_active_mods, normalize_virtual_path,
};
use unbound_engine_core::{Blake3Hasher, LayeredWorldHash, PieParticipant, hash_to_hex};

use crate::mod_bridge::{
    EngineModFingerprintPair, EngineModMismatchPolicy, ModBridgeError,
    derive_mod_fingerprints_from_snapshot,
};

pub const MOD_HOT_RELOAD_STATE_DIGEST_DOMAIN: &[u8] = b"unbound-engine:mod-hot-reload-state:v1\0";
pub const MOD_HOT_RELOAD_AUDIT_DIGEST_DOMAIN: &[u8] = b"unbound-engine:mod-hot-reload-audit:v1\0";
pub const MOD_HOT_RELOAD_WORLD_BINDING_DOMAIN: &[u8] =
    b"unbound-engine:mod-hot-reload-world-binding:v1\0";

/// 运行期 Mod ConfigPatch 覆盖冲突策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModConfigConflictPolicy {
    /// 严格模式：检测到任何 Mod 覆盖冲突即拦截提交并执行零污染回滚。
    #[default]
    Strict,
    /// 告警模式：允许覆盖冲突按确定性拓扑顺序生效，并在审计事件中记录完整冲突诊断。
    Warn,
}

impl From<EngineModMismatchPolicy> for ModConfigConflictPolicy {
    fn from(value: EngineModMismatchPolicy) -> Self {
        match value {
            EngineModMismatchPolicy::Strict => Self::Strict,
            EngineModMismatchPolicy::Warn => Self::Warn,
        }
    }
}

impl From<ModConfigConflictPolicy> for EngineModMismatchPolicy {
    fn from(value: ModConfigConflictPolicy) -> Self {
        match value {
            ModConfigConflictPolicy::Strict => Self::Strict,
            ModConfigConflictPolicy::Warn => Self::Warn,
        }
    }
}

/// 引擎仿真安全点状态，确保 Mod 覆盖栈热重载仅发生在非步进中途的安全点。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSafepointPhase {
    AtSafepoint { last_tick: u64 },
    InStep { tick: u64 },
}

/// 运行期热重载候选事务载荷。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadCandidate {
    pub stack_snapshot: ModStackSnapshot,
    pub expected_fingerprint: Option<AssetsModStackFingerprint>,
    pub config_patches: BTreeMap<String, Vec<ModConfigPatch>>,
    pub base_configs: Option<BTreeMap<String, BTreeMap<String, ConfigPatchValue>>>,
    pub conflict_policy: ModConfigConflictPolicy,
}

impl ModHotReloadCandidate {
    #[must_use]
    pub fn new(
        stack_snapshot: ModStackSnapshot,
        config_patches: BTreeMap<String, Vec<ModConfigPatch>>,
    ) -> Self {
        Self {
            stack_snapshot,
            expected_fingerprint: None,
            config_patches,
            base_configs: None,
            conflict_policy: ModConfigConflictPolicy::Strict,
        }
    }

    #[must_use]
    pub fn with_expected_fingerprint(mut self, fingerprint: AssetsModStackFingerprint) -> Self {
        self.expected_fingerprint = Some(fingerprint);
        self
    }

    #[must_use]
    pub fn with_base_configs(
        mut self,
        base_configs: BTreeMap<String, BTreeMap<String, ConfigPatchValue>>,
    ) -> Self {
        self.base_configs = Some(base_configs);
        self
    }

    #[must_use]
    pub const fn with_conflict_policy(mut self, policy: ModConfigConflictPolicy) -> Self {
        self.conflict_policy = policy;
        self
    }
}

/// 引擎运行期当前生效的 Mod 覆盖栈与合并配置快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModRuntimeConfigSnapshot {
    pub generation: u64,
    pub applied_at_tick: u64,
    pub stack_snapshot: ModStackSnapshot,
    pub assets_fingerprint: AssetsModStackFingerprint,
    pub bridge_fingerprints: EngineModFingerprintPair,
    pub merged_configs: BTreeMap<String, ConfigPatchMergeReport>,
    pub state_digest_blake3: [u8; 32],
}

impl ModRuntimeConfigSnapshot {
    #[must_use]
    pub fn merged_report(&self, target_config: &str) -> Option<&ConfigPatchMergeReport> {
        let canonical = normalize_virtual_path(target_config).ok()?;
        self.merged_configs.get(&canonical)
    }

    #[must_use]
    pub fn config_value(&self, target_config: &str, key_path: &str) -> Option<&ConfigPatchValue> {
        self.merged_report(target_config)
            .and_then(|report| report.flattened.get(key_path))
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    #[must_use]
    pub fn stack_digest_hex(&self) -> String {
        self.assets_fingerprint.stack_digest_hex()
    }
}

/// 每次安全点热重载提交成功后产出的确定性变更审计事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadAuditEvent {
    pub generation_before: u64,
    pub generation_after: u64,
    pub applied_at_tick: u64,
    pub previous_stack_digest_blake3: [u8; 32],
    pub new_stack_digest_blake3: [u8; 32],
    pub previous_state_digest_blake3: [u8; 32],
    pub new_state_digest_blake3: [u8; 32],
    pub affected_config_keys: BTreeMap<String, BTreeSet<String>>,
    pub conflict_policy: ModConfigConflictPolicy,
    pub warnings: Vec<ConfigPatchConflict>,
    pub event_digest_blake3: [u8; 32],
}

impl ModHotReloadAuditEvent {
    #[must_use]
    pub fn total_affected_keys(&self) -> usize {
        self.affected_config_keys.values().map(BTreeSet::len).sum()
    }

    #[must_use]
    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty()
    }
}

/// 用于 PIE 会话边界或时光机快照回滚的完整 Mod 栈与配置检查点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadCheckpoint {
    active: ModRuntimeConfigSnapshot,
    base_configs: BTreeMap<String, BTreeMap<String, ConfigPatchValue>>,
    audit_log: Vec<ModHotReloadAuditEvent>,
    current_tick: u64,
    coordinator_hash_blake3: [u8; 32],
}

impl ModHotReloadCheckpoint {
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.active.generation
    }

    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn state_digest_blake3(&self) -> [u8; 32] {
        self.active.state_digest_blake3
    }

    #[must_use]
    pub const fn stack_digest_blake3(&self) -> [u8; 32] {
        self.active.assets_fingerprint.stack_digest_blake3
    }

    #[must_use]
    pub const fn coordinator_hash_blake3(&self) -> [u8; 32] {
        self.coordinator_hash_blake3
    }
}

/// Mod 覆盖栈安全点热重载事务错误与回滚诊断。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModHotReloadError {
    NotAtSafepoint {
        active_tick: u64,
    },
    AlreadyInStep {
        active_tick: u64,
    },
    StepTickMismatch {
        expected_tick: u64,
        found_tick: u64,
    },
    NotInStep,
    NoStagedCandidate,
    InvalidTargetConfigPath {
        target_config: String,
        detail: String,
    },
    MissingBaseConfig {
        target_config: String,
    },
    FingerprintValidationFailed {
        detail: String,
    },
    FingerprintMismatch {
        expected_digest_hex: String,
        actual_digest_hex: String,
    },
    BridgeDerivationFailed(ModBridgeError),
    PatchAuditFailed {
        target_config: String,
        error: ConfigPatchError,
    },
    StrictConflictRejected {
        target_config: String,
        conflicts: Vec<ConfigPatchConflict>,
    },
    InvalidCheckpoint {
        detail: String,
    },
}

impl fmt::Display for ModHotReloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAtSafepoint { active_tick } => write!(
                f,
                "mod hot-reload transaction rejected mid-step at tick {active_tick}; must commit at safepoint"
            ),
            Self::AlreadyInStep { active_tick } => {
                write!(f, "simulation step already active at tick {active_tick}")
            }
            Self::StepTickMismatch {
                expected_tick,
                found_tick,
            } => write!(
                f,
                "end_step tick mismatch: expected {expected_tick}, got {found_tick}"
            ),
            Self::NotInStep => write!(f, "end_step called while not inside a simulation step"),
            Self::NoStagedCandidate => write!(f, "no staged mod hot-reload candidate to commit"),
            Self::InvalidTargetConfigPath {
                target_config,
                detail,
            } => write!(f, "invalid target config path `{target_config}`: {detail}"),
            Self::MissingBaseConfig { target_config } => {
                write!(f, "missing base config tree for `{target_config}`")
            }
            Self::FingerprintValidationFailed { detail } => {
                write!(f, "mod stack fingerprint validation failed: {detail}")
            }
            Self::FingerprintMismatch {
                expected_digest_hex,
                actual_digest_hex,
            } => write!(
                f,
                "mod stack fingerprint mismatch: expected `{expected_digest_hex}`, computed `{actual_digest_hex}`"
            ),
            Self::BridgeDerivationFailed(err) => {
                write!(
                    f,
                    "cross-subsystem mod fingerprint derivation failed: {err}"
                )
            }
            Self::PatchAuditFailed {
                target_config,
                error,
            } => write!(
                f,
                "config patch audit failed for `{target_config}`: {error}"
            ),
            Self::StrictConflictRejected {
                target_config,
                conflicts,
            } => write!(
                f,
                "strict conflict policy rejected {} config override conflict(s) in `{target_config}`",
                conflicts.len()
            ),
            Self::InvalidCheckpoint { detail } => {
                write!(f, "invalid mod hot-reload checkpoint: {detail}")
            }
        }
    }
}

impl std::error::Error for ModHotReloadError {}

/// L3 引擎运行期 Mod 覆盖栈安全点热重载事务协调器。
///
/// 负责：
/// 1. 维护当前生效的 Mod 栈快照、资产层 `ModStackFingerprint`、跨子系统指纹对与合并后配置快照；
/// 2. 强制要求在仿真安全点（非步进中途）执行事务校验与原子切换；
/// 3. 在 Strict 冲突、畸形补丁或指纹校验失败时执行确定性全量回滚（运行期状态与哈希零污染）；
/// 4. 实现 `PieParticipant` 并支持显式检查点回滚，确保退出 PIE 或时光机回滚后无脏状态泄漏。
#[derive(Debug, Clone)]
pub struct ModHotReloadCoordinator {
    active: ModRuntimeConfigSnapshot,
    base_configs: BTreeMap<String, BTreeMap<String, ConfigPatchValue>>,
    audit_log: Vec<ModHotReloadAuditEvent>,
    current_tick: u64,
    in_step_tick: Option<u64>,
    staged_candidate: Option<ModHotReloadCandidate>,
    pie_snapshot: Option<ModHotReloadCheckpoint>,
}

impl ModHotReloadCoordinator {
    /// 基于基线 Mod 栈、基础配置树与初始 ConfigPatch 构造协调器（初始世代号为 0）。
    pub fn new(
        baseline_stack: ModStackSnapshot,
        base_configs: BTreeMap<String, BTreeMap<String, ConfigPatchValue>>,
        initial_patches: BTreeMap<String, Vec<ModConfigPatch>>,
        conflict_policy: ModConfigConflictPolicy,
    ) -> Result<Self, ModHotReloadError> {
        let canonical_bases = canonicalize_base_configs(base_configs)?;
        let (active, _warnings) = evaluate_candidate_snapshot(
            0,
            0,
            &baseline_stack,
            None,
            &canonical_bases,
            &initial_patches,
            conflict_policy,
        )?;
        Ok(Self {
            active,
            base_configs: canonical_bases,
            audit_log: Vec::new(),
            current_tick: 0,
            in_step_tick: None,
            staged_candidate: None,
            pie_snapshot: None,
        })
    }

    /// 构造无 Mod（Vanilla）基线协调器。
    pub fn vanilla(
        vfs_snapshot_blake3: [u8; 32],
        base_configs: BTreeMap<String, BTreeMap<String, ConfigPatchValue>>,
    ) -> Result<Self, ModHotReloadError> {
        let baseline = ModStackSnapshot {
            active_mods: Vec::new(),
            vfs_snapshot_blake3,
        };
        Self::new(
            baseline,
            base_configs,
            BTreeMap::new(),
            ModConfigConflictPolicy::Strict,
        )
    }

    #[must_use]
    pub const fn safepoint_phase(&self) -> ModSafepointPhase {
        match self.in_step_tick {
            Some(tick) => ModSafepointPhase::InStep { tick },
            None => ModSafepointPhase::AtSafepoint {
                last_tick: self.current_tick,
            },
        }
    }

    #[must_use]
    pub const fn is_at_safepoint(&self) -> bool {
        self.in_step_tick.is_none()
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.active.generation
    }

    #[must_use]
    pub const fn active(&self) -> &ModRuntimeConfigSnapshot {
        &self.active
    }

    #[must_use]
    pub const fn base_configs(&self) -> &BTreeMap<String, BTreeMap<String, ConfigPatchValue>> {
        &self.base_configs
    }

    #[must_use]
    pub fn audit_log(&self) -> &[ModHotReloadAuditEvent] {
        &self.audit_log
    }

    #[must_use]
    pub const fn has_staged_candidate(&self) -> bool {
        self.staged_candidate.is_some()
    }

    /// 标记仿真步进开始（步进期间禁止直接提交热重载事务）。
    pub fn begin_step(&mut self, tick: u64) -> Result<(), ModHotReloadError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(ModHotReloadError::AlreadyInStep { active_tick });
        }
        self.in_step_tick = Some(tick);
        Ok(())
    }

    /// 标记仿真步进结束并进入安全点。
    pub fn end_step(&mut self, tick: u64) -> Result<(), ModHotReloadError> {
        let Some(active_tick) = self.in_step_tick else {
            return Err(ModHotReloadError::NotInStep);
        };
        if active_tick != tick {
            return Err(ModHotReloadError::StepTickMismatch {
                expected_tick: active_tick,
                found_tick: tick,
            });
        }
        self.in_step_tick = None;
        self.current_tick = tick;
        Ok(())
    }

    /// 暂存候选热重载载荷（允许在步进期间入队，待进入安全点后通过 `commit_staged_at_safepoint` 提交）。
    pub fn stage_candidate(&mut self, candidate: ModHotReloadCandidate) {
        self.staged_candidate = Some(candidate);
    }

    /// 丢弃当前暂存的候选热重载载荷。
    pub fn discard_staged_candidate(&mut self) -> bool {
        self.staged_candidate.take().is_some()
    }

    /// 在安全点提交此前暂存的候选热重载事务。
    pub fn commit_staged_at_safepoint(
        &mut self,
    ) -> Result<ModHotReloadAuditEvent, ModHotReloadError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(ModHotReloadError::NotAtSafepoint { active_tick });
        }
        let Some(candidate) = self.staged_candidate.take() else {
            return Err(ModHotReloadError::NoStagedCandidate);
        };
        self.commit_candidate_at_safepoint(candidate)
    }

    /// 在运行期安全点执行原子热重载事务。
    ///
    /// - 校验通过：原子切换生效 Mod 栈、指纹对与合并配置快照，单调递增世代号并追加审计事件；
    /// - 校验失败（步进中途、Strict 冲突、畸形补丁、指纹失配等）：确定性全量回滚，
    ///   原运行期栈、配置快照、指纹、审计日志与 `state_hash()` 保持逐比特零污染。
    pub fn commit_candidate_at_safepoint(
        &mut self,
        candidate: ModHotReloadCandidate,
    ) -> Result<ModHotReloadAuditEvent, ModHotReloadError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(ModHotReloadError::NotAtSafepoint { active_tick });
        }

        let next_base_configs = match candidate.base_configs {
            Some(updated) => Some(canonicalize_base_configs(updated)?),
            None => None,
        };
        let effective_bases = next_base_configs.as_ref().unwrap_or(&self.base_configs);

        let generation_before = self.active.generation;
        let generation_after = generation_before.saturating_add(1);
        let applied_at_tick = self.current_tick;

        let (next_active, warnings) = evaluate_candidate_snapshot(
            generation_after,
            applied_at_tick,
            &candidate.stack_snapshot,
            candidate.expected_fingerprint.as_ref(),
            effective_bases,
            &candidate.config_patches,
            candidate.conflict_policy,
        )?;

        let affected_config_keys =
            compute_affected_config_keys(&self.active.merged_configs, &next_active.merged_configs);

        let previous_stack_digest_blake3 = self.active.assets_fingerprint.stack_digest_blake3;
        let new_stack_digest_blake3 = next_active.assets_fingerprint.stack_digest_blake3;
        let previous_state_digest_blake3 = self.active.state_digest_blake3;
        let new_state_digest_blake3 = next_active.state_digest_blake3;

        let event_digest_blake3 = compute_audit_event_digest(
            generation_before,
            generation_after,
            applied_at_tick,
            &previous_stack_digest_blake3,
            &new_stack_digest_blake3,
            &previous_state_digest_blake3,
            &new_state_digest_blake3,
            &affected_config_keys,
            candidate.conflict_policy,
            &warnings,
        );

        let event = ModHotReloadAuditEvent {
            generation_before,
            generation_after,
            applied_at_tick,
            previous_stack_digest_blake3,
            new_stack_digest_blake3,
            previous_state_digest_blake3,
            new_state_digest_blake3,
            affected_config_keys,
            conflict_policy: candidate.conflict_policy,
            warnings,
            event_digest_blake3,
        };

        // 原子提交：所有校验均已通过，此时切换生效状态。
        if let Some(updated_bases) = next_base_configs {
            self.base_configs = updated_bases;
        }
        self.active = next_active;
        self.audit_log.push(event.clone());

        Ok(event)
    }

    /// 捕获当前协调器的完整确定性检查点（供 PIE 或时光机快照回滚使用）。
    #[must_use]
    pub fn capture_checkpoint(&self) -> ModHotReloadCheckpoint {
        ModHotReloadCheckpoint {
            active: self.active.clone(),
            base_configs: self.base_configs.clone(),
            audit_log: self.audit_log.clone(),
            current_tick: self.current_tick,
            coordinator_hash_blake3: self.state_hash(),
        }
    }

    /// 在安全点恢复到指定检查点，并校验恢复后状态摘要与检查点严格一致。
    pub fn restore_checkpoint(
        &mut self,
        checkpoint: &ModHotReloadCheckpoint,
    ) -> Result<(), ModHotReloadError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(ModHotReloadError::NotAtSafepoint { active_tick });
        }

        checkpoint
            .active
            .assets_fingerprint
            .validate()
            .map_err(|err| ModHotReloadError::InvalidCheckpoint {
                detail: err.to_string(),
            })?;
        let recomputed_state_digest = compute_runtime_state_digest(
            checkpoint.active.generation,
            checkpoint.active.applied_at_tick,
            &checkpoint.active.assets_fingerprint,
            &checkpoint.active.bridge_fingerprints,
            &checkpoint.active.merged_configs,
        );
        if recomputed_state_digest != checkpoint.active.state_digest_blake3 {
            return Err(ModHotReloadError::InvalidCheckpoint {
                detail: format!(
                    "checkpoint state digest mismatch: expected {}, computed {}",
                    hash_to_hex(&checkpoint.active.state_digest_blake3),
                    hash_to_hex(&recomputed_state_digest)
                ),
            });
        }

        self.active = checkpoint.active.clone();
        self.base_configs = checkpoint.base_configs.clone();
        self.audit_log = checkpoint.audit_log.clone();
        self.current_tick = checkpoint.current_tick;
        self.in_step_tick = None;
        self.staged_candidate = None;

        if self.state_hash() != checkpoint.coordinator_hash_blake3 {
            return Err(ModHotReloadError::InvalidCheckpoint {
                detail: String::from("restored coordinator hash does not match checkpoint digest"),
            });
        }
        Ok(())
    }

    /// 将世界分层哈希与运行期 Mod 状态哈希组合为统一确定性摘要。
    #[must_use]
    pub fn combined_world_hash(&self, world_hash: &LayeredWorldHash) -> [u8; 32] {
        compute_world_hash_with_mod_state(world_hash, self)
    }
}

impl PieParticipant for ModHotReloadCoordinator {
    fn participant_name(&self) -> &'static str {
        "mod_hot_reload"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.capture_checkpoint());
    }

    fn reset_pie_state(&mut self) {
        self.staged_candidate = None;
        self.in_step_tick = None;
    }

    fn restore_pie_snapshot(&mut self) {
        self.staged_candidate = None;
        self.in_step_tick = None;
        if let Some(saved) = self.pie_snapshot.take() {
            self.active = saved.active;
            self.base_configs = saved.base_configs;
            self.audit_log = saved.audit_log;
            self.current_tick = saved.current_tick;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_HOT_RELOAD_STATE_DIGEST_DOMAIN);
        hasher.write_bytes(&self.active.state_digest_blake3);
        hasher.write_u64(self.current_tick);
        hasher.write_bool(self.in_step_tick.is_some());
        if let Some(tick) = self.in_step_tick {
            hasher.write_u64(tick);
        }
        hasher.write_bool(self.staged_candidate.is_some());
        hasher.write_u64(self.audit_log.len() as u64);
        for event in &self.audit_log {
            hasher.write_bytes(&event.event_digest_blake3);
        }
        hasher.finalize()
    }
}

/// 组合仿真世界分层哈希与运行期 Mod 覆盖栈状态哈希。
#[must_use]
pub fn compute_world_hash_with_mod_state(
    world_hash: &LayeredWorldHash,
    coordinator: &ModHotReloadCoordinator,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_HOT_RELOAD_WORLD_BINDING_DOMAIN);
    hasher.write_bytes(&world_hash.compute_world_hash());
    hasher.write_bytes(&coordinator.state_hash());
    hasher.finalize()
}

fn canonicalize_base_configs(
    base_configs: BTreeMap<String, BTreeMap<String, ConfigPatchValue>>,
) -> Result<BTreeMap<String, BTreeMap<String, ConfigPatchValue>>, ModHotReloadError> {
    let mut canonical = BTreeMap::new();
    for (target_config, tree) in base_configs {
        let normalized = normalize_virtual_path(&target_config).map_err(|err| {
            ModHotReloadError::InvalidTargetConfigPath {
                target_config: target_config.clone(),
                detail: err.to_string(),
            }
        })?;
        canonical.insert(normalized, tree);
    }
    Ok(canonical)
}

fn evaluate_candidate_snapshot(
    generation: u64,
    applied_at_tick: u64,
    stack_snapshot: &ModStackSnapshot,
    expected_fingerprint: Option<&AssetsModStackFingerprint>,
    base_configs: &BTreeMap<String, BTreeMap<String, ConfigPatchValue>>,
    config_patches: &BTreeMap<String, Vec<ModConfigPatch>>,
    conflict_policy: ModConfigConflictPolicy,
) -> Result<(ModRuntimeConfigSnapshot, Vec<ConfigPatchConflict>), ModHotReloadError> {
    let assets_fingerprint = stack_snapshot.to_fingerprint().map_err(|err| {
        ModHotReloadError::FingerprintValidationFailed {
            detail: err.to_string(),
        }
    })?;

    if let Some(expected) = expected_fingerprint {
        expected
            .validate()
            .map_err(|err| ModHotReloadError::FingerprintValidationFailed {
                detail: err.to_string(),
            })?;
        if !expected.matches_fingerprint(&assets_fingerprint) {
            return Err(ModHotReloadError::FingerprintMismatch {
                expected_digest_hex: expected.stack_digest_hex(),
                actual_digest_hex: assets_fingerprint.stack_digest_hex(),
            });
        }
    }

    let bridge_fingerprints = derive_mod_fingerprints_from_snapshot(stack_snapshot)
        .map_err(ModHotReloadError::BridgeDerivationFailed)?;
    let equivalent = bridge_fingerprints
        .verify_equivalence()
        .map_err(ModHotReloadError::BridgeDerivationFailed)?;
    if !equivalent {
        return Err(ModHotReloadError::FingerprintValidationFailed {
            detail: String::from(
                "derived persist and replay mod fingerprints failed equivalence verification",
            ),
        });
    }

    let mut canonical_patches: BTreeMap<String, Vec<ModConfigPatch>> = BTreeMap::new();
    for (target_config, patches) in config_patches {
        let normalized = normalize_virtual_path(target_config).map_err(|err| {
            ModHotReloadError::InvalidTargetConfigPath {
                target_config: target_config.clone(),
                detail: err.to_string(),
            }
        })?;
        canonical_patches
            .entry(normalized)
            .or_default()
            .extend(patches.iter().cloned());
    }

    let mut all_targets: BTreeSet<String> = BTreeSet::new();
    for target in base_configs.keys() {
        all_targets.insert(target.clone());
    }
    for target in canonical_patches.keys() {
        all_targets.insert(target.clone());
    }

    let mut merged_configs: BTreeMap<String, ConfigPatchMergeReport> = BTreeMap::new();
    let mut warnings: Vec<ConfigPatchConflict> = Vec::new();
    let empty_patches: [ModConfigPatch; 0] = [];

    for target_config in all_targets {
        let Some(base_tree) = base_configs.get(&target_config) else {
            return Err(ModHotReloadError::MissingBaseConfig { target_config });
        };
        let patches_slice = canonical_patches
            .get(&target_config)
            .map(Vec::as_slice)
            .unwrap_or(&empty_patches);

        let report = merge_mod_config_patches_for_active_mods(
            &target_config,
            base_tree,
            &stack_snapshot.active_mods,
            patches_slice,
        )
        .map_err(|error| ModHotReloadError::PatchAuditFailed {
            target_config: target_config.clone(),
            error,
        })?;

        let mod_conflicts: Vec<ConfigPatchConflict> = report
            .conflicts
            .iter()
            .filter(|c| matches!(c.previous_origin, ConfigPatchOrigin::Mod { .. }))
            .cloned()
            .collect();

        if !mod_conflicts.is_empty() {
            match conflict_policy {
                ModConfigConflictPolicy::Strict => {
                    return Err(ModHotReloadError::StrictConflictRejected {
                        target_config,
                        conflicts: mod_conflicts,
                    });
                }
                ModConfigConflictPolicy::Warn => {
                    warnings.extend(mod_conflicts);
                }
            }
        }

        merged_configs.insert(target_config, report);
    }

    let state_digest_blake3 = compute_runtime_state_digest(
        generation,
        applied_at_tick,
        &assets_fingerprint,
        &bridge_fingerprints,
        &merged_configs,
    );

    Ok((
        ModRuntimeConfigSnapshot {
            generation,
            applied_at_tick,
            stack_snapshot: stack_snapshot.clone(),
            assets_fingerprint,
            bridge_fingerprints,
            merged_configs,
            state_digest_blake3,
        },
        warnings,
    ))
}

fn compute_affected_config_keys(
    previous: &BTreeMap<String, ConfigPatchMergeReport>,
    next: &BTreeMap<String, ConfigPatchMergeReport>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut targets: BTreeSet<&str> = BTreeSet::new();
    for key in previous.keys() {
        targets.insert(key.as_str());
    }
    for key in next.keys() {
        targets.insert(key.as_str());
    }

    let mut affected: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for target in targets {
        let prev_flat = previous.get(target).map(|r| &r.flattened);
        let next_flat = next.get(target).map(|r| &r.flattened);

        let mut changed_keys = BTreeSet::new();
        if let Some(prev_map) = prev_flat {
            for (k, prev_val) in prev_map {
                let next_val = next_flat.and_then(|m| m.get(k));
                if next_val != Some(prev_val) {
                    changed_keys.insert(k.clone());
                }
            }
        }
        if let Some(next_map) = next_flat {
            for k in next_map.keys() {
                let prev_exists = prev_flat.is_some_and(|m| m.contains_key(k));
                if !prev_exists {
                    changed_keys.insert(k.clone());
                }
            }
        }

        if !changed_keys.is_empty() {
            affected.insert(target.to_owned(), changed_keys);
        }
    }

    affected
}

fn compute_runtime_state_digest(
    generation: u64,
    applied_at_tick: u64,
    assets_fingerprint: &AssetsModStackFingerprint,
    bridge_fingerprints: &EngineModFingerprintPair,
    merged_configs: &BTreeMap<String, ConfigPatchMergeReport>,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_HOT_RELOAD_STATE_DIGEST_DOMAIN);
    hasher.write_u64(generation);
    hasher.write_u64(applied_at_tick);
    hasher.write_bytes(&assets_fingerprint.stack_digest_blake3);
    hasher.write_bytes(&assets_fingerprint.vfs_snapshot_blake3);
    hasher.write_bytes(&bridge_fingerprints.persist.vfs_snapshot_blake3);
    hasher.write_u64(bridge_fingerprints.persist.active_mods.len() as u64);
    for entry in &bridge_fingerprints.persist.active_mods {
        hasher.write_str(&entry.id);
        hasher.write_str(&entry.version);
        hasher.write_bytes(&entry.manifest_sha256);
    }
    hasher.write_u64(bridge_fingerprints.replay.active_mods.len() as u64);
    for entry in &bridge_fingerprints.replay.active_mods {
        hasher.write_str(&entry.mod_id);
        hasher.write_str(&entry.version);
        hasher.write_bytes(&entry.manifest_sha256);
    }
    hasher.write_u64(merged_configs.len() as u64);
    for (target, report) in merged_configs {
        hasher.write_str(target);
        hasher.write_bytes(&report.merged_digest_blake3);
    }
    hasher.finalize()
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_event_digest(
    generation_before: u64,
    generation_after: u64,
    applied_at_tick: u64,
    previous_stack_digest_blake3: &[u8; 32],
    new_stack_digest_blake3: &[u8; 32],
    previous_state_digest_blake3: &[u8; 32],
    new_state_digest_blake3: &[u8; 32],
    affected_config_keys: &BTreeMap<String, BTreeSet<String>>,
    conflict_policy: ModConfigConflictPolicy,
    warnings: &[ConfigPatchConflict],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_HOT_RELOAD_AUDIT_DIGEST_DOMAIN);
    hasher.write_u64(generation_before);
    hasher.write_u64(generation_after);
    hasher.write_u64(applied_at_tick);
    hasher.write_bytes(previous_stack_digest_blake3);
    hasher.write_bytes(new_stack_digest_blake3);
    hasher.write_bytes(previous_state_digest_blake3);
    hasher.write_bytes(new_state_digest_blake3);
    hasher.write_u32(match conflict_policy {
        ModConfigConflictPolicy::Strict => 0,
        ModConfigConflictPolicy::Warn => 1,
    });
    hasher.write_u64(affected_config_keys.len() as u64);
    for (target, keys) in affected_config_keys {
        hasher.write_str(target);
        hasher.write_u64(keys.len() as u64);
        for key in keys {
            hasher.write_str(key);
        }
    }
    hasher.write_u64(warnings.len() as u64);
    for warning in warnings {
        hasher.write_str(&warning.target_config);
        hasher.write_str(&warning.path);
        hasher.write_u32(match warning.kind {
            ConfigPatchConflictKind::ValueOverridden => 1,
            ConfigPatchConflictKind::KeyRemoved => 2,
            ConfigPatchConflictKind::TypeReplaced => 3,
        });
        match &warning.previous_origin {
            ConfigPatchOrigin::Base => hasher.write_u32(0),
            ConfigPatchOrigin::Mod {
                mod_id,
                patch_id,
                priority,
            } => {
                hasher.write_u32(1);
                hasher.write_str(mod_id.as_str());
                hasher.write_str(patch_id);
                hasher.write_i32(*priority);
            }
        }
        hasher.write_str(warning.winning_mod_id.as_str());
        hasher.write_str(&warning.winning_patch_id);
        hasher.write_i32(warning.winning_priority);
    }
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::{
        ActiveModRecord, CONFIG_PATCH_SCHEMA_VERSION, ConfigPatchOp, MOUNT_PRIORITY_MOD,
        ModCapability, ModId, ModSemVer, sha256_hex,
    };

    fn sample_digest(seed: u8) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&[seed, seed.wrapping_add(11), seed.wrapping_mul(7)]);
        hasher.finalize()
    }

    fn sample_active_mod(
        id: &str,
        priority: i32,
        with_config_cap: bool,
    ) -> Result<ActiveModRecord, String> {
        let mod_id = ModId::parse(id).map_err(|err| err.to_string())?;
        let mut capabilities = BTreeSet::new();
        capabilities.insert(ModCapability::AssetsOverlay);
        if with_config_cap {
            capabilities.insert(ModCapability::ConfigPatch);
        }
        Ok(ActiveModRecord {
            mount_id: mod_id.mount_id(),
            id: mod_id,
            version: ModSemVer::new(1, 0, 0),
            manifest_sha256: sha256_hex(format!("manifest:{id}:{priority}").as_bytes()),
            priority,
            capabilities,
        })
    }

    fn sample_base_configs() -> BTreeMap<String, BTreeMap<String, ConfigPatchValue>> {
        let mut weapon = BTreeMap::new();
        weapon.insert(String::from("damage"), ConfigPatchValue::Int(10));
        weapon.insert(String::from("cooldown_ms"), ConfigPatchValue::Int(500));

        let mut balance = BTreeMap::new();
        balance.insert(String::from("weapon"), ConfigPatchValue::Map(weapon));
        balance.insert(String::from("max_hp"), ConfigPatchValue::Int(100));

        let mut all = BTreeMap::new();
        all.insert(String::from("data/balance.ron"), balance);
        all
    }

    fn make_patch(
        patch_id: &str,
        mod_id: &str,
        priority: i32,
        ops: Vec<ConfigPatchOp>,
    ) -> Result<ModConfigPatch, String> {
        Ok(ModConfigPatch {
            schema_version: CONFIG_PATCH_SCHEMA_VERSION,
            patch_id: patch_id.to_owned(),
            mod_id: ModId::parse(mod_id).map_err(|err| err.to_string())?,
            priority,
            target_config: String::from("data/balance.ron"),
            extends: BTreeSet::new(),
            ops,
        })
    }

    #[test]
    fn safepoint_hot_reload_commits_atomically_and_increments_generation() -> Result<(), String> {
        let mut coordinator =
            ModHotReloadCoordinator::vanilla(sample_digest(1), sample_base_configs())
                .map_err(|err| err.to_string())?;
        assert_eq!(coordinator.generation(), 0);
        assert!(coordinator.is_at_safepoint());
        assert_eq!(
            coordinator
                .active()
                .config_value("data/balance.ron", "max_hp"),
            Some(&ConfigPatchValue::Int(100))
        );

        let mod_a = sample_active_mod("alpha.balance", MOUNT_PRIORITY_MOD, true)?;
        let stack = ModStackSnapshot {
            active_mods: vec![mod_a],
            vfs_snapshot_blake3: sample_digest(2),
        };
        let expected_fp = stack.to_fingerprint().map_err(|err| err.to_string())?;
        let patch = make_patch(
            "alpha.hp",
            "alpha.balance",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("max_hp"),
                value: ConfigPatchValue::Int(150),
            }],
        )?;

        let mut patches = BTreeMap::new();
        patches.insert(String::from("data/balance.ron"), vec![patch]);

        let candidate = ModHotReloadCandidate::new(stack, patches)
            .with_expected_fingerprint(expected_fp.clone())
            .with_conflict_policy(ModConfigConflictPolicy::Strict);

        coordinator.begin_step(1).map_err(|err| err.to_string())?;
        let mid_step_err = coordinator.commit_candidate_at_safepoint(candidate.clone());
        assert!(matches!(
            mid_step_err,
            Err(ModHotReloadError::NotAtSafepoint { active_tick: 1 })
        ));
        assert_eq!(coordinator.generation(), 0);

        coordinator.stage_candidate(candidate);
        assert!(coordinator.has_staged_candidate());
        coordinator.end_step(1).map_err(|err| err.to_string())?;

        let event = coordinator
            .commit_staged_at_safepoint()
            .map_err(|err| err.to_string())?;
        assert_eq!(event.generation_before, 0);
        assert_eq!(event.generation_after, 1);
        assert_eq!(event.applied_at_tick, 1);
        assert_eq!(
            event.new_stack_digest_blake3,
            expected_fp.stack_digest_blake3
        );
        assert!(!event.has_warnings());
        assert_eq!(event.total_affected_keys(), 1);
        assert!(
            event
                .affected_config_keys
                .get("data/balance.ron")
                .is_some_and(|keys| keys.contains("max_hp"))
        );
        assert_eq!(coordinator.generation(), 1);
        assert_eq!(
            coordinator
                .active()
                .config_value("data/balance.ron", "max_hp"),
            Some(&ConfigPatchValue::Int(150))
        );
        assert_eq!(coordinator.audit_log().len(), 1);
        Ok(())
    }

    #[test]
    fn strict_conflict_and_fingerprint_mismatch_rollback_with_zero_pollution() -> Result<(), String>
    {
        let mut coordinator =
            ModHotReloadCoordinator::vanilla(sample_digest(10), sample_base_configs())
                .map_err(|err| err.to_string())?;
        let baseline_hash = coordinator.state_hash();
        let baseline_active = coordinator.active().clone();

        let mod_a = sample_active_mod("alpha.mod", MOUNT_PRIORITY_MOD, true)?;
        let mod_b = sample_active_mod("beta.mod", MOUNT_PRIORITY_MOD + 1, true)?;
        let stack = ModStackSnapshot {
            active_mods: vec![mod_a, mod_b],
            vfs_snapshot_blake3: sample_digest(11),
        };

        let patch_a = make_patch(
            "alpha.dmg",
            "alpha.mod",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("weapon.damage"),
                value: ConfigPatchValue::Int(20),
            }],
        )?;
        let patch_b = make_patch(
            "beta.dmg",
            "beta.mod",
            MOUNT_PRIORITY_MOD + 1,
            vec![ConfigPatchOp::Set {
                path: String::from("weapon.damage"),
                value: ConfigPatchValue::Int(35),
            }],
        )?;

        let mut patches = BTreeMap::new();
        patches.insert(String::from("data/balance.ron"), vec![patch_a, patch_b]);

        // 1. Strict 模式拦截冲突
        let strict_candidate = ModHotReloadCandidate::new(stack.clone(), patches.clone())
            .with_conflict_policy(ModConfigConflictPolicy::Strict);
        let err = coordinator.commit_candidate_at_safepoint(strict_candidate);
        assert!(matches!(
            err,
            Err(ModHotReloadError::StrictConflictRejected { ref target_config, ref conflicts })
                if target_config == "data/balance.ron" && conflicts.len() == 1
        ));
        assert_eq!(coordinator.state_hash(), baseline_hash);
        assert_eq!(coordinator.active(), &baseline_active);
        assert!(coordinator.audit_log().is_empty());

        // 2. 指纹失配拦截
        let wrong_fp = AssetsModStackFingerprint::vanilla(sample_digest(99));
        let mismatch_candidate = ModHotReloadCandidate::new(stack.clone(), BTreeMap::new())
            .with_expected_fingerprint(wrong_fp);
        let fp_err = coordinator.commit_candidate_at_safepoint(mismatch_candidate);
        assert!(matches!(
            fp_err,
            Err(ModHotReloadError::FingerprintMismatch { .. })
        ));
        assert_eq!(coordinator.state_hash(), baseline_hash);
        assert_eq!(coordinator.active(), &baseline_active);

        // 3. Warn 模式放行并记录诊断
        let warn_candidate = ModHotReloadCandidate::new(stack, patches)
            .with_conflict_policy(ModConfigConflictPolicy::Warn);
        let warn_event = coordinator
            .commit_candidate_at_safepoint(warn_candidate)
            .map_err(|err| err.to_string())?;
        assert!(warn_event.has_warnings());
        assert_eq!(warn_event.warnings.len(), 1);
        assert_eq!(warn_event.warnings[0].path, "weapon.damage");
        assert_eq!(
            coordinator
                .active()
                .config_value("data/balance.ron", "weapon.damage"),
            Some(&ConfigPatchValue::Int(35))
        );
        Ok(())
    }

    #[test]
    fn pie_participant_roundtrip_restores_exact_baseline_state() -> Result<(), String> {
        let mut coordinator =
            ModHotReloadCoordinator::vanilla(sample_digest(20), sample_base_configs())
                .map_err(|err| err.to_string())?;
        let baseline_hash = coordinator.state_hash();

        coordinator.capture_pie_snapshot();

        coordinator.begin_step(5).map_err(|err| err.to_string())?;
        coordinator.end_step(5).map_err(|err| err.to_string())?;

        let mod_a = sample_active_mod("gamma.mod", MOUNT_PRIORITY_MOD, true)?;
        let stack = ModStackSnapshot {
            active_mods: vec![mod_a],
            vfs_snapshot_blake3: sample_digest(21),
        };
        let patch = make_patch(
            "gamma.hp",
            "gamma.mod",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("max_hp"),
                value: ConfigPatchValue::Int(250),
            }],
        )?;
        let mut patches = BTreeMap::new();
        patches.insert(String::from("data/balance.ron"), vec![patch]);

        let _ = coordinator
            .commit_candidate_at_safepoint(ModHotReloadCandidate::new(stack, patches))
            .map_err(|err| err.to_string())?;
        assert_ne!(coordinator.state_hash(), baseline_hash);
        assert_eq!(coordinator.generation(), 1);

        coordinator.reset_pie_state();
        coordinator.restore_pie_snapshot();
        assert_eq!(coordinator.state_hash(), baseline_hash);
        assert_eq!(coordinator.generation(), 0);
        assert_eq!(coordinator.current_tick(), 0);
        assert!(coordinator.audit_log().is_empty());
        assert_eq!(
            coordinator
                .active()
                .config_value("data/balance.ron", "max_hp"),
            Some(&ConfigPatchValue::Int(100))
        );
        Ok(())
    }
}

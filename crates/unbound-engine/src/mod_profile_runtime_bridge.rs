//! L3 引擎运行时 Mod 配置档激活、锁文件校验与存档隔离门禁桥接器（Spec #293）。
//!
//! 本模块在 `unbound-engine` L3 编排层统一桥接：
//! 1. 持久化配置档存储（[`ModProfileStore`]）与资产层清单锁文件（[`ModManifestLockfile`]），
//!    在加载/切换激活配置档时执行锁文件自完整性、摘要一致性、Mod 列表顺序与资产完整性校验；
//! 2. 显式失败策略（[`ModProfileLockfileFailurePolicy::StrictReject`] /
//!    [`ModProfileLockfileFailurePolicy::RollbackLastKnownGood`]），校验失败时 Fail-Fast 拒绝
//!    或原子回滚至上一稳定世代并产出结构化诊断，100% 保持运行态不损坏；
//! 3. 存档兼容性策略门禁（`evaluate_slot_mod_policy` / `evaluate_slots_mod_policy`）与
//!    不兼容存档隔离仓（[`ModQuarantineStore`]）联动；
//! 4. PIE 进入/退出快照隔离（[`PieParticipant`] + 显式会话接口），退出 PIE 自动恢复进入前
//!    激活配置档与状态指纹，零残留且 PIE 期间不污染磁盘持久化指针；
//! 5. 桥接运行态域隔离 BLAKE3 指纹与规范化 LF RON / JSON 快照导出（含 `*_into(&mut String)` 复用缓冲版本）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::{
    ModId, ModLockfileDiagnostic, ModLockfileError, ModLockfileObservedMod,
    ModLockfileVerificationReport, ModLockfileVerifyOptions, ModManifestLockfile, ModSemVer,
    verify_mod_lockfile_with_options,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};
use unbound_engine_persist::{
    BatchModSavePolicyReport, ModFingerprintEntry as PersistModFingerprintEntry,
    ModProfileDocument, ModProfileEntry, ModProfileStore, ModProfileStoreError,
    ModQuarantineBatchReport, ModQuarantineError, ModQuarantineStore, ModQuarantineTxReport,
    ModSavePolicyConfig, ModSavePolicyMode, ModStackFingerprint as PersistModStackFingerprint,
    PersistError, SlotModPolicyEvaluation, evaluate_slot_mod_policy, evaluate_slots_mod_policy,
};

use crate::mod_runtime_bridge::ModSaveGateVerdict;

/// 桥接器模式版本号。
pub const MOD_PROFILE_BRIDGE_SCHEMA_VERSION: u32 = 1;

/// PIE 参与者稳定名称。
pub const MOD_PROFILE_BRIDGE_PARTICIPANT_NAME: &str = "mod_profile_runtime_bridge";

/// 运行态 BLAKE3 摘要域隔离标签。
pub const MOD_PROFILE_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-profile-runtime-state:v1\0";

/// 配置档激活事务审计摘要域隔离标签。
pub const MOD_PROFILE_BRIDGE_ACTIVATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-profile-activation-outcome:v1\0";

/// 存档兼容性与隔离门禁报告摘要域隔离标签。
pub const MOD_PROFILE_BRIDGE_SAVE_GATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-profile-save-gate:v1\0";

/// 运行态快照摘要域隔离标签。
pub const MOD_PROFILE_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-profile-runtime-snapshot:v1\0";

const MOD_PROFILE_FALLBACK_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-profile-fallback-manifest-digest:v1\0";
const MOD_PROFILE_FALLBACK_VFS_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-profile-fallback-vfs-digest:v1\0";
const DEFAULT_MAX_HISTORY_LEN: usize = 64;

/// 锁文件校验失败时的显式桥接处理策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ModProfileLockfileFailurePolicy {
    /// Fail-Fast 严格拒绝激活/切换，原运行态 100% 保持不变。
    #[default]
    StrictReject,
    /// 自动原子回滚至上一稳定世代（优先保留当前运行态稳定世代；冷启动时尝试回溯配置档历史稳定世代）。
    RollbackLastKnownGood,
}

impl ModProfileLockfileFailurePolicy {
    /// 返回规范小写蛇形策略名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictReject => "strict_reject",
            Self::RollbackLastKnownGood => "rollback_last_known_good",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::StrictReject => 0,
            Self::RollbackLastKnownGood => 1,
        }
    }
}

/// 运行时 Mod 配置档桥接器策略配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileRuntimePolicy {
    /// 锁文件校验失败策略（`StrictReject` / `RollbackLastKnownGood`）。
    pub lockfile_failure_policy: ModProfileLockfileFailurePolicy,
    /// 是否强制要求提供锁文件；若为 `false`，当配置档未绑定 `lockfile_blake3_hex` 时允许无锁文件激活。
    pub require_lockfile: bool,
    /// 传递至 `verify_mod_lockfile_with_options` 的细粒度校验选项。
    pub verify_options: ModLockfileVerifyOptions,
    /// 存档兼容性评估策略配置。
    pub save_policy: ModSavePolicyConfig,
    /// 存档门禁触发隔离判定时，若传入了 [`ModQuarantineStore`]，是否自动登记入隔离仓。
    pub auto_quarantine_incompatible_saves: bool,
    /// 自动隔离提交成功后是否移除原始存档槽位文件。
    pub remove_source_slot_on_quarantine: bool,
    /// 内存中最多保留的激活/回滚历史记录条数（0 表示不记录历史，默认 64）。
    pub max_history_len: usize,
}

impl Default for ModProfileRuntimePolicy {
    fn default() -> Self {
        Self {
            lockfile_failure_policy: ModProfileLockfileFailurePolicy::StrictReject,
            require_lockfile: true,
            verify_options: ModLockfileVerifyOptions::default(),
            save_policy: ModSavePolicyConfig::strict(),
            auto_quarantine_incompatible_saves: true,
            remove_source_slot_on_quarantine: false,
            max_history_len: DEFAULT_MAX_HISTORY_LEN,
        }
    }
}

impl ModProfileRuntimePolicy {
    /// 设置锁文件失败处理策略。
    #[must_use]
    pub const fn with_lockfile_failure_policy(
        mut self,
        policy: ModProfileLockfileFailurePolicy,
    ) -> Self {
        self.lockfile_failure_policy = policy;
        self
    }

    /// 设置是否强制要求锁文件存在。
    #[must_use]
    pub const fn with_require_lockfile(mut self, require_lockfile: bool) -> Self {
        self.require_lockfile = require_lockfile;
        self
    }

    /// 设置锁文件细粒度校验选项。
    #[must_use]
    pub const fn with_verify_options(mut self, options: ModLockfileVerifyOptions) -> Self {
        self.verify_options = options;
        self
    }

    /// 设置存档兼容性策略。
    #[must_use]
    pub fn with_save_policy(mut self, save_policy: ModSavePolicyConfig) -> Self {
        self.save_policy = save_policy;
        self
    }

    /// 设置是否在不兼容存档门禁触发时自动登记隔离仓。
    #[must_use]
    pub const fn with_auto_quarantine_incompatible_saves(mut self, auto: bool) -> Self {
        self.auto_quarantine_incompatible_saves = auto;
        self
    }

    /// 设置隔离提交后是否删除原槽位文件。
    #[must_use]
    pub const fn with_remove_source_slot_on_quarantine(mut self, remove: bool) -> Self {
        self.remove_source_slot_on_quarantine = remove;
        self
    }

    /// 设置保留历史条数上限。
    #[must_use]
    pub const fn with_max_history_len(mut self, max_history_len: usize) -> Self {
        self.max_history_len = max_history_len;
        self
    }
}

/// 桥接器结构化诊断条目（全字段确定性可排序）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModProfileBridgeDiagnostic {
    pub severity: String,
    pub code: String,
    pub mod_id: Option<String>,
    pub virtual_path: Option<String>,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub message: String,
}

impl ModProfileBridgeDiagnostic {
    /// 构造结构化诊断条目。
    #[must_use]
    pub fn new(
        severity: impl Into<String>,
        code: impl Into<String>,
        mod_id: Option<String>,
        virtual_path: Option<String>,
        expected: Option<String>,
        actual: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: severity.into(),
            code: code.into(),
            mod_id,
            virtual_path,
            expected,
            actual,
            message: message.into(),
        }
    }

    fn from_lockfile_diagnostic(diag: &ModLockfileDiagnostic) -> Self {
        Self {
            severity: String::from("error"),
            code: format!(
                "MOD_PROFILE_LOCKFILE_{}",
                diag.kind.as_str().to_ascii_uppercase()
            ),
            mod_id: diag.mod_id.as_ref().map(|id| id.as_str().to_owned()),
            virtual_path: diag.virtual_path.clone(),
            expected: diag.expected.clone(),
            actual: diag.actual.clone(),
            message: diag.message.clone(),
        }
    }
}

/// 运行时配置档桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModProfileRuntimeBridgeError {
    ProfileStoreError { message: String },
    LockfileError { message: String },
    QuarantineError { message: String },
    PersistError { message: String },
    InvalidProfileState { message: String },
    NoActiveProfile,
    PieSessionAlreadyActive,
    PieSessionNotActive,
}

impl fmt::Display for ModProfileRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProfileStoreError { message } => {
                write!(f, "mod profile store error: {message}")
            }
            Self::LockfileError { message } => {
                write!(f, "mod lockfile error: {message}")
            }
            Self::QuarantineError { message } => {
                write!(f, "mod quarantine store error: {message}")
            }
            Self::PersistError { message } => {
                write!(f, "persist policy error: {message}")
            }
            Self::InvalidProfileState { message } => {
                write!(f, "invalid mod profile runtime state: {message}")
            }
            Self::NoActiveProfile => {
                write!(
                    f,
                    "no active mod profile is currently loaded in runtime bridge"
                )
            }
            Self::PieSessionAlreadyActive => {
                write!(f, "PIE session is already active on mod profile bridge")
            }
            Self::PieSessionNotActive => {
                write!(f, "PIE session is not active on mod profile bridge")
            }
        }
    }
}

impl std::error::Error for ModProfileRuntimeBridgeError {}

impl From<ModProfileStoreError> for ModProfileRuntimeBridgeError {
    fn from(err: ModProfileStoreError) -> Self {
        Self::ProfileStoreError {
            message: err.to_string(),
        }
    }
}

impl From<ModLockfileError> for ModProfileRuntimeBridgeError {
    fn from(err: ModLockfileError) -> Self {
        Self::LockfileError {
            message: err.to_string(),
        }
    }
}

impl From<ModQuarantineError> for ModProfileRuntimeBridgeError {
    fn from(err: ModQuarantineError) -> Self {
        Self::QuarantineError {
            message: err.to_string(),
        }
    }
}

impl From<PersistError> for ModProfileRuntimeBridgeError {
    fn from(err: PersistError) -> Self {
        Self::PersistError {
            message: err.to_string(),
        }
    }
}

/// 激活或切换运行时 Mod 配置档的请求参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileActivationRequest {
    /// 逻辑 tick（确定性序号，零墙钟时间）。
    pub tick: u64,
    /// 目标配置档 ID。
    pub profile_id: String,
    /// 与目标配置档配套的清单锁文件（若缺失且策略要求则触发门禁拦截）。
    pub lockfile: Option<ModManifestLockfile>,
    /// 可选：当前磁盘/VFS 观测到的 Mod 列表与资产摘要，用于执行资产级防篡改校验。
    pub observed_mods: Option<Vec<ModLockfileObservedMod>>,
    /// 可选：冷启动历史世代回滚时用于校验历史世代的锁文件映射（`generation -> lockfile`）。
    pub historical_lockfiles: BTreeMap<u64, ModManifestLockfile>,
    /// 可选：显式覆盖的 VFS 快照 BLAKE3 摘要；未提供时由锁文件/配置档确定性派生。
    pub vfs_snapshot_blake3: Option<[u8; 32]>,
    /// 可选：仅对本次请求生效的失败策略覆盖。
    pub failure_policy_override: Option<ModProfileLockfileFailurePolicy>,
    /// 激活成功后是否同步更新 [`ModProfileStore`] 磁盘激活指针（PIE 期间始终禁止写盘）。
    pub persist_active_pointer: bool,
}

impl ModProfileActivationRequest {
    /// 构造默认配置档激活请求。
    #[must_use]
    pub fn new(tick: u64, profile_id: impl Into<String>) -> Self {
        Self {
            tick,
            profile_id: profile_id.into(),
            lockfile: None,
            observed_mods: None,
            historical_lockfiles: BTreeMap::new(),
            vfs_snapshot_blake3: None,
            failure_policy_override: None,
            persist_active_pointer: true,
        }
    }

    /// 绑定锁文件。
    #[must_use]
    pub fn with_lockfile(mut self, lockfile: ModManifestLockfile) -> Self {
        self.lockfile = Some(lockfile);
        self
    }

    /// 绑定运行期观测到的 Mod 资产信息（输入顺序无关，桥接器内部确定性规范排序）。
    #[must_use]
    pub fn with_observed_mods(mut self, observed: Vec<ModLockfileObservedMod>) -> Self {
        self.observed_mods = Some(observed);
        self
    }

    /// 为指定历史世代注册对应的锁文件（供冷启动回滚上一稳定世代使用）。
    #[must_use]
    pub fn with_historical_lockfile(
        mut self,
        generation: u64,
        lockfile: ModManifestLockfile,
    ) -> Self {
        self.historical_lockfiles.insert(generation, lockfile);
        self
    }

    /// 设置显式 VFS 快照 BLAKE3 摘要。
    #[must_use]
    pub const fn with_vfs_snapshot_blake3(mut self, digest: [u8; 32]) -> Self {
        self.vfs_snapshot_blake3 = Some(digest);
        self
    }

    /// 覆盖本次请求的失败策略。
    #[must_use]
    pub const fn with_failure_policy_override(
        mut self,
        policy: ModProfileLockfileFailurePolicy,
    ) -> Self {
        self.failure_policy_override = Some(policy);
        self
    }

    /// 设置激活成功后是否写回磁盘激活指针。
    #[must_use]
    pub const fn with_persist_active_pointer(mut self, persist: bool) -> Self {
        self.persist_active_pointer = persist;
        self
    }
}

/// 配置档激活/切换事务最终状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModProfileActivationStatus {
    /// 锁文件与配置档全部校验通过并成功激活。
    Activated,
    /// 校验失败并按 `StrictReject`（或无可用稳定世代）拒绝，原运行态保持不变。
    Rejected,
    /// 校验失败并按 `RollbackLastKnownGood` 自动回滚至上一稳定世代。
    RolledBackToLastKnownGood,
}

impl ModProfileActivationStatus {
    /// 返回规范小写蛇形状态字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Activated => "activated",
            Self::Rejected => "rejected",
            Self::RolledBackToLastKnownGood => "rolled_back_to_last_known_good",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Activated => 0,
            Self::Rejected => 1,
            Self::RolledBackToLastKnownGood => 2,
        }
    }
}

/// 当前已激活的运行态 Mod 配置档绑定状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileActiveState {
    pub profile: ModProfileDocument,
    pub lockfile: Option<ModManifestLockfile>,
    pub enabled_mods: Vec<ModProfileEntry>,
    pub persist_fingerprint: PersistModStackFingerprint,
    pub persist_stack_digest_hex: String,
    pub activated_at_tick: u64,
}

/// 配置档激活/切换事务历史摘要条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileActivationHistoryEntry {
    pub sequence: u64,
    pub tick: u64,
    pub requested_profile_id: String,
    pub requested_profile_generation: Option<u64>,
    pub status: ModProfileActivationStatus,
    pub policy_used: ModProfileLockfileFailurePolicy,
    pub active_profile_id_after: Option<String>,
    pub active_profile_generation_after: Option<u64>,
    pub runtime_generation_before: u64,
    pub runtime_generation_after: u64,
    pub state_digest_before_hex: String,
    pub state_digest_after_hex: String,
    pub outcome_digest_hex: String,
    pub diagnostics: Vec<ModProfileBridgeDiagnostic>,
}

/// 配置档激活/切换事务确定性审计报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileActivationOutcome {
    pub schema_version: u32,
    pub sequence: u64,
    pub tick: u64,
    pub requested_profile_id: String,
    pub requested_profile_generation: Option<u64>,
    pub status: ModProfileActivationStatus,
    pub policy_used: ModProfileLockfileFailurePolicy,
    pub rolled_back: bool,
    pub active_profile_id_before: Option<String>,
    pub active_profile_generation_before: Option<u64>,
    pub active_profile_id_after: Option<String>,
    pub active_profile_generation_after: Option<u64>,
    pub runtime_generation_before: u64,
    pub runtime_generation_after: u64,
    pub state_digest_before: [u8; 32],
    pub state_digest_after: [u8; 32],
    pub lockfile_report: Option<ModLockfileVerificationReport>,
    pub diagnostics: Vec<ModProfileBridgeDiagnostic>,
    pub summary: String,
    pub outcome_digest_blake3: [u8; 32],
}

impl ModProfileActivationOutcome {
    /// 是否成功激活目标配置档。
    #[must_use]
    pub const fn is_activated(&self) -> bool {
        matches!(self.status, ModProfileActivationStatus::Activated)
    }

    /// 是否触发了自动回滚至上一稳定世代。
    #[must_use]
    pub const fn is_rolled_back(&self) -> bool {
        self.rolled_back
    }

    /// 返回审计摘要的 64 字符小写十六进制字符串。
    #[must_use]
    pub fn outcome_digest_hex(&self) -> String {
        hash_to_hex(&self.outcome_digest_blake3)
    }

    /// 返回事务前状态指纹十六进制字符串。
    #[must_use]
    pub fn state_digest_before_hex(&self) -> String {
        hash_to_hex(&self.state_digest_before)
    }

    /// 返回事务后状态指纹十六进制字符串。
    #[must_use]
    pub fn state_digest_after_hex(&self) -> String {
        hash_to_hex(&self.state_digest_after)
    }

    /// 复用目标缓冲区导出规范化 LF JSON 文本。
    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_activation_outcome_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF JSON 文本。
    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    /// 复用目标缓冲区导出规范化 LF RON 文本。
    pub fn to_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = RonWriter::new(out, pretty);
        write_activation_outcome_ron(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF RON 文本。
    #[must_use]
    pub fn to_canonical_ron(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out, pretty);
        out
    }
}

/// 单个存档槽位的兼容性检查与隔离联动门禁报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileSaveGateOutcome {
    pub schema_version: u32,
    pub slot_name: String,
    pub verdict: ModSaveGateVerdict,
    pub policy_mode: ModSavePolicyMode,
    pub active_profile_id: String,
    pub active_profile_generation: u64,
    pub runtime_generation: u64,
    pub runtime_state_digest_blake3: [u8; 32],
    pub evaluation: SlotModPolicyEvaluation,
    pub quarantined_entry_id: Option<String>,
    pub quarantine_catalog_digest_hex: Option<String>,
    pub quarantine_tx: Option<ModQuarantineTxReport>,
    pub gate_digest_blake3: [u8; 32],
}

impl ModProfileSaveGateOutcome {
    /// 槽位是否允许打开（含只读隔离模式）。
    #[must_use]
    pub const fn is_openable(&self) -> bool {
        self.verdict.is_openable()
    }

    /// 槽位是否允许读写打开。
    #[must_use]
    pub const fn is_writable(&self) -> bool {
        self.verdict.is_writable()
    }

    /// 槽位是否处于隔离/阻断判定。
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.verdict.is_quarantined()
    }

    /// 返回门禁报告摘要十六进制字符串。
    #[must_use]
    pub fn gate_digest_hex(&self) -> String {
        hash_to_hex(&self.gate_digest_blake3)
    }

    /// 复用目标缓冲区导出规范化 LF JSON 文本。
    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_save_gate_outcome_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF JSON 文本。
    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    /// 复用目标缓冲区导出规范化 LF RON 文本。
    pub fn to_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = RonWriter::new(out, pretty);
        write_save_gate_outcome_ron(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF RON 文本。
    #[must_use]
    pub fn to_canonical_ron(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out, pretty);
        out
    }
}

/// 批量存档槽位的兼容性检查与隔离联动门禁报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileBatchSaveGateOutcome {
    pub schema_version: u32,
    pub policy_mode: ModSavePolicyMode,
    pub active_profile_id: String,
    pub active_profile_generation: u64,
    pub runtime_generation: u64,
    pub runtime_state_digest_blake3: [u8; 32],
    pub slot_verdicts: BTreeMap<String, ModSaveGateVerdict>,
    pub quarantined_slot_entries: BTreeMap<String, String>,
    pub policy_report: BatchModSavePolicyReport,
    pub quarantine_batch: Option<ModQuarantineBatchReport>,
    pub gate_digest_blake3: [u8; 32],
}

impl ModProfileBatchSaveGateOutcome {
    /// 是否存在被硬阻断的槽位。
    #[must_use]
    pub const fn has_blocked_slots(&self) -> bool {
        self.policy_report.has_blocked_slots()
    }

    /// 是否存在需要隔离的槽位。
    #[must_use]
    pub const fn has_quarantined_slots(&self) -> bool {
        self.policy_report.has_quarantined_slots()
    }

    /// 返回批量门禁报告摘要十六进制字符串。
    #[must_use]
    pub fn gate_digest_hex(&self) -> String {
        hash_to_hex(&self.gate_digest_blake3)
    }

    /// 复用目标缓冲区导出规范化 LF JSON 文本。
    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_batch_save_gate_outcome_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF JSON 文本。
    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    /// 复用目标缓冲区导出规范化 LF RON 文本。
    pub fn to_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = RonWriter::new(out, pretty);
        write_batch_save_gate_outcome_ron(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF RON 文本。
    #[must_use]
    pub fn to_canonical_ron(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out, pretty);
        out
    }
}

/// 桥接运行态的确定性快照（支持规范化 LF RON / JSON 与 `*_into` 复用缓冲导出）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub activation_sequence: u64,
    pub in_pie_session: bool,
    pub lockfile_failure_policy: ModProfileLockfileFailurePolicy,
    pub require_lockfile: bool,
    pub save_policy_mode: ModSavePolicyMode,
    pub active_profile_id: Option<String>,
    pub active_profile_name: Option<String>,
    pub active_profile_generation: Option<u64>,
    pub active_profile_content_blake3_hex: Option<String>,
    pub active_lockfile_digest_hex: Option<String>,
    pub active_enabled_mods: Vec<ModProfileEntry>,
    pub active_persist_stack_digest_hex: Option<String>,
    pub last_known_good_profile_id: Option<String>,
    pub last_known_good_generation: Option<u64>,
    pub quarantined_slot_entries: BTreeMap<String, String>,
    pub history: Vec<ModProfileActivationHistoryEntry>,
    pub state_digest_hex: String,
    pub snapshot_digest_blake3: [u8; 32],
    pub snapshot_digest_hex: String,
}

impl ModProfileRuntimeSnapshot {
    /// 复用目标缓冲区导出规范化 LF JSON 文本。
    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_runtime_snapshot_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF JSON 文本。
    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    /// 复用目标缓冲区导出规范化 LF RON 文本。
    pub fn to_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = RonWriter::new(out, pretty);
        write_runtime_snapshot_ron(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF RON 文本。
    #[must_use]
    pub fn to_canonical_ron(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out, pretty);
        out
    }
}

#[derive(Debug, Clone)]
struct ModProfilePieSnapshot {
    runtime_generation: u64,
    activation_sequence: u64,
    active: Option<ModProfileActiveState>,
    last_known_good: Option<ModProfileActiveState>,
    quarantined_slot_entries: BTreeMap<String, String>,
    history: Vec<ModProfileActivationHistoryEntry>,
    state_digest_blake3: [u8; 32],
}

/// L3 引擎运行时 Mod 配置档激活、锁文件校验与存档隔离门禁桥接器。
#[derive(Debug, Clone)]
pub struct ModProfileRuntimeBridge {
    policy: ModProfileRuntimePolicy,
    runtime_generation: u64,
    activation_sequence: u64,
    active: Option<ModProfileActiveState>,
    last_known_good: Option<ModProfileActiveState>,
    quarantined_slot_entries: BTreeMap<String, String>,
    history: Vec<ModProfileActivationHistoryEntry>,
    state_digest_blake3: [u8; 32],
    pie_snapshot: Option<ModProfilePieSnapshot>,
}

impl ModProfileRuntimeBridge {
    /// 使用指定策略创建空运行态桥接器。
    ///
    /// # Errors
    ///
    /// 当 `policy.save_policy` 校验失败时返回 [`ModProfileRuntimeBridgeError::PersistError`]。
    pub fn new(policy: ModProfileRuntimePolicy) -> Result<Self, ModProfileRuntimeBridgeError> {
        policy.save_policy.validate()?;
        let mut bridge = Self {
            policy,
            runtime_generation: 0,
            activation_sequence: 0,
            active: None,
            last_known_good: None,
            quarantined_slot_entries: BTreeMap::new(),
            history: Vec::new(),
            state_digest_blake3: [0_u8; 32],
            pie_snapshot: None,
        };
        bridge.refresh_state_digest();
        Ok(bridge)
    }

    /// 使用默认严格策略创建桥接器。
    ///
    /// # Errors
    ///
    /// 当默认策略校验失败时返回 [`ModProfileRuntimeBridgeError`]。
    pub fn with_default_policy() -> Result<Self, ModProfileRuntimeBridgeError> {
        Self::new(ModProfileRuntimePolicy::default())
    }

    /// 返回当前桥接器策略。
    #[must_use]
    pub const fn policy(&self) -> &ModProfileRuntimePolicy {
        &self.policy
    }

    /// 更新桥接器策略并刷新运行态指纹。
    ///
    /// # Errors
    ///
    /// 当新策略的 `save_policy` 非法时返回 [`ModProfileRuntimeBridgeError`]。
    pub fn set_policy(
        &mut self,
        policy: ModProfileRuntimePolicy,
    ) -> Result<(), ModProfileRuntimeBridgeError> {
        policy.save_policy.validate()?;
        self.policy = policy;
        self.refresh_state_digest();
        Ok(())
    }

    /// 返回当前桥接器逻辑世代号。
    #[must_use]
    pub const fn runtime_generation(&self) -> u64 {
        self.runtime_generation
    }

    /// 返回累计激活请求序列号。
    #[must_use]
    pub const fn activation_sequence(&self) -> u64 {
        self.activation_sequence
    }

    /// 返回当前激活配置档运行态。
    #[must_use]
    pub const fn active_state(&self) -> Option<&ModProfileActiveState> {
        self.active.as_ref()
    }

    /// 返回当前激活配置档 ID。
    #[must_use]
    pub fn active_profile_id(&self) -> Option<&str> {
        self.active
            .as_ref()
            .map(|state| state.profile.profile_id.as_str())
    }

    /// 返回当前激活配置档的持久化世代号。
    #[must_use]
    pub fn active_profile_generation(&self) -> Option<u64> {
        self.active.as_ref().map(|state| state.profile.generation)
    }

    /// 返回当前激活配置档对应的 `PersistModStackFingerprint`。
    #[must_use]
    pub fn active_persist_fingerprint(&self) -> Option<&PersistModStackFingerprint> {
        self.active.as_ref().map(|state| &state.persist_fingerprint)
    }

    /// 返回上一稳定世代运行态。
    #[must_use]
    pub const fn last_known_good_state(&self) -> Option<&ModProfileActiveState> {
        self.last_known_good.as_ref()
    }

    /// 返回当前已登记隔离的槽位到隔离条目 ID 映射。
    #[must_use]
    pub const fn quarantined_slot_entries(&self) -> &BTreeMap<String, String> {
        &self.quarantined_slot_entries
    }

    /// 返回激活/切换/回滚历史记录切片。
    #[must_use]
    pub fn history(&self) -> &[ModProfileActivationHistoryEntry] {
        &self.history
    }

    /// 返回确定性运行态 BLAKE3 指纹（32 字节）。
    #[must_use]
    pub const fn state_digest_blake3(&self) -> [u8; 32] {
        self.state_digest_blake3
    }

    /// 返回确定性运行态 BLAKE3 指纹（64 字符小写十六进制）。
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    /// 当前是否处于 PIE 隔离会话中。
    #[must_use]
    pub const fn is_in_pie_session(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    /// 进入 PIE 隔离会话，捕获进入前完整运行态快照并返回进入前状态指纹。
    ///
    /// # Errors
    ///
    /// 若已处于 PIE 会话中则返回 [`ModProfileRuntimeBridgeError::PieSessionAlreadyActive`]。
    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], ModProfileRuntimeBridgeError> {
        if self.pie_snapshot.is_some() {
            return Err(ModProfileRuntimeBridgeError::PieSessionAlreadyActive);
        }
        let pre_pie_digest = self.state_digest_blake3;
        self.capture_pie_snapshot();
        Ok(pre_pie_digest)
    }

    /// 退出 PIE 隔离会话，原子恢复进入前激活配置档、历史、隔离登记与状态指纹，零残留。
    ///
    /// # Errors
    ///
    /// 若当前不在 PIE 会话中则返回 [`ModProfileRuntimeBridgeError::PieSessionNotActive`]。
    pub fn exit_pie_session(&mut self) -> Result<[u8; 32], ModProfileRuntimeBridgeError> {
        if self.pie_snapshot.is_none() {
            return Err(ModProfileRuntimeBridgeError::PieSessionNotActive);
        }
        self.restore_pie_snapshot();
        Ok(self.state_digest_blake3)
    }

    /// 从 [`ModProfileStore`] 加载当前磁盘激活配置档并执行锁文件门禁校验后激活。
    ///
    /// # Errors
    ///
    /// 当存储读取失败或存储中尚未设置激活配置档时返回 [`ModProfileRuntimeBridgeError`]。
    pub fn activate_current_from_store(
        &mut self,
        store: &ModProfileStore,
        tick: u64,
        lockfile: Option<ModManifestLockfile>,
        observed_mods: Option<Vec<ModLockfileObservedMod>>,
    ) -> Result<ModProfileActivationOutcome, ModProfileRuntimeBridgeError> {
        let Some(active_doc) = store.get_active_profile()? else {
            return Err(ModProfileRuntimeBridgeError::NoActiveProfile);
        };
        let mut request = ModProfileActivationRequest::new(tick, active_doc.profile_id.clone())
            .with_persist_active_pointer(false);
        if let Some(lf) = lockfile {
            request = request.with_lockfile(lf);
        }
        if let Some(obs) = observed_mods {
            request = request.with_observed_mods(obs);
        }
        self.activate_profile_from_store(store, request)
    }

    /// 从 [`ModProfileStore`] 加载指定配置档并执行锁文件门禁校验与策略决策（激活 / 拒绝 / 回滚上一稳定世代）。
    ///
    /// # Errors
    ///
    /// 当磁盘读取或目标配置档不存在等不可恢复的存储错误发生时返回 [`ModProfileRuntimeBridgeError`]。
    pub fn activate_profile_from_store(
        &mut self,
        store: &ModProfileStore,
        request: ModProfileActivationRequest,
    ) -> Result<ModProfileActivationOutcome, ModProfileRuntimeBridgeError> {
        let Some(profile_doc) = store.get_profile(&request.profile_id)? else {
            return Err(ModProfileStoreError::ProfileNotFound {
                profile_id: request.profile_id,
            }
            .into());
        };
        self.activate_profile_internal(Some(store), profile_doc, request)
    }

    /// 直接对内存中的 [`ModProfileDocument`] 执行锁文件门禁校验与策略激活（无需磁盘存储）。
    ///
    /// # Errors
    ///
    /// 当配置档自身结构损坏或生成持久化指纹失败时返回 [`ModProfileRuntimeBridgeError`]。
    pub fn activate_profile_document(
        &mut self,
        profile_doc: ModProfileDocument,
        request: ModProfileActivationRequest,
    ) -> Result<ModProfileActivationOutcome, ModProfileRuntimeBridgeError> {
        self.activate_profile_internal(None, profile_doc, request)
    }

    fn activate_profile_internal(
        &mut self,
        store: Option<&ModProfileStore>,
        profile_doc: ModProfileDocument,
        request: ModProfileActivationRequest,
    ) -> Result<ModProfileActivationOutcome, ModProfileRuntimeBridgeError> {
        profile_doc.validate()?;

        let effective_policy = request
            .failure_policy_override
            .unwrap_or(self.policy.lockfile_failure_policy);
        let runtime_generation_before = self.runtime_generation;
        let state_digest_before = self.state_digest_blake3;
        let active_profile_id_before = self.active_profile_id().map(str::to_owned);
        let active_profile_generation_before = self.active_profile_generation();

        let (mut diagnostics, lockfile_report) = validate_profile_with_lockfile(
            &profile_doc,
            request.lockfile.as_ref(),
            request.observed_mods.as_deref(),
            &self.policy,
        );
        diagnostics.sort();

        if diagnostics.is_empty() {
            let new_active = build_active_state(
                profile_doc,
                request.lockfile,
                request.vfs_snapshot_blake3,
                request.tick,
            )?;

            // PIE 会话期间严禁写回磁盘激活指针，保证退出 PIE 后零残留。
            if let Some(profile_store) = store
                && request.persist_active_pointer
                && !self.is_in_pie_session()
            {
                let _ = profile_store.set_active_profile(&new_active.profile.profile_id)?;
            }

            self.runtime_generation = self.runtime_generation.saturating_add(1);
            self.activation_sequence = self.activation_sequence.saturating_add(1);
            self.active = Some(new_active.clone());
            self.last_known_good = Some(new_active);
            self.refresh_state_digest();

            let active_profile_id_after = self.active_profile_id().map(str::to_owned);
            let active_profile_generation_after = self.active_profile_generation();
            let summary = format!(
                "activated profile `{}` generation {} (runtime_gen={})",
                active_profile_id_after.as_deref().unwrap_or(""),
                active_profile_generation_after.unwrap_or(0),
                self.runtime_generation
            );

            let outcome = self.finalize_activation_outcome(
                request.tick,
                request.profile_id,
                Some(active_profile_generation_after.unwrap_or(0)),
                ModProfileActivationStatus::Activated,
                effective_policy,
                false,
                active_profile_id_before,
                active_profile_generation_before,
                runtime_generation_before,
                state_digest_before,
                lockfile_report,
                diagnostics,
                summary,
            );
            return Ok(outcome);
        }

        // 校验失败分支：严格按显式策略处理，保证运行态 100% 不损坏。
        match effective_policy {
            ModProfileLockfileFailurePolicy::StrictReject => {
                self.activation_sequence = self.activation_sequence.saturating_add(1);
                let summary = format!(
                    "rejected profile `{}` gen {} under strict_reject with {} diagnostic(s); active runtime state preserved",
                    profile_doc.profile_id,
                    profile_doc.generation,
                    diagnostics.len()
                );
                let outcome = self.finalize_activation_outcome(
                    request.tick,
                    request.profile_id,
                    Some(profile_doc.generation),
                    ModProfileActivationStatus::Rejected,
                    effective_policy,
                    false,
                    active_profile_id_before,
                    active_profile_generation_before,
                    runtime_generation_before,
                    state_digest_before,
                    lockfile_report,
                    diagnostics,
                    summary,
                );
                Ok(outcome)
            }
            ModProfileLockfileFailurePolicy::RollbackLastKnownGood => {
                // 优先 1：运行态已有上一稳定世代 -> 保持并回滚至运行态 LKG，原运行态零损坏。
                if let Some(lkg) = self.last_known_good.clone() {
                    self.active = Some(lkg.clone());
                    self.activation_sequence = self.activation_sequence.saturating_add(1);
                    diagnostics.push(ModProfileBridgeDiagnostic::new(
                        "warning",
                        "MOD_PROFILE_ROLLED_BACK_LAST_KNOWN_GOOD",
                        None,
                        None,
                        Some(format!(
                            "{}@gen{}",
                            lkg.profile.profile_id, lkg.profile.generation
                        )),
                        Some(format!(
                            "{}@gen{}",
                            profile_doc.profile_id, profile_doc.generation
                        )),
                        format!(
                            "lockfile verification failed for `{}` gen {}; atomically preserved last-known-good `{}` gen {}",
                            profile_doc.profile_id,
                            profile_doc.generation,
                            lkg.profile.profile_id,
                            lkg.profile.generation
                        ),
                    ));
                    diagnostics.sort();

                    let summary = format!(
                        "rolled back to last-known-good profile `{}` gen {} after `{}` gen {} failed lockfile gate",
                        lkg.profile.profile_id,
                        lkg.profile.generation,
                        profile_doc.profile_id,
                        profile_doc.generation
                    );
                    let outcome = self.finalize_activation_outcome(
                        request.tick,
                        request.profile_id,
                        Some(profile_doc.generation),
                        ModProfileActivationStatus::RolledBackToLastKnownGood,
                        effective_policy,
                        true,
                        active_profile_id_before,
                        active_profile_generation_before,
                        runtime_generation_before,
                        state_digest_before,
                        lockfile_report,
                        diagnostics,
                        summary,
                    );
                    return Ok(outcome);
                }

                // 优先 2：冷启动时无内存 LKG，尝试从 ModProfileStore 历史世代回溯最近一个可通过锁文件门禁的稳定世代。
                if let Some(profile_store) = store
                    && let Some((restored_doc, restored_lockfile)) = self
                        .find_valid_historical_generation(
                            profile_store,
                            &profile_doc.profile_id,
                            &request,
                        )?
                {
                    let restored_from_gen = restored_doc.generation;
                    let final_doc = if request.persist_active_pointer && !self.is_in_pie_session() {
                        let rb = profile_store.rollback_profile_to_generation(
                            &profile_doc.profile_id,
                            restored_from_gen,
                        )?;
                        let _ = profile_store.set_active_profile(&rb.profile_id)?;
                        rb.document
                    } else {
                        restored_doc
                    };

                    let restored_state = build_active_state(
                        final_doc.clone(),
                        restored_lockfile,
                        request.vfs_snapshot_blake3,
                        request.tick,
                    )?;
                    self.runtime_generation = self.runtime_generation.saturating_add(1);
                    self.activation_sequence = self.activation_sequence.saturating_add(1);
                    self.active = Some(restored_state.clone());
                    self.last_known_good = Some(restored_state);
                    self.refresh_state_digest();

                    diagnostics.push(ModProfileBridgeDiagnostic::new(
                        "warning",
                        "MOD_PROFILE_ROLLED_BACK_LAST_KNOWN_GOOD",
                        None,
                        None,
                        Some(format!("{}@gen{}", final_doc.profile_id, restored_from_gen)),
                        Some(format!(
                            "{}@gen{}",
                            profile_doc.profile_id, profile_doc.generation
                        )),
                        format!(
                            "rolled back `{}` from failed gen {} to verified historical gen {} (active gen {})",
                            profile_doc.profile_id,
                            profile_doc.generation,
                            restored_from_gen,
                            final_doc.generation
                        ),
                    ));
                    diagnostics.sort();

                    let summary = format!(
                        "rolled back `{}` from failed gen {} to historical gen {} (now gen {})",
                        profile_doc.profile_id,
                        profile_doc.generation,
                        restored_from_gen,
                        final_doc.generation
                    );
                    let outcome = self.finalize_activation_outcome(
                        request.tick,
                        request.profile_id,
                        Some(profile_doc.generation),
                        ModProfileActivationStatus::RolledBackToLastKnownGood,
                        effective_policy,
                        true,
                        active_profile_id_before,
                        active_profile_generation_before,
                        runtime_generation_before,
                        state_digest_before,
                        lockfile_report,
                        diagnostics,
                        summary,
                    );
                    return Ok(outcome);
                }

                // 无可用稳定世代可回滚 -> 严格拒绝，保持空态不损坏。
                self.activation_sequence = self.activation_sequence.saturating_add(1);
                diagnostics.push(ModProfileBridgeDiagnostic::new(
                    "error",
                    "MOD_PROFILE_ROLLBACK_UNAVAILABLE",
                    None,
                    None,
                    None,
                    Some(format!(
                        "{}@gen{}",
                        profile_doc.profile_id, profile_doc.generation
                    )),
                    format!(
                        "no verified last-known-good generation available for rollback of `{}` gen {}",
                        profile_doc.profile_id, profile_doc.generation
                    ),
                ));
                diagnostics.sort();
                let summary = format!(
                    "rejected `{}` gen {}: lockfile verification failed and no last-known-good generation is available",
                    profile_doc.profile_id, profile_doc.generation
                );
                let outcome = self.finalize_activation_outcome(
                    request.tick,
                    request.profile_id,
                    Some(profile_doc.generation),
                    ModProfileActivationStatus::Rejected,
                    effective_policy,
                    false,
                    active_profile_id_before,
                    active_profile_generation_before,
                    runtime_generation_before,
                    state_digest_before,
                    lockfile_report,
                    diagnostics,
                    summary,
                );
                Ok(outcome)
            }
        }
    }

    fn find_valid_historical_generation(
        &self,
        store: &ModProfileStore,
        profile_id: &str,
        request: &ModProfileActivationRequest,
    ) -> Result<
        Option<(ModProfileDocument, Option<ModManifestLockfile>)>,
        ModProfileRuntimeBridgeError,
    > {
        let mut history_docs = store.list_profile_history(profile_id)?;
        history_docs.reverse();
        for candidate in history_docs {
            let candidate_lockfile = request
                .historical_lockfiles
                .get(&candidate.generation)
                .cloned()
                .or_else(|| request.lockfile.clone());
            let (diags, _) = validate_profile_with_lockfile(
                &candidate,
                candidate_lockfile.as_ref(),
                None,
                &self.policy,
            );
            if diags.is_empty() {
                return Ok(Some((candidate, candidate_lockfile)));
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_activation_outcome(
        &mut self,
        tick: u64,
        requested_profile_id: String,
        requested_profile_generation: Option<u64>,
        status: ModProfileActivationStatus,
        policy_used: ModProfileLockfileFailurePolicy,
        rolled_back: bool,
        active_profile_id_before: Option<String>,
        active_profile_generation_before: Option<u64>,
        runtime_generation_before: u64,
        state_digest_before: [u8; 32],
        lockfile_report: Option<ModLockfileVerificationReport>,
        diagnostics: Vec<ModProfileBridgeDiagnostic>,
        summary: String,
    ) -> ModProfileActivationOutcome {
        let sequence = self.activation_sequence;
        let runtime_generation_after = self.runtime_generation;
        let state_digest_after = self.state_digest_blake3;
        let active_profile_id_after = self.active_profile_id().map(str::to_owned);
        let active_profile_generation_after = self.active_profile_generation();

        let outcome_digest_blake3 = compute_activation_outcome_digest(
            sequence,
            tick,
            &requested_profile_id,
            requested_profile_generation,
            status,
            policy_used,
            rolled_back,
            active_profile_id_before.as_deref(),
            active_profile_generation_before,
            active_profile_id_after.as_deref(),
            active_profile_generation_after,
            runtime_generation_before,
            runtime_generation_after,
            &state_digest_before,
            &state_digest_after,
            &diagnostics,
        );

        let outcome = ModProfileActivationOutcome {
            schema_version: MOD_PROFILE_BRIDGE_SCHEMA_VERSION,
            sequence,
            tick,
            requested_profile_id: requested_profile_id.clone(),
            requested_profile_generation,
            status,
            policy_used,
            rolled_back,
            active_profile_id_before,
            active_profile_generation_before,
            active_profile_id_after: active_profile_id_after.clone(),
            active_profile_generation_after,
            runtime_generation_before,
            runtime_generation_after,
            state_digest_before,
            state_digest_after,
            lockfile_report,
            diagnostics: diagnostics.clone(),
            summary,
            outcome_digest_blake3,
        };

        if self.policy.max_history_len > 0 {
            self.history.push(ModProfileActivationHistoryEntry {
                sequence,
                tick,
                requested_profile_id,
                requested_profile_generation,
                status,
                policy_used,
                active_profile_id_after,
                active_profile_generation_after,
                runtime_generation_before,
                runtime_generation_after,
                state_digest_before_hex: hash_to_hex(&state_digest_before),
                state_digest_after_hex: hash_to_hex(&state_digest_after),
                outcome_digest_hex: hash_to_hex(&outcome_digest_blake3),
                diagnostics,
            });
            if self.history.len() > self.policy.max_history_len {
                let overflow = self.history.len() - self.policy.max_history_len;
                self.history.drain(0..overflow);
            }
        }

        outcome
    }

    /// 对单个存档槽位执行兼容性门禁检查；若不兼容且配置启用自动隔离并传入 [`ModQuarantineStore`]，
    /// 则同步登记隔离仓并记录至运行态。
    ///
    /// # Errors
    ///
    /// 当尚无激活配置档、策略评估失败或隔离仓原子写入失败时返回 [`ModProfileRuntimeBridgeError`]。
    pub fn evaluate_save_slot(
        &mut self,
        slot_name: &str,
        saved_fingerprint: Option<&PersistModStackFingerprint>,
        quarantine_store: Option<&ModQuarantineStore>,
        logical_sequence: u64,
    ) -> Result<ModProfileSaveGateOutcome, ModProfileRuntimeBridgeError> {
        let Some(active) = self.active.as_ref() else {
            return Err(ModProfileRuntimeBridgeError::NoActiveProfile);
        };
        let active_profile_id = active.profile.profile_id.clone();
        let active_profile_generation = active.profile.generation;
        let current_fp = active.persist_fingerprint.clone();

        let evaluation = evaluate_slot_mod_policy(
            slot_name,
            saved_fingerprint,
            Some(&current_fp),
            &self.policy.save_policy,
        )?;
        let verdict = ModSaveGateVerdict::from_open_decision(evaluation.decision);

        let mut quarantined_entry_id = None;
        let mut quarantine_catalog_digest_hex = None;
        let mut quarantine_tx = None;

        if evaluation.decision.requires_quarantine_entry()
            && self.policy.auto_quarantine_incompatible_saves
            && let Some(store) = quarantine_store
        {
            let tx = store.quarantine_slot_from_evaluation(
                &evaluation,
                logical_sequence,
                self.policy.remove_source_slot_on_quarantine,
            )?;
            let entry_id = tx.entry.entry_id.clone();
            quarantined_entry_id = Some(entry_id.clone());
            quarantine_catalog_digest_hex = Some(tx.catalog_digest_hex.clone());
            quarantine_tx = Some(tx);
            self.quarantined_slot_entries
                .insert(slot_name.to_owned(), entry_id);
            self.refresh_state_digest();
        }

        let runtime_generation = self.runtime_generation;
        let runtime_state_digest_blake3 = self.state_digest_blake3;
        let gate_digest_blake3 = compute_save_gate_digest(
            slot_name,
            verdict,
            self.policy.save_policy.mode,
            &active_profile_id,
            active_profile_generation,
            runtime_generation,
            &runtime_state_digest_blake3,
            &evaluation,
            quarantined_entry_id.as_deref(),
        );

        Ok(ModProfileSaveGateOutcome {
            schema_version: MOD_PROFILE_BRIDGE_SCHEMA_VERSION,
            slot_name: slot_name.to_owned(),
            verdict,
            policy_mode: self.policy.save_policy.mode,
            active_profile_id,
            active_profile_generation,
            runtime_generation,
            runtime_state_digest_blake3,
            evaluation,
            quarantined_entry_id,
            quarantine_catalog_digest_hex,
            quarantine_tx,
            gate_digest_blake3,
        })
    }

    /// 批量评估存档槽位兼容性（跨输入顺序确定性），并可选联动 [`ModQuarantineStore`] 批量登记不兼容槽位。
    ///
    /// # Errors
    ///
    /// 当尚无激活配置档、策略评估失败或隔离仓原子写入失败时返回 [`ModProfileRuntimeBridgeError`]。
    pub fn evaluate_save_slots_batch<'a, I>(
        &mut self,
        slots: I,
        quarantine_store: Option<&ModQuarantineStore>,
        logical_sequence: u64,
    ) -> Result<ModProfileBatchSaveGateOutcome, ModProfileRuntimeBridgeError>
    where
        I: IntoIterator<Item = (&'a str, Option<&'a PersistModStackFingerprint>)>,
    {
        let Some(active) = self.active.as_ref() else {
            return Err(ModProfileRuntimeBridgeError::NoActiveProfile);
        };
        let active_profile_id = active.profile.profile_id.clone();
        let active_profile_generation = active.profile.generation;
        let current_fp = active.persist_fingerprint.clone();

        let mut ordered_slots: BTreeMap<&'a str, Option<&'a PersistModStackFingerprint>> =
            BTreeMap::new();
        for (slot_name, fp) in slots {
            ordered_slots.insert(slot_name, fp);
        }

        let policy_report = evaluate_slots_mod_policy(
            ordered_slots.iter().map(|(&name, &fp)| (name, fp)),
            Some(&current_fp),
            &self.policy.save_policy,
        )?;

        let mut slot_verdicts = BTreeMap::new();
        for (slot_name, eval) in &policy_report.entries {
            slot_verdicts.insert(
                slot_name.clone(),
                ModSaveGateVerdict::from_open_decision(eval.decision),
            );
        }

        let mut quarantined_slot_entries = BTreeMap::new();
        let mut quarantine_batch = None;

        if self.policy.auto_quarantine_incompatible_saves
            && let Some(store) = quarantine_store
            && policy_report.has_quarantined_slots()
        {
            let batch = store.quarantine_from_policy_report(
                &policy_report,
                logical_sequence,
                self.policy.remove_source_slot_on_quarantine,
            )?;
            for entry in batch.quarantined_entries.values() {
                quarantined_slot_entries.insert(entry.slot_name.clone(), entry.entry_id.clone());
                self.quarantined_slot_entries
                    .insert(entry.slot_name.clone(), entry.entry_id.clone());
            }
            quarantine_batch = Some(batch);
            self.refresh_state_digest();
        }

        let runtime_generation = self.runtime_generation;
        let runtime_state_digest_blake3 = self.state_digest_blake3;
        let gate_digest_blake3 = compute_batch_save_gate_digest(
            self.policy.save_policy.mode,
            &active_profile_id,
            active_profile_generation,
            runtime_generation,
            &runtime_state_digest_blake3,
            &slot_verdicts,
            &quarantined_slot_entries,
            &policy_report.report_digest_hex,
        );

        Ok(ModProfileBatchSaveGateOutcome {
            schema_version: MOD_PROFILE_BRIDGE_SCHEMA_VERSION,
            policy_mode: self.policy.save_policy.mode,
            active_profile_id,
            active_profile_generation,
            runtime_generation,
            runtime_state_digest_blake3,
            slot_verdicts,
            quarantined_slot_entries,
            policy_report,
            quarantine_batch,
            gate_digest_blake3,
        })
    }

    /// 导出桥接运行态的确定性快照对象。
    #[must_use]
    pub fn export_snapshot(&self) -> ModProfileRuntimeSnapshot {
        let active_profile_id = self.active.as_ref().map(|s| s.profile.profile_id.clone());
        let active_profile_name = self.active.as_ref().map(|s| s.profile.name.clone());
        let active_profile_generation = self.active.as_ref().map(|s| s.profile.generation);
        let active_profile_content_blake3_hex = self
            .active
            .as_ref()
            .map(|s| s.profile.content_blake3_hex.clone());
        let active_lockfile_digest_hex = self.active.as_ref().and_then(|s| {
            s.lockfile
                .as_ref()
                .map(ModManifestLockfile::lockfile_digest_hex)
        });
        let active_enabled_mods = self
            .active
            .as_ref()
            .map(|s| s.enabled_mods.clone())
            .unwrap_or_default();
        let active_persist_stack_digest_hex = self
            .active
            .as_ref()
            .map(|s| s.persist_stack_digest_hex.clone());
        let last_known_good_profile_id = self
            .last_known_good
            .as_ref()
            .map(|s| s.profile.profile_id.clone());
        let last_known_good_generation =
            self.last_known_good.as_ref().map(|s| s.profile.generation);
        let state_digest_hex = hash_to_hex(&self.state_digest_blake3);

        let mut snapshot = ModProfileRuntimeSnapshot {
            schema_version: MOD_PROFILE_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            activation_sequence: self.activation_sequence,
            in_pie_session: self.is_in_pie_session(),
            lockfile_failure_policy: self.policy.lockfile_failure_policy,
            require_lockfile: self.policy.require_lockfile,
            save_policy_mode: self.policy.save_policy.mode,
            active_profile_id,
            active_profile_name,
            active_profile_generation,
            active_profile_content_blake3_hex,
            active_lockfile_digest_hex,
            active_enabled_mods,
            active_persist_stack_digest_hex,
            last_known_good_profile_id,
            last_known_good_generation,
            quarantined_slot_entries: self.quarantined_slot_entries.clone(),
            history: self.history.clone(),
            state_digest_hex,
            snapshot_digest_blake3: [0_u8; 32],
            snapshot_digest_hex: String::new(),
        };
        let digest = compute_runtime_snapshot_digest(&snapshot);
        snapshot.snapshot_digest_blake3 = digest;
        snapshot.snapshot_digest_hex = hash_to_hex(&digest);
        snapshot
    }

    /// 复用缓冲区直接导出当前运行态的规范化 LF JSON 快照。
    pub fn export_canonical_json_into(&self, out: &mut String, pretty: bool) {
        self.export_snapshot().to_canonical_json_into(out, pretty);
    }

    /// 导出当前运行态的规范化 LF JSON 快照。
    #[must_use]
    pub fn export_canonical_json(&self, pretty: bool) -> String {
        self.export_snapshot().to_canonical_json(pretty)
    }

    /// 复用缓冲区直接导出当前运行态的规范化 LF RON 快照。
    pub fn export_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        self.export_snapshot().to_canonical_ron_into(out, pretty);
    }

    /// 导出当前运行态的规范化 LF RON 快照。
    #[must_use]
    pub fn export_canonical_ron(&self, pretty: bool) -> String {
        self.export_snapshot().to_canonical_ron(pretty)
    }

    fn refresh_state_digest(&mut self) {
        self.state_digest_blake3 = compute_runtime_state_digest(
            self.runtime_generation,
            self.policy.lockfile_failure_policy,
            self.policy.require_lockfile,
            self.policy.save_policy.mode,
            self.active.as_ref(),
            self.last_known_good.as_ref(),
            &self.quarantined_slot_entries,
        );
    }
}

impl PieParticipant for ModProfileRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        MOD_PROFILE_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ModProfilePieSnapshot {
            runtime_generation: self.runtime_generation,
            activation_sequence: self.activation_sequence,
            active: self.active.clone(),
            last_known_good: self.last_known_good.clone(),
            quarantined_slot_entries: self.quarantined_slot_entries.clone(),
            history: self.history.clone(),
            state_digest_blake3: self.state_digest_blake3,
        });
    }

    fn reset_pie_state(&mut self) {
        if let Some(saved) = self.pie_snapshot.as_ref() {
            self.runtime_generation = saved.runtime_generation;
            self.activation_sequence = saved.activation_sequence;
            self.active = saved.active.clone();
            self.last_known_good = saved.last_known_good.clone();
            self.quarantined_slot_entries = saved.quarantined_slot_entries.clone();
            self.history = saved.history.clone();
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.runtime_generation = saved.runtime_generation;
            self.activation_sequence = saved.activation_sequence;
            self.active = saved.active;
            self.last_known_good = saved.last_known_good;
            self.quarantined_slot_entries = saved.quarantined_slot_entries;
            self.history = saved.history;
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest_blake3
    }
}

fn validate_profile_with_lockfile(
    profile_doc: &ModProfileDocument,
    lockfile: Option<&ModManifestLockfile>,
    observed_mods: Option<&[ModLockfileObservedMod]>,
    policy: &ModProfileRuntimePolicy,
) -> (
    Vec<ModProfileBridgeDiagnostic>,
    Option<ModLockfileVerificationReport>,
) {
    let mut diagnostics = Vec::new();
    let Some(lockfile) = lockfile else {
        if policy.require_lockfile || profile_doc.lockfile_blake3_hex.is_some() {
            diagnostics.push(ModProfileBridgeDiagnostic::new(
                "error",
                "MOD_PROFILE_LOCKFILE_MISSING",
                None,
                None,
                profile_doc.lockfile_blake3_hex.clone(),
                None,
                format!(
                    "profile `{}` gen {} requires a lockfile for activation",
                    profile_doc.profile_id, profile_doc.generation
                ),
            ));
        }
        return (diagnostics, None);
    };

    // 1. 锁文件自身完整性（防篡改）检查
    if policy.verify_options.verify_lockfile_self_digest && !lockfile.verify_self_digest() {
        let mut scratch = Vec::with_capacity(256);
        let computed = lockfile.compute_digest_blake3_into(&mut scratch);
        diagnostics.push(ModProfileBridgeDiagnostic::new(
            "error",
            "MOD_PROFILE_LOCKFILE_SELF_TAMPERED",
            None,
            None,
            Some(lockfile.lockfile_digest_hex()),
            Some(hash_to_hex(&computed)),
            format!(
                "lockfile self-digest integrity check failed for profile `{}` gen {}",
                profile_doc.profile_id, profile_doc.generation
            ),
        ));
    }

    // 2. 配置档声明的 lockfile_blake3_hex 与实际锁文件摘要一致性检查
    if let Some(expected_hex) = &profile_doc.lockfile_blake3_hex {
        let actual_hex = lockfile.lockfile_digest_hex();
        if expected_hex != &actual_hex {
            diagnostics.push(ModProfileBridgeDiagnostic::new(
                "error",
                "MOD_PROFILE_LOCKFILE_DIGEST_MISMATCH",
                None,
                None,
                Some(expected_hex.clone()),
                Some(actual_hex),
                format!(
                    "profile `{}` gen {} lockfile digest drift detected",
                    profile_doc.profile_id, profile_doc.generation
                ),
            ));
        }
    } else if policy.require_lockfile {
        diagnostics.push(ModProfileBridgeDiagnostic::new(
            "error",
            "MOD_PROFILE_LOCKFILE_BINDING_MISSING",
            None,
            None,
            Some(lockfile.lockfile_digest_hex()),
            None,
            format!(
                "profile `{}` gen {} does not bind lockfile_blake3_hex while require_lockfile=true",
                profile_doc.profile_id, profile_doc.generation
            ),
        ));
    }

    // 3. 配置档启用 Mod 列表、版本与加载顺序 vs 锁文件一致性检查
    let enabled_entries: Vec<&ModProfileEntry> = profile_doc
        .entries
        .iter()
        .filter(|entry| entry.enabled)
        .collect();

    let mut locked_by_id = BTreeMap::new();
    for (lock_idx, locked_mod) in lockfile.mods.iter().enumerate() {
        locked_by_id.insert(locked_mod.id.as_str(), (lock_idx, locked_mod));
    }

    let mut enabled_ids = BTreeSet::new();
    for (expected_order, entry) in enabled_entries.iter().enumerate() {
        enabled_ids.insert(entry.mod_id.as_str());
        let Some(&(lock_idx, locked_mod)) = locked_by_id.get(entry.mod_id.as_str()) else {
            diagnostics.push(ModProfileBridgeDiagnostic::new(
                "error",
                "MOD_PROFILE_MOD_MISSING_IN_LOCKFILE",
                Some(entry.mod_id.clone()),
                None,
                Some(entry.declared_version.clone()),
                None,
                format!(
                    "enabled mod `{}` in profile `{}` is missing from lockfile",
                    entry.mod_id, profile_doc.profile_id
                ),
            ));
            continue;
        };

        let locked_version_str = locked_mod.version.to_string();
        if entry.declared_version != locked_version_str {
            diagnostics.push(ModProfileBridgeDiagnostic::new(
                "error",
                "MOD_PROFILE_MOD_VERSION_MISMATCH",
                Some(entry.mod_id.clone()),
                None,
                Some(entry.declared_version.clone()),
                Some(locked_version_str),
                format!(
                    "mod `{}` version mismatch between profile `{}` and lockfile",
                    entry.mod_id, profile_doc.profile_id
                ),
            ));
        }

        if policy.verify_options.check_load_order
            && (locked_mod.load_order != expected_order || lock_idx != expected_order)
        {
            diagnostics.push(ModProfileBridgeDiagnostic::new(
                "error",
                "MOD_PROFILE_MOD_ORDER_MISMATCH",
                Some(entry.mod_id.clone()),
                None,
                Some(expected_order.to_string()),
                Some(locked_mod.load_order.to_string()),
                format!(
                    "mod `{}` load order mismatch between profile `{}` (index {expected_order}) and lockfile (load_order={}, pos={lock_idx})",
                    entry.mod_id, profile_doc.profile_id, locked_mod.load_order
                ),
            ));
        }
    }

    if !policy.verify_options.allow_extra_mods {
        for locked_mod in &lockfile.mods {
            if !enabled_ids.contains(locked_mod.id.as_str()) {
                diagnostics.push(ModProfileBridgeDiagnostic::new(
                    "error",
                    "MOD_PROFILE_MOD_EXTRA_IN_LOCKFILE",
                    Some(locked_mod.id.as_str().to_owned()),
                    None,
                    None,
                    Some(locked_mod.version.to_string()),
                    format!(
                        "lockfile contains extra mod `{}` not enabled in profile `{}`",
                        locked_mod.id, profile_doc.profile_id
                    ),
                ));
            }
        }
    }

    // 4. 若提供了观测到的运行期 Mod 资产列表，则调用资产层锁文件校验器执行全量完整性校验
    let lockfile_report = if let Some(observed) = observed_mods {
        let report = verify_mod_lockfile_with_options(
            lockfile,
            observed.iter().cloned(),
            &policy.verify_options,
        );
        if report.is_failed() {
            for diag in &report.diagnostics {
                diagnostics.push(ModProfileBridgeDiagnostic::from_lockfile_diagnostic(diag));
            }
        }
        Some(report)
    } else {
        // 若未提供资产级观测列表，使用已启用配置档条目校验版本/顺序（仅当锁文件不含资产条目时可避免误报 MissingAsset）
        let lockfile_has_assets = lockfile.total_asset_count() > 0;
        let lockfile_has_manifest_hashes =
            lockfile.mods.iter().any(|m| m.manifest_blake3.is_some());
        if !lockfile_has_assets && !lockfile_has_manifest_hashes {
            let mut synth_observed = Vec::with_capacity(enabled_entries.len());
            for (idx, entry) in enabled_entries.iter().enumerate() {
                if let (Ok(id), Ok(ver)) = (
                    ModId::parse(entry.mod_id.clone()),
                    ModSemVer::parse(&entry.declared_version),
                ) {
                    synth_observed.push(ModLockfileObservedMod::new(id, ver).with_load_order(idx));
                }
            }
            let report =
                verify_mod_lockfile_with_options(lockfile, synth_observed, &policy.verify_options);
            if report.is_failed() {
                for diag in &report.diagnostics {
                    diagnostics.push(ModProfileBridgeDiagnostic::from_lockfile_diagnostic(diag));
                }
            }
            Some(report)
        } else {
            None
        }
    };

    (diagnostics, lockfile_report)
}

fn build_active_state(
    profile: ModProfileDocument,
    lockfile: Option<ModManifestLockfile>,
    vfs_snapshot_override: Option<[u8; 32]>,
    activated_at_tick: u64,
) -> Result<ModProfileActiveState, ModProfileRuntimeBridgeError> {
    let enabled_mods: Vec<ModProfileEntry> = profile
        .entries
        .iter()
        .filter(|entry| entry.enabled)
        .cloned()
        .collect();

    let mut fp_entries = Vec::with_capacity(enabled_mods.len());
    for entry in &enabled_mods {
        let digest = derive_mod_manifest_digest(entry, lockfile.as_ref());
        let fp_entry = PersistModFingerprintEntry::new(
            entry.mod_id.clone(),
            entry.declared_version.clone(),
            digest,
        )?;
        fp_entries.push(fp_entry);
    }

    let vfs_snapshot_blake3 = vfs_snapshot_override.unwrap_or_else(|| {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_PROFILE_FALLBACK_VFS_DIGEST_DOMAIN);
        hasher.write_bytes(profile.profile_id.as_bytes());
        hasher.write_bytes(profile.content_blake3_hex.as_bytes());
        if let Some(lf) = &lockfile {
            hasher.write_bytes(&lf.lockfile_digest_blake3);
        }
        hasher.finalize()
    });

    let persist_fingerprint =
        PersistModStackFingerprint::from_unsorted(fp_entries, vfs_snapshot_blake3)?;
    let persist_stack_digest_hex = persist_fingerprint.compute_stack_digest_hex()?;

    Ok(ModProfileActiveState {
        profile,
        lockfile,
        enabled_mods,
        persist_fingerprint,
        persist_stack_digest_hex,
        activated_at_tick,
    })
}

fn derive_mod_manifest_digest(
    entry: &ModProfileEntry,
    lockfile: Option<&ModManifestLockfile>,
) -> [u8; 32] {
    if let Some(lf) = lockfile
        && let Ok(mod_id) = ModId::parse(entry.mod_id.clone())
        && let Some(locked) = lf.find_mod(&mod_id)
    {
        return locked.manifest_blake3.unwrap_or(locked.mod_content_blake3);
    }
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_FALLBACK_MANIFEST_DIGEST_DOMAIN);
    hasher.write_u64(entry.mod_id.len() as u64);
    hasher.write_bytes(entry.mod_id.as_bytes());
    hasher.write_u64(entry.declared_version.len() as u64);
    hasher.write_bytes(entry.declared_version.as_bytes());
    hasher.finalize()
}

fn compute_runtime_state_digest(
    runtime_generation: u64,
    lockfile_failure_policy: ModProfileLockfileFailurePolicy,
    require_lockfile: bool,
    save_policy_mode: ModSavePolicyMode,
    active: Option<&ModProfileActiveState>,
    last_known_good: Option<&ModProfileActiveState>,
    quarantined_slot_entries: &BTreeMap<String, String>,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_BRIDGE_STATE_DIGEST_DOMAIN);
    hasher.write_u32(MOD_PROFILE_BRIDGE_SCHEMA_VERSION);
    hasher.write_u64(runtime_generation);
    hasher.write_bytes(&[lockfile_failure_policy.tag()]);
    hasher.write_bool(require_lockfile);
    hasher.write_bytes(save_policy_mode.as_str().as_bytes());
    hash_opt_active_state(&mut hasher, active);
    hash_opt_active_state(&mut hasher, last_known_good);
    hasher.write_u64(quarantined_slot_entries.len() as u64);
    for (slot, entry_id) in quarantined_slot_entries {
        hash_len_str(&mut hasher, slot);
        hash_len_str(&mut hasher, entry_id);
    }
    hasher.finalize()
}

fn hash_opt_active_state(hasher: &mut Blake3Hasher, state: Option<&ModProfileActiveState>) {
    match state {
        Some(active) => {
            hasher.write_bool(true);
            hash_len_str(hasher, &active.profile.profile_id);
            hasher.write_u64(active.profile.generation);
            hash_len_str(hasher, &active.profile.content_blake3_hex);
            hash_opt_str(hasher, active.profile.lockfile_blake3_hex.as_deref());
            match &active.lockfile {
                Some(lf) => {
                    hasher.write_bool(true);
                    hasher.write_bytes(&lf.lockfile_digest_blake3);
                }
                None => hasher.write_bool(false),
            }
            hasher.write_u64(active.enabled_mods.len() as u64);
            for entry in &active.enabled_mods {
                hash_len_str(hasher, &entry.mod_id);
                hash_len_str(hasher, &entry.declared_version);
                hasher.write_bool(entry.enabled);
                hasher.write_bool(entry.pinned);
            }
            hash_len_str(hasher, &active.persist_stack_digest_hex);
        }
        None => hasher.write_bool(false),
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_activation_outcome_digest(
    sequence: u64,
    tick: u64,
    requested_profile_id: &str,
    requested_profile_generation: Option<u64>,
    status: ModProfileActivationStatus,
    policy_used: ModProfileLockfileFailurePolicy,
    rolled_back: bool,
    active_profile_id_before: Option<&str>,
    active_profile_generation_before: Option<u64>,
    active_profile_id_after: Option<&str>,
    active_profile_generation_after: Option<u64>,
    runtime_generation_before: u64,
    runtime_generation_after: u64,
    state_digest_before: &[u8; 32],
    state_digest_after: &[u8; 32],
    diagnostics: &[ModProfileBridgeDiagnostic],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_BRIDGE_ACTIVATION_DIGEST_DOMAIN);
    hasher.write_u32(MOD_PROFILE_BRIDGE_SCHEMA_VERSION);
    hasher.write_u64(sequence);
    hasher.write_u64(tick);
    hash_len_str(&mut hasher, requested_profile_id);
    hash_opt_u64(&mut hasher, requested_profile_generation);
    hasher.write_bytes(&[status.tag()]);
    hasher.write_bytes(&[policy_used.tag()]);
    hasher.write_bool(rolled_back);
    hash_opt_str(&mut hasher, active_profile_id_before);
    hash_opt_u64(&mut hasher, active_profile_generation_before);
    hash_opt_str(&mut hasher, active_profile_id_after);
    hash_opt_u64(&mut hasher, active_profile_generation_after);
    hasher.write_u64(runtime_generation_before);
    hasher.write_u64(runtime_generation_after);
    hasher.write_bytes(state_digest_before);
    hasher.write_bytes(state_digest_after);
    hash_diagnostics(&mut hasher, diagnostics);
    hasher.finalize()
}

#[allow(clippy::too_many_arguments)]
fn compute_save_gate_digest(
    slot_name: &str,
    verdict: ModSaveGateVerdict,
    policy_mode: ModSavePolicyMode,
    active_profile_id: &str,
    active_profile_generation: u64,
    runtime_generation: u64,
    runtime_state_digest_blake3: &[u8; 32],
    evaluation: &SlotModPolicyEvaluation,
    quarantined_entry_id: Option<&str>,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_BRIDGE_SAVE_GATE_DIGEST_DOMAIN);
    hasher.write_u32(MOD_PROFILE_BRIDGE_SCHEMA_VERSION);
    hash_len_str(&mut hasher, slot_name);
    hash_len_str(&mut hasher, verdict.as_str());
    hash_len_str(&mut hasher, policy_mode.as_str());
    hash_len_str(&mut hasher, active_profile_id);
    hasher.write_u64(active_profile_generation);
    hasher.write_u64(runtime_generation);
    hasher.write_bytes(runtime_state_digest_blake3);
    hash_len_str(&mut hasher, evaluation.decision.as_str());
    hasher.write_bool(evaluation.writable);
    hasher.write_bool(evaluation.quarantined);
    hasher.write_u64(evaluation.diagnostic_codes.len() as u64);
    for code in &evaluation.diagnostic_codes {
        hash_len_str(&mut hasher, code);
    }
    hash_opt_str(&mut hasher, quarantined_entry_id);
    hasher.finalize()
}

#[allow(clippy::too_many_arguments)]
fn compute_batch_save_gate_digest(
    policy_mode: ModSavePolicyMode,
    active_profile_id: &str,
    active_profile_generation: u64,
    runtime_generation: u64,
    runtime_state_digest_blake3: &[u8; 32],
    slot_verdicts: &BTreeMap<String, ModSaveGateVerdict>,
    quarantined_slot_entries: &BTreeMap<String, String>,
    policy_report_digest_hex: &str,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_BRIDGE_SAVE_GATE_DIGEST_DOMAIN);
    hasher.write_u32(MOD_PROFILE_BRIDGE_SCHEMA_VERSION);
    hash_len_str(&mut hasher, "batch");
    hash_len_str(&mut hasher, policy_mode.as_str());
    hash_len_str(&mut hasher, active_profile_id);
    hasher.write_u64(active_profile_generation);
    hasher.write_u64(runtime_generation);
    hasher.write_bytes(runtime_state_digest_blake3);
    hash_len_str(&mut hasher, policy_report_digest_hex);
    hasher.write_u64(slot_verdicts.len() as u64);
    for (slot, verdict) in slot_verdicts {
        hash_len_str(&mut hasher, slot);
        hash_len_str(&mut hasher, verdict.as_str());
    }
    hasher.write_u64(quarantined_slot_entries.len() as u64);
    for (slot, entry_id) in quarantined_slot_entries {
        hash_len_str(&mut hasher, slot);
        hash_len_str(&mut hasher, entry_id);
    }
    hasher.finalize()
}

fn compute_runtime_snapshot_digest(snapshot: &ModProfileRuntimeSnapshot) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
    hasher.write_u32(snapshot.schema_version);
    hasher.write_u64(snapshot.runtime_generation);
    hasher.write_u64(snapshot.activation_sequence);
    hasher.write_bool(snapshot.in_pie_session);
    hasher.write_bytes(&[snapshot.lockfile_failure_policy.tag()]);
    hasher.write_bool(snapshot.require_lockfile);
    hash_len_str(&mut hasher, snapshot.save_policy_mode.as_str());
    hash_opt_str(&mut hasher, snapshot.active_profile_id.as_deref());
    hash_opt_str(&mut hasher, snapshot.active_profile_name.as_deref());
    hash_opt_u64(&mut hasher, snapshot.active_profile_generation);
    hash_opt_str(
        &mut hasher,
        snapshot.active_profile_content_blake3_hex.as_deref(),
    );
    hash_opt_str(&mut hasher, snapshot.active_lockfile_digest_hex.as_deref());
    hasher.write_u64(snapshot.active_enabled_mods.len() as u64);
    for entry in &snapshot.active_enabled_mods {
        hash_len_str(&mut hasher, &entry.mod_id);
        hash_len_str(&mut hasher, &entry.declared_version);
        hasher.write_bool(entry.enabled);
        hasher.write_bool(entry.pinned);
    }
    hash_opt_str(
        &mut hasher,
        snapshot.active_persist_stack_digest_hex.as_deref(),
    );
    hash_opt_str(&mut hasher, snapshot.last_known_good_profile_id.as_deref());
    hash_opt_u64(&mut hasher, snapshot.last_known_good_generation);
    hasher.write_u64(snapshot.quarantined_slot_entries.len() as u64);
    for (slot, entry_id) in &snapshot.quarantined_slot_entries {
        hash_len_str(&mut hasher, slot);
        hash_len_str(&mut hasher, entry_id);
    }
    hash_len_str(&mut hasher, &snapshot.state_digest_hex);
    hasher.write_u64(snapshot.history.len() as u64);
    for item in &snapshot.history {
        hasher.write_u64(item.sequence);
        hasher.write_u64(item.tick);
        hash_len_str(&mut hasher, &item.requested_profile_id);
        hash_opt_u64(&mut hasher, item.requested_profile_generation);
        hasher.write_bytes(&[item.status.tag()]);
        hasher.write_bytes(&[item.policy_used.tag()]);
        hash_opt_str(&mut hasher, item.active_profile_id_after.as_deref());
        hash_opt_u64(&mut hasher, item.active_profile_generation_after);
        hasher.write_u64(item.runtime_generation_before);
        hasher.write_u64(item.runtime_generation_after);
        hash_len_str(&mut hasher, &item.state_digest_before_hex);
        hash_len_str(&mut hasher, &item.state_digest_after_hex);
        hash_len_str(&mut hasher, &item.outcome_digest_hex);
        hash_diagnostics(&mut hasher, &item.diagnostics);
    }
    hasher.finalize()
}

fn hash_diagnostics(hasher: &mut Blake3Hasher, diagnostics: &[ModProfileBridgeDiagnostic]) {
    hasher.write_u64(diagnostics.len() as u64);
    for diag in diagnostics {
        hash_len_str(hasher, &diag.severity);
        hash_len_str(hasher, &diag.code);
        hash_opt_str(hasher, diag.mod_id.as_deref());
        hash_opt_str(hasher, diag.virtual_path.as_deref());
        hash_opt_str(hasher, diag.expected.as_deref());
        hash_opt_str(hasher, diag.actual.as_deref());
        hash_len_str(hasher, &diag.message);
    }
}

fn hash_len_str(hasher: &mut Blake3Hasher, value: &str) {
    hasher.write_u64(value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hash_len_str(hasher, v);
        }
        None => hasher.write_bool(false),
    }
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u64(v);
        }
        None => hasher.write_bool(false),
    }
}

// ============================================================================
// 规范化 LF JSON / RON 写入器（零外部依赖，复用目标 String 缓冲区）
// ============================================================================

struct JsonWriter<'a> {
    out: &'a mut String,
    pretty: bool,
    indent: usize,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String, pretty: bool) -> Self {
        Self {
            out,
            pretty,
            indent: 0,
        }
    }

    fn finish_lf(self) {
        if !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }

    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
    }

    fn write_str(&mut self, value: &str) {
        self.out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.out, "\\u{:04x}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(v) => self.write_str(v),
            None => self.out.push_str("null"),
        }
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.out, "{value}");
    }

    fn write_opt_u64(&mut self, value: Option<u64>) {
        match value {
            Some(v) => self.write_u64(v),
            None => self.out.push_str("null"),
        }
    }

    fn write_bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    fn write_object<F>(&mut self, body: F)
    where
        F: FnOnce(&mut JsonObjectWriter<'_, 'a>),
    {
        self.out.push('{');
        self.indent += 1;
        let mut obj = JsonObjectWriter {
            writer: self,
            first: true,
        };
        body(&mut obj);
        let had_fields = !obj.first;
        self.indent -= 1;
        if had_fields && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push('}');
    }

    fn write_array<F>(&mut self, body: F)
    where
        F: FnOnce(&mut JsonArrayWriter<'_, 'a>),
    {
        self.out.push('[');
        self.indent += 1;
        let mut arr = JsonArrayWriter {
            writer: self,
            first: true,
        };
        body(&mut arr);
        let had_items = !arr.first;
        self.indent -= 1;
        if had_items && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push(']');
    }
}

struct JsonObjectWriter<'w, 'a> {
    writer: &'w mut JsonWriter<'a>,
    first: bool,
}

impl<'a> JsonObjectWriter<'_, 'a> {
    fn field<F>(&mut self, key: &str, value: F)
    where
        F: FnOnce(&mut JsonWriter<'a>),
    {
        if !self.first {
            self.writer.out.push(',');
        }
        self.first = false;
        if self.writer.pretty {
            self.writer.out.push('\n');
            self.writer.write_indent();
        }
        self.writer.write_str(key);
        self.writer
            .out
            .push_str(if self.writer.pretty { ": " } else { ":" });
        value(self.writer);
    }
}

struct JsonArrayWriter<'w, 'a> {
    writer: &'w mut JsonWriter<'a>,
    first: bool,
}

impl<'a> JsonArrayWriter<'_, 'a> {
    fn item<F>(&mut self, value: F)
    where
        F: FnOnce(&mut JsonWriter<'a>),
    {
        if !self.first {
            self.writer.out.push(',');
        }
        self.first = false;
        if self.writer.pretty {
            self.writer.out.push('\n');
            self.writer.write_indent();
        }
        value(self.writer);
    }
}

struct RonWriter<'a> {
    out: &'a mut String,
    pretty: bool,
    indent: usize,
}

impl<'a> RonWriter<'a> {
    fn new(out: &'a mut String, pretty: bool) -> Self {
        Self {
            out,
            pretty,
            indent: 0,
        }
    }

    fn finish_lf(self) {
        if !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }

    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
    }

    fn write_str(&mut self, value: &str) {
        self.out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.out, "\\u{{{:x}}}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(v) => {
                self.out.push_str("Some(");
                self.write_str(v);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.out, "{value}");
    }

    fn write_opt_u64(&mut self, value: Option<u64>) {
        match value {
            Some(v) => {
                self.out.push_str("Some(");
                self.write_u64(v);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    fn write_struct<F>(&mut self, body: F)
    where
        F: FnOnce(&mut RonStructWriter<'_, 'a>),
    {
        self.out.push('(');
        self.indent += 1;
        let mut st = RonStructWriter {
            writer: self,
            first: true,
        };
        body(&mut st);
        let had_fields = !st.first;
        self.indent -= 1;
        if had_fields && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push(')');
    }

    fn write_list<F>(&mut self, body: F)
    where
        F: FnOnce(&mut RonListWriter<'_, 'a>),
    {
        self.out.push('[');
        self.indent += 1;
        let mut list = RonListWriter {
            writer: self,
            first: true,
        };
        body(&mut list);
        let had_items = !list.first;
        self.indent -= 1;
        if had_items && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push(']');
    }

    fn write_map<F>(&mut self, body: F)
    where
        F: FnOnce(&mut RonMapWriter<'_, 'a>),
    {
        self.out.push('{');
        self.indent += 1;
        let mut map = RonMapWriter {
            writer: self,
            first: true,
        };
        body(&mut map);
        let had_items = !map.first;
        self.indent -= 1;
        if had_items && self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push('}');
    }
}

struct RonStructWriter<'w, 'a> {
    writer: &'w mut RonWriter<'a>,
    first: bool,
}

impl<'a> RonStructWriter<'_, 'a> {
    fn field<F>(&mut self, key: &str, value: F)
    where
        F: FnOnce(&mut RonWriter<'a>),
    {
        if !self.first {
            self.writer.out.push(',');
        }
        self.first = false;
        if self.writer.pretty {
            self.writer.out.push('\n');
            self.writer.write_indent();
        }
        self.writer.out.push_str(key);
        self.writer
            .out
            .push_str(if self.writer.pretty { ": " } else { ":" });
        value(self.writer);
    }
}

struct RonListWriter<'w, 'a> {
    writer: &'w mut RonWriter<'a>,
    first: bool,
}

impl<'a> RonListWriter<'_, 'a> {
    fn item<F>(&mut self, value: F)
    where
        F: FnOnce(&mut RonWriter<'a>),
    {
        if !self.first {
            self.writer.out.push(',');
        }
        self.first = false;
        if self.writer.pretty {
            self.writer.out.push('\n');
            self.writer.write_indent();
        }
        value(self.writer);
    }
}

struct RonMapWriter<'w, 'a> {
    writer: &'w mut RonWriter<'a>,
    first: bool,
}

impl<'a> RonMapWriter<'_, 'a> {
    fn entry<F>(&mut self, key: &str, value: F)
    where
        F: FnOnce(&mut RonWriter<'a>),
    {
        if !self.first {
            self.writer.out.push(',');
        }
        self.first = false;
        if self.writer.pretty {
            self.writer.out.push('\n');
            self.writer.write_indent();
        }
        self.writer.write_str(key);
        self.writer
            .out
            .push_str(if self.writer.pretty { ": " } else { ":" });
        value(self.writer);
    }
}

fn write_diagnostic_json(writer: &mut JsonWriter<'_>, diag: &ModProfileBridgeDiagnostic) {
    writer.write_object(|obj| {
        obj.field("severity", |w| w.write_str(&diag.severity));
        obj.field("code", |w| w.write_str(&diag.code));
        obj.field("mod_id", |w| w.write_opt_str(diag.mod_id.as_deref()));
        obj.field("virtual_path", |w| {
            w.write_opt_str(diag.virtual_path.as_deref())
        });
        obj.field("expected", |w| w.write_opt_str(diag.expected.as_deref()));
        obj.field("actual", |w| w.write_opt_str(diag.actual.as_deref()));
        obj.field("message", |w| w.write_str(&diag.message));
    });
}

fn write_diagnostic_ron(writer: &mut RonWriter<'_>, diag: &ModProfileBridgeDiagnostic) {
    writer.write_struct(|st| {
        st.field("severity", |w| w.write_str(&diag.severity));
        st.field("code", |w| w.write_str(&diag.code));
        st.field("mod_id", |w| w.write_opt_str(diag.mod_id.as_deref()));
        st.field("virtual_path", |w| {
            w.write_opt_str(diag.virtual_path.as_deref())
        });
        st.field("expected", |w| w.write_opt_str(diag.expected.as_deref()));
        st.field("actual", |w| w.write_opt_str(diag.actual.as_deref()));
        st.field("message", |w| w.write_str(&diag.message));
    });
}

fn write_profile_entry_json(writer: &mut JsonWriter<'_>, entry: &ModProfileEntry) {
    writer.write_object(|obj| {
        obj.field("mod_id", |w| w.write_str(&entry.mod_id));
        obj.field("enabled", |w| w.write_bool(entry.enabled));
        obj.field("pinned", |w| w.write_bool(entry.pinned));
        obj.field("declared_version", |w| w.write_str(&entry.declared_version));
    });
}

fn write_profile_entry_ron(writer: &mut RonWriter<'_>, entry: &ModProfileEntry) {
    writer.write_struct(|st| {
        st.field("mod_id", |w| w.write_str(&entry.mod_id));
        st.field("enabled", |w| w.write_bool(entry.enabled));
        st.field("pinned", |w| w.write_bool(entry.pinned));
        st.field("declared_version", |w| w.write_str(&entry.declared_version));
    });
}

fn write_history_entry_json(writer: &mut JsonWriter<'_>, entry: &ModProfileActivationHistoryEntry) {
    writer.write_object(|obj| {
        obj.field("sequence", |w| w.write_u64(entry.sequence));
        obj.field("tick", |w| w.write_u64(entry.tick));
        obj.field("requested_profile_id", |w| {
            w.write_str(&entry.requested_profile_id)
        });
        obj.field("requested_profile_generation", |w| {
            w.write_opt_u64(entry.requested_profile_generation)
        });
        obj.field("status", |w| w.write_str(entry.status.as_str()));
        obj.field("policy_used", |w| w.write_str(entry.policy_used.as_str()));
        obj.field("active_profile_id_after", |w| {
            w.write_opt_str(entry.active_profile_id_after.as_deref())
        });
        obj.field("active_profile_generation_after", |w| {
            w.write_opt_u64(entry.active_profile_generation_after)
        });
        obj.field("runtime_generation_before", |w| {
            w.write_u64(entry.runtime_generation_before)
        });
        obj.field("runtime_generation_after", |w| {
            w.write_u64(entry.runtime_generation_after)
        });
        obj.field("state_digest_before_hex", |w| {
            w.write_str(&entry.state_digest_before_hex)
        });
        obj.field("state_digest_after_hex", |w| {
            w.write_str(&entry.state_digest_after_hex)
        });
        obj.field("outcome_digest_hex", |w| {
            w.write_str(&entry.outcome_digest_hex)
        });
        obj.field("diagnostics", |w| {
            w.write_array(|arr| {
                for diag in &entry.diagnostics {
                    arr.item(|iw| write_diagnostic_json(iw, diag));
                }
            });
        });
    });
}

fn write_history_entry_ron(writer: &mut RonWriter<'_>, entry: &ModProfileActivationHistoryEntry) {
    writer.write_struct(|st| {
        st.field("sequence", |w| w.write_u64(entry.sequence));
        st.field("tick", |w| w.write_u64(entry.tick));
        st.field("requested_profile_id", |w| {
            w.write_str(&entry.requested_profile_id)
        });
        st.field("requested_profile_generation", |w| {
            w.write_opt_u64(entry.requested_profile_generation)
        });
        st.field("status", |w| w.write_str(entry.status.as_str()));
        st.field("policy_used", |w| w.write_str(entry.policy_used.as_str()));
        st.field("active_profile_id_after", |w| {
            w.write_opt_str(entry.active_profile_id_after.as_deref())
        });
        st.field("active_profile_generation_after", |w| {
            w.write_opt_u64(entry.active_profile_generation_after)
        });
        st.field("runtime_generation_before", |w| {
            w.write_u64(entry.runtime_generation_before)
        });
        st.field("runtime_generation_after", |w| {
            w.write_u64(entry.runtime_generation_after)
        });
        st.field("state_digest_before_hex", |w| {
            w.write_str(&entry.state_digest_before_hex)
        });
        st.field("state_digest_after_hex", |w| {
            w.write_str(&entry.state_digest_after_hex)
        });
        st.field("outcome_digest_hex", |w| {
            w.write_str(&entry.outcome_digest_hex)
        });
        st.field("diagnostics", |w| {
            w.write_list(|list| {
                for diag in &entry.diagnostics {
                    list.item(|iw| write_diagnostic_ron(iw, diag));
                }
            });
        });
    });
}

fn write_activation_outcome_json(
    writer: &mut JsonWriter<'_>,
    outcome: &ModProfileActivationOutcome,
) {
    let before_hex = outcome.state_digest_before_hex();
    let after_hex = outcome.state_digest_after_hex();
    let outcome_hex = outcome.outcome_digest_hex();
    writer.write_object(|obj| {
        obj.field("schema_version", |w| {
            w.write_u64(u64::from(outcome.schema_version))
        });
        obj.field("sequence", |w| w.write_u64(outcome.sequence));
        obj.field("tick", |w| w.write_u64(outcome.tick));
        obj.field("requested_profile_id", |w| {
            w.write_str(&outcome.requested_profile_id)
        });
        obj.field("requested_profile_generation", |w| {
            w.write_opt_u64(outcome.requested_profile_generation)
        });
        obj.field("status", |w| w.write_str(outcome.status.as_str()));
        obj.field("policy_used", |w| w.write_str(outcome.policy_used.as_str()));
        obj.field("rolled_back", |w| w.write_bool(outcome.rolled_back));
        obj.field("active_profile_id_before", |w| {
            w.write_opt_str(outcome.active_profile_id_before.as_deref())
        });
        obj.field("active_profile_generation_before", |w| {
            w.write_opt_u64(outcome.active_profile_generation_before)
        });
        obj.field("active_profile_id_after", |w| {
            w.write_opt_str(outcome.active_profile_id_after.as_deref())
        });
        obj.field("active_profile_generation_after", |w| {
            w.write_opt_u64(outcome.active_profile_generation_after)
        });
        obj.field("runtime_generation_before", |w| {
            w.write_u64(outcome.runtime_generation_before)
        });
        obj.field("runtime_generation_after", |w| {
            w.write_u64(outcome.runtime_generation_after)
        });
        obj.field("state_digest_before_hex", |w| w.write_str(&before_hex));
        obj.field("state_digest_after_hex", |w| w.write_str(&after_hex));
        obj.field("diagnostics", |w| {
            w.write_array(|arr| {
                for diag in &outcome.diagnostics {
                    arr.item(|iw| write_diagnostic_json(iw, diag));
                }
            });
        });
        obj.field("summary", |w| w.write_str(&outcome.summary));
        obj.field("outcome_digest_hex", |w| w.write_str(&outcome_hex));
    });
}

fn write_activation_outcome_ron(writer: &mut RonWriter<'_>, outcome: &ModProfileActivationOutcome) {
    let before_hex = outcome.state_digest_before_hex();
    let after_hex = outcome.state_digest_after_hex();
    let outcome_hex = outcome.outcome_digest_hex();
    writer.write_struct(|st| {
        st.field("schema_version", |w| {
            w.write_u64(u64::from(outcome.schema_version))
        });
        st.field("sequence", |w| w.write_u64(outcome.sequence));
        st.field("tick", |w| w.write_u64(outcome.tick));
        st.field("requested_profile_id", |w| {
            w.write_str(&outcome.requested_profile_id)
        });
        st.field("requested_profile_generation", |w| {
            w.write_opt_u64(outcome.requested_profile_generation)
        });
        st.field("status", |w| w.write_str(outcome.status.as_str()));
        st.field("policy_used", |w| w.write_str(outcome.policy_used.as_str()));
        st.field("rolled_back", |w| w.write_bool(outcome.rolled_back));
        st.field("active_profile_id_before", |w| {
            w.write_opt_str(outcome.active_profile_id_before.as_deref())
        });
        st.field("active_profile_generation_before", |w| {
            w.write_opt_u64(outcome.active_profile_generation_before)
        });
        st.field("active_profile_id_after", |w| {
            w.write_opt_str(outcome.active_profile_id_after.as_deref())
        });
        st.field("active_profile_generation_after", |w| {
            w.write_opt_u64(outcome.active_profile_generation_after)
        });
        st.field("runtime_generation_before", |w| {
            w.write_u64(outcome.runtime_generation_before)
        });
        st.field("runtime_generation_after", |w| {
            w.write_u64(outcome.runtime_generation_after)
        });
        st.field("state_digest_before_hex", |w| w.write_str(&before_hex));
        st.field("state_digest_after_hex", |w| w.write_str(&after_hex));
        st.field("diagnostics", |w| {
            w.write_list(|list| {
                for diag in &outcome.diagnostics {
                    list.item(|iw| write_diagnostic_ron(iw, diag));
                }
            });
        });
        st.field("summary", |w| w.write_str(&outcome.summary));
        st.field("outcome_digest_hex", |w| w.write_str(&outcome_hex));
    });
}

fn write_save_gate_outcome_json(writer: &mut JsonWriter<'_>, report: &ModProfileSaveGateOutcome) {
    let state_hex = hash_to_hex(&report.runtime_state_digest_blake3);
    let gate_hex = report.gate_digest_hex();
    writer.write_object(|obj| {
        obj.field("schema_version", |w| {
            w.write_u64(u64::from(report.schema_version))
        });
        obj.field("slot_name", |w| w.write_str(&report.slot_name));
        obj.field("verdict", |w| w.write_str(report.verdict.as_str()));
        obj.field("policy_mode", |w| w.write_str(report.policy_mode.as_str()));
        obj.field("active_profile_id", |w| {
            w.write_str(&report.active_profile_id)
        });
        obj.field("active_profile_generation", |w| {
            w.write_u64(report.active_profile_generation)
        });
        obj.field("runtime_generation", |w| {
            w.write_u64(report.runtime_generation)
        });
        obj.field("runtime_state_digest_hex", |w| w.write_str(&state_hex));
        obj.field("writable", |w| w.write_bool(report.evaluation.writable));
        obj.field("quarantined", |w| {
            w.write_bool(report.evaluation.quarantined)
        });
        obj.field("quarantined_entry_id", |w| {
            w.write_opt_str(report.quarantined_entry_id.as_deref())
        });
        obj.field("quarantine_catalog_digest_hex", |w| {
            w.write_opt_str(report.quarantine_catalog_digest_hex.as_deref())
        });
        obj.field("diagnostic_codes", |w| {
            w.write_array(|arr| {
                for code in &report.evaluation.diagnostic_codes {
                    arr.item(|iw| iw.write_str(code));
                }
            });
        });
        obj.field("summary", |w| w.write_str(&report.evaluation.summary));
        obj.field("gate_digest_hex", |w| w.write_str(&gate_hex));
    });
}

fn write_save_gate_outcome_ron(writer: &mut RonWriter<'_>, report: &ModProfileSaveGateOutcome) {
    let state_hex = hash_to_hex(&report.runtime_state_digest_blake3);
    let gate_hex = report.gate_digest_hex();
    writer.write_struct(|st| {
        st.field("schema_version", |w| {
            w.write_u64(u64::from(report.schema_version))
        });
        st.field("slot_name", |w| w.write_str(&report.slot_name));
        st.field("verdict", |w| w.write_str(report.verdict.as_str()));
        st.field("policy_mode", |w| w.write_str(report.policy_mode.as_str()));
        st.field("active_profile_id", |w| {
            w.write_str(&report.active_profile_id)
        });
        st.field("active_profile_generation", |w| {
            w.write_u64(report.active_profile_generation)
        });
        st.field("runtime_generation", |w| {
            w.write_u64(report.runtime_generation)
        });
        st.field("runtime_state_digest_hex", |w| w.write_str(&state_hex));
        st.field("writable", |w| w.write_bool(report.evaluation.writable));
        st.field("quarantined", |w| {
            w.write_bool(report.evaluation.quarantined)
        });
        st.field("quarantined_entry_id", |w| {
            w.write_opt_str(report.quarantined_entry_id.as_deref())
        });
        st.field("quarantine_catalog_digest_hex", |w| {
            w.write_opt_str(report.quarantine_catalog_digest_hex.as_deref())
        });
        st.field("diagnostic_codes", |w| {
            w.write_list(|list| {
                for code in &report.evaluation.diagnostic_codes {
                    list.item(|iw| iw.write_str(code));
                }
            });
        });
        st.field("summary", |w| w.write_str(&report.evaluation.summary));
        st.field("gate_digest_hex", |w| w.write_str(&gate_hex));
    });
}

fn write_batch_save_gate_outcome_json(
    writer: &mut JsonWriter<'_>,
    report: &ModProfileBatchSaveGateOutcome,
) {
    let state_hex = hash_to_hex(&report.runtime_state_digest_blake3);
    let gate_hex = report.gate_digest_hex();
    writer.write_object(|obj| {
        obj.field("schema_version", |w| {
            w.write_u64(u64::from(report.schema_version))
        });
        obj.field("policy_mode", |w| w.write_str(report.policy_mode.as_str()));
        obj.field("active_profile_id", |w| {
            w.write_str(&report.active_profile_id)
        });
        obj.field("active_profile_generation", |w| {
            w.write_u64(report.active_profile_generation)
        });
        obj.field("runtime_generation", |w| {
            w.write_u64(report.runtime_generation)
        });
        obj.field("runtime_state_digest_hex", |w| w.write_str(&state_hex));
        obj.field("slot_verdicts", |w| {
            w.write_object(|map| {
                for (slot, verdict) in &report.slot_verdicts {
                    map.field(slot, |vw| vw.write_str(verdict.as_str()));
                }
            });
        });
        obj.field("quarantined_slot_entries", |w| {
            w.write_object(|map| {
                for (slot, entry_id) in &report.quarantined_slot_entries {
                    map.field(slot, |vw| vw.write_str(entry_id));
                }
            });
        });
        obj.field("policy_report_digest_hex", |w| {
            w.write_str(&report.policy_report.report_digest_hex)
        });
        obj.field("gate_digest_hex", |w| w.write_str(&gate_hex));
    });
}

fn write_batch_save_gate_outcome_ron(
    writer: &mut RonWriter<'_>,
    report: &ModProfileBatchSaveGateOutcome,
) {
    let state_hex = hash_to_hex(&report.runtime_state_digest_blake3);
    let gate_hex = report.gate_digest_hex();
    writer.write_struct(|st| {
        st.field("schema_version", |w| {
            w.write_u64(u64::from(report.schema_version))
        });
        st.field("policy_mode", |w| w.write_str(report.policy_mode.as_str()));
        st.field("active_profile_id", |w| {
            w.write_str(&report.active_profile_id)
        });
        st.field("active_profile_generation", |w| {
            w.write_u64(report.active_profile_generation)
        });
        st.field("runtime_generation", |w| {
            w.write_u64(report.runtime_generation)
        });
        st.field("runtime_state_digest_hex", |w| w.write_str(&state_hex));
        st.field("slot_verdicts", |w| {
            w.write_map(|map| {
                for (slot, verdict) in &report.slot_verdicts {
                    map.entry(slot, |vw| vw.write_str(verdict.as_str()));
                }
            });
        });
        st.field("quarantined_slot_entries", |w| {
            w.write_map(|map| {
                for (slot, entry_id) in &report.quarantined_slot_entries {
                    map.entry(slot, |vw| vw.write_str(entry_id));
                }
            });
        });
        st.field("policy_report_digest_hex", |w| {
            w.write_str(&report.policy_report.report_digest_hex)
        });
        st.field("gate_digest_hex", |w| w.write_str(&gate_hex));
    });
}

fn write_runtime_snapshot_json(writer: &mut JsonWriter<'_>, snapshot: &ModProfileRuntimeSnapshot) {
    writer.write_object(|obj| {
        obj.field("schema_version", |w| {
            w.write_u64(u64::from(snapshot.schema_version))
        });
        obj.field("runtime_generation", |w| {
            w.write_u64(snapshot.runtime_generation)
        });
        obj.field("activation_sequence", |w| {
            w.write_u64(snapshot.activation_sequence)
        });
        obj.field("in_pie_session", |w| w.write_bool(snapshot.in_pie_session));
        obj.field("lockfile_failure_policy", |w| {
            w.write_str(snapshot.lockfile_failure_policy.as_str())
        });
        obj.field("require_lockfile", |w| {
            w.write_bool(snapshot.require_lockfile)
        });
        obj.field("save_policy_mode", |w| {
            w.write_str(snapshot.save_policy_mode.as_str())
        });
        obj.field("active_profile_id", |w| {
            w.write_opt_str(snapshot.active_profile_id.as_deref())
        });
        obj.field("active_profile_name", |w| {
            w.write_opt_str(snapshot.active_profile_name.as_deref())
        });
        obj.field("active_profile_generation", |w| {
            w.write_opt_u64(snapshot.active_profile_generation)
        });
        obj.field("active_profile_content_blake3_hex", |w| {
            w.write_opt_str(snapshot.active_profile_content_blake3_hex.as_deref())
        });
        obj.field("active_lockfile_digest_hex", |w| {
            w.write_opt_str(snapshot.active_lockfile_digest_hex.as_deref())
        });
        obj.field("active_enabled_mods", |w| {
            w.write_array(|arr| {
                for entry in &snapshot.active_enabled_mods {
                    arr.item(|iw| write_profile_entry_json(iw, entry));
                }
            });
        });
        obj.field("active_persist_stack_digest_hex", |w| {
            w.write_opt_str(snapshot.active_persist_stack_digest_hex.as_deref())
        });
        obj.field("last_known_good_profile_id", |w| {
            w.write_opt_str(snapshot.last_known_good_profile_id.as_deref())
        });
        obj.field("last_known_good_generation", |w| {
            w.write_opt_u64(snapshot.last_known_good_generation)
        });
        obj.field("quarantined_slot_entries", |w| {
            w.write_object(|map| {
                for (slot, entry_id) in &snapshot.quarantined_slot_entries {
                    map.field(slot, |vw| vw.write_str(entry_id));
                }
            });
        });
        obj.field("history", |w| {
            w.write_array(|arr| {
                for item in &snapshot.history {
                    arr.item(|iw| write_history_entry_json(iw, item));
                }
            });
        });
        obj.field("state_digest_hex", |w| {
            w.write_str(&snapshot.state_digest_hex)
        });
        obj.field("snapshot_digest_hex", |w| {
            w.write_str(&snapshot.snapshot_digest_hex)
        });
    });
}

fn write_runtime_snapshot_ron(writer: &mut RonWriter<'_>, snapshot: &ModProfileRuntimeSnapshot) {
    writer.write_struct(|st| {
        st.field("schema_version", |w| {
            w.write_u64(u64::from(snapshot.schema_version))
        });
        st.field("runtime_generation", |w| {
            w.write_u64(snapshot.runtime_generation)
        });
        st.field("activation_sequence", |w| {
            w.write_u64(snapshot.activation_sequence)
        });
        st.field("in_pie_session", |w| w.write_bool(snapshot.in_pie_session));
        st.field("lockfile_failure_policy", |w| {
            w.write_str(snapshot.lockfile_failure_policy.as_str())
        });
        st.field("require_lockfile", |w| {
            w.write_bool(snapshot.require_lockfile)
        });
        st.field("save_policy_mode", |w| {
            w.write_str(snapshot.save_policy_mode.as_str())
        });
        st.field("active_profile_id", |w| {
            w.write_opt_str(snapshot.active_profile_id.as_deref())
        });
        st.field("active_profile_name", |w| {
            w.write_opt_str(snapshot.active_profile_name.as_deref())
        });
        st.field("active_profile_generation", |w| {
            w.write_opt_u64(snapshot.active_profile_generation)
        });
        st.field("active_profile_content_blake3_hex", |w| {
            w.write_opt_str(snapshot.active_profile_content_blake3_hex.as_deref())
        });
        st.field("active_lockfile_digest_hex", |w| {
            w.write_opt_str(snapshot.active_lockfile_digest_hex.as_deref())
        });
        st.field("active_enabled_mods", |w| {
            w.write_list(|list| {
                for entry in &snapshot.active_enabled_mods {
                    list.item(|iw| write_profile_entry_ron(iw, entry));
                }
            });
        });
        st.field("active_persist_stack_digest_hex", |w| {
            w.write_opt_str(snapshot.active_persist_stack_digest_hex.as_deref())
        });
        st.field("last_known_good_profile_id", |w| {
            w.write_opt_str(snapshot.last_known_good_profile_id.as_deref())
        });
        st.field("last_known_good_generation", |w| {
            w.write_opt_u64(snapshot.last_known_good_generation)
        });
        st.field("quarantined_slot_entries", |w| {
            w.write_map(|map| {
                for (slot, entry_id) in &snapshot.quarantined_slot_entries {
                    map.entry(slot, |vw| vw.write_str(entry_id));
                }
            });
        });
        st.field("history", |w| {
            w.write_list(|list| {
                for item in &snapshot.history {
                    list.item(|iw| write_history_entry_ron(iw, item));
                }
            });
        });
        st.field("state_digest_hex", |w| {
            w.write_str(&snapshot.state_digest_hex)
        });
        st.field("snapshot_digest_hex", |w| {
            w.write_str(&snapshot.snapshot_digest_hex)
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::{ModLockfileModInput, build_mod_lockfile};

    fn make_lockfile_and_profile(
        profile_id: &str,
        generation: u64,
        mods: &[(&str, &str, &[u8])],
    ) -> (
        ModProfileDocument,
        ModManifestLockfile,
        Vec<ModLockfileObservedMod>,
    ) {
        let mut lock_inputs = Vec::with_capacity(mods.len());
        let mut profile_entries = Vec::with_capacity(mods.len());
        let mut observed = Vec::with_capacity(mods.len());

        for (idx, &(id, ver, payload)) in mods.iter().enumerate() {
            let mod_id = ModId::parse(id).expect("valid mod id");
            let semver = ModSemVer::parse(ver).expect("valid semver");
            let asset_path = format!("data/{id}.ron");

            lock_inputs.push(
                ModLockfileModInput::new(mod_id.clone(), semver.clone(), idx)
                    .with_manifest_bytes(payload)
                    .with_asset_bytes(asset_path.clone(), payload),
            );
            profile_entries
                .push(ModProfileEntry::new(id, true, true, ver).expect("valid profile entry"));
            observed.push(
                ModLockfileObservedMod::new(mod_id, semver)
                    .with_load_order(idx)
                    .with_manifest_bytes(payload)
                    .with_asset_bytes(asset_path, payload),
            );
        }

        let lockfile = build_mod_lockfile(lock_inputs).expect("build lockfile");
        let doc = ModProfileDocument::new(
            profile_id,
            format!("Profile {profile_id}"),
            profile_entries,
            Some(lockfile.lockfile_digest_hex()),
            generation,
        )
        .expect("build profile document");

        (doc, lockfile, observed)
    }

    #[test]
    fn unit_strict_reject_preserves_active_runtime_state() {
        let (doc_a, lf_a, obs_a) = make_lockfile_and_profile(
            "alpha",
            1,
            &[
                ("core_lib", "1.0.0", b"core_v1"),
                ("ui_mod", "1.1.0", b"ui_v1"),
            ],
        );
        let mut bridge = ModProfileRuntimeBridge::with_default_policy().expect("create bridge");

        let ok = bridge
            .activate_profile_document(
                doc_a,
                ModProfileActivationRequest::new(10, "alpha")
                    .with_lockfile(lf_a)
                    .with_observed_mods(obs_a),
            )
            .expect("activate alpha");
        assert!(ok.is_activated());
        assert_eq!(bridge.active_profile_id(), Some("alpha"));
        let digest_before = bridge.state_digest_blake3();
        let gen_before = bridge.runtime_generation();

        // Attempt switch to beta with tampered lockfile self-digest under StrictReject.
        let (doc_b, mut lf_b, obs_b) =
            make_lockfile_and_profile("beta", 1, &[("core_lib", "1.0.0", b"core_v1")]);
        lf_b.lockfile_digest_blake3[0] ^= 0xff;

        let rej = bridge
            .activate_profile_document(
                doc_b,
                ModProfileActivationRequest::new(20, "beta")
                    .with_lockfile(lf_b)
                    .with_observed_mods(obs_b),
            )
            .expect("reject beta");
        assert_eq!(rej.status, ModProfileActivationStatus::Rejected);
        assert!(!rej.is_rolled_back());
        assert_eq!(bridge.active_profile_id(), Some("alpha"));
        assert_eq!(bridge.runtime_generation(), gen_before);
        assert_eq!(bridge.state_digest_blake3(), digest_before);
        assert!(
            rej.diagnostics
                .iter()
                .any(|d| d.code == "MOD_PROFILE_LOCKFILE_SELF_TAMPERED")
        );
    }

    #[test]
    fn unit_pie_enter_exit_restores_exact_fingerprint_zero_residue() {
        let (doc_a, lf_a, obs_a) =
            make_lockfile_and_profile("base_prof", 1, &[("core_lib", "1.0.0", b"core_v1")]);
        let (doc_b, lf_b, obs_b) = make_lockfile_and_profile(
            "pie_prof",
            1,
            &[
                ("core_lib", "1.0.0", b"core_v1"),
                ("extra_mod", "2.0.0", b"extra_v2"),
            ],
        );

        let mut bridge = ModProfileRuntimeBridge::with_default_policy().expect("create bridge");
        bridge
            .activate_profile_document(
                doc_a,
                ModProfileActivationRequest::new(1, "base_prof")
                    .with_lockfile(lf_a)
                    .with_observed_mods(obs_a),
            )
            .expect("activate base_prof");

        let pre_pie_digest = bridge.enter_pie_session().expect("enter PIE");
        assert!(bridge.is_in_pie_session());

        let pie_switch = bridge
            .activate_profile_document(
                doc_b,
                ModProfileActivationRequest::new(2, "pie_prof")
                    .with_lockfile(lf_b)
                    .with_observed_mods(obs_b),
            )
            .expect("switch in PIE");
        assert!(pie_switch.is_activated());
        assert_eq!(bridge.active_profile_id(), Some("pie_prof"));
        assert_ne!(bridge.state_digest_blake3(), pre_pie_digest);

        let restored = bridge.exit_pie_session().expect("exit PIE");
        assert!(!bridge.is_in_pie_session());
        assert_eq!(restored, pre_pie_digest);
        assert_eq!(bridge.active_profile_id(), Some("base_prof"));
        assert_eq!(bridge.runtime_generation(), 1);
        assert_eq!(bridge.history().len(), 1);
    }

    #[test]
    fn unit_canonical_ron_json_into_reused_dirty_buffer_exact_match() {
        let (doc, lf, obs) = make_lockfile_and_profile(
            "canon_prof",
            1,
            &[("mod_a", "1.0.0", b"aaa"), ("mod_b", "1.2.3", b"bbb")],
        );
        let mut bridge = ModProfileRuntimeBridge::with_default_policy().expect("create bridge");
        let outcome = bridge
            .activate_profile_document(
                doc,
                ModProfileActivationRequest::new(5, "canon_prof")
                    .with_lockfile(lf)
                    .with_observed_mods(obs),
            )
            .expect("activate");

        let mut dirty_json = String::from("DIRTY_BUFFER_CONTENT_12345");
        bridge.export_canonical_json_into(&mut dirty_json, true);
        assert_eq!(dirty_json, bridge.export_canonical_json(true));
        assert!(!dirty_json.contains('\r'));
        assert!(dirty_json.ends_with('\n'));

        let mut dirty_ron = String::from("DIRTY_RON_CONTENT_999");
        bridge.export_canonical_ron_into(&mut dirty_ron, true);
        assert_eq!(dirty_ron, bridge.export_canonical_ron(true));
        assert!(!dirty_ron.contains('\r'));
        assert!(dirty_ron.ends_with('\n'));

        let mut dirty_out = String::from("DIRTY_OUTCOME");
        outcome.to_canonical_ron_into(&mut dirty_out, false);
        assert_eq!(dirty_out, outcome.to_canonical_ron(false));
        outcome.to_canonical_json_into(&mut dirty_out, false);
        assert_eq!(dirty_out, outcome.to_canonical_json(false));
    }
}

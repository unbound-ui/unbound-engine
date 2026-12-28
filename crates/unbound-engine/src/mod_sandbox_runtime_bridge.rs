//! L3 引擎运行时 Mod 资产包资源配额与安全边界守护桥接器（Spec #293）。
//!
//! 本模块在 `unbound-engine` L3 编排层衔接 `unbound-engine-assets::mod_sandbox_quota`
//! 审计引擎与运行时隔离状态机：
//! 1. 支持多档位沙箱策略（`Strict` / `Standard` / `Development` / `Custom`）对候选
//!    Mod 资产包与增量补丁执行准入裁决（放行 / 带告警放行 / 阻断隔离）；
//! 2. 维护有界隔离名单、激活 Mod 配额占用账本、实时违规/告警计数与有界确定性诊断事件队列，
//!    运行期切换沙箱档位或热重载 Mod 栈时基于影子状态原子重算，杜绝部分生效；
//! 3. 实现 [`PieParticipant`] 及显式 PIE 会话进入/退出隔离语义，退出 PIE 零残留还原；
//! 4. 提供域隔离 BLAKE3 状态/投影/快照指纹、规范化 LF RON / JSON 往返导出与零重分配
//!    `*_into(&mut String)` 复用缓冲写入接口。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::{
    ModAuditPackageInput, ModId, ModPackageKind, ModSandboxAuditReport, ModSandboxAuditVerdict,
    ModSandboxQuotaError, ModSandboxQuotaPolicy, ModSandboxQuotaPreset, ModSandboxViolationKind,
    audit_mod_sandbox_quota,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

/// 桥接器模式版本号。
pub const MOD_SANDBOX_BRIDGE_SCHEMA_VERSION: u32 = 1;

/// PIE 参与者稳定名称。
pub const MOD_SANDBOX_BRIDGE_PARTICIPANT_NAME: &str = "mod_sandbox_runtime_bridge";

/// 运行态 BLAKE3 摘要域隔离标签。
pub const MOD_SANDBOX_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-runtime-state:v1\0";

/// 运行时投影摘要域隔离标签。
pub const MOD_SANDBOX_BRIDGE_PROJECTION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-runtime-projection:v1\0";

/// 运行时完整快照摘要域隔离标签。
pub const MOD_SANDBOX_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-runtime-snapshot:v1\0";

/// 单次准入裁决审计摘要域隔离标签。
pub const MOD_SANDBOX_BRIDGE_ADMISSION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-admission-outcome:v1\0";

/// 默认有界隔离名单容量上限。
pub const DEFAULT_MAX_QUARANTINED_MODS: usize = 64;

/// 默认有界诊断事件队列容量上限。
pub const DEFAULT_MAX_SANDBOX_DIAGNOSTICS: usize = 128;

const MAX_SANDBOX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;

/// 运行时沙箱策略档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModSandboxPolicyTier {
    /// 严格档：对齐 `ModSandboxQuotaPreset::Strict`。
    Strict,
    /// 标准档：对齐 `ModSandboxQuotaPreset::Standard`。
    #[default]
    Standard,
    /// 开发档：对齐 `ModSandboxQuotaPreset::Permissive`。
    Development,
    /// 自定义档：使用自定义配额策略。
    Custom,
}

impl ModSandboxPolicyTier {
    /// 返回规范小写蛇形档位名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Standard => "standard",
            Self::Development => "development",
            Self::Custom => "custom",
        }
    }

    /// 解析规范档位名称。
    pub fn parse_str(raw: &str) -> Result<Self, ModSandboxRuntimeBridgeError> {
        match raw {
            "strict" => Ok(Self::Strict),
            "standard" => Ok(Self::Standard),
            "development" => Ok(Self::Development),
            "custom" => Ok(Self::Custom),
            other => Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("unknown ModSandboxPolicyTier `{other}`"),
            }),
        }
    }

    /// 映射为资产层配额预设。
    #[must_use]
    pub const fn to_quota_preset(self) -> ModSandboxQuotaPreset {
        match self {
            Self::Strict => ModSandboxQuotaPreset::Strict,
            Self::Standard => ModSandboxQuotaPreset::Standard,
            Self::Development => ModSandboxQuotaPreset::Permissive,
            Self::Custom => ModSandboxQuotaPreset::Custom,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::Standard => 1,
            Self::Development => 2,
            Self::Custom => 3,
        }
    }
}

/// 审计结果为 `Warn` 时的运行时准入处理策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModSandboxWarningAdmissionMode {
    /// 带告警放行并计入告警账本。
    #[default]
    AllowWithWarning,
    /// 将任意告警直接升级为阻断隔离。
    QuarantineOnWarning,
}

impl ModSandboxWarningAdmissionMode {
    /// 返回规范小写蛇形策略名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowWithWarning => "allow_with_warning",
            Self::QuarantineOnWarning => "quarantine_on_warning",
        }
    }

    /// 解析规范策略名称。
    pub fn parse_str(raw: &str) -> Result<Self, ModSandboxRuntimeBridgeError> {
        match raw {
            "allow_with_warning" => Ok(Self::AllowWithWarning),
            "quarantine_on_warning" => Ok(Self::QuarantineOnWarning),
            other => Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("unknown ModSandboxWarningAdmissionMode `{other}`"),
            }),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::AllowWithWarning => 0,
            Self::QuarantineOnWarning => 1,
        }
    }
}

/// 运行时沙箱准入裁决结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAdmissionDecision {
    /// 无违规直接放行。
    Admitted,
    /// 存在阈值告警但按策略带告警放行。
    AdmittedWithWarnings,
    /// 命中阻断违规或超限预算，已转入隔离名单。
    Quarantined,
}

impl ModSandboxAdmissionDecision {
    /// 返回规范小写蛇形裁决名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::AdmittedWithWarnings => "admitted_with_warnings",
            Self::Quarantined => "quarantined",
        }
    }

    /// 解析规范裁决名称。
    pub fn parse_str(raw: &str) -> Result<Self, ModSandboxRuntimeBridgeError> {
        match raw {
            "admitted" => Ok(Self::Admitted),
            "admitted_with_warnings" => Ok(Self::AdmittedWithWarnings),
            "quarantined" => Ok(Self::Quarantined),
            other => Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("unknown ModSandboxAdmissionDecision `{other}`"),
            }),
        }
    }

    /// 是否允许挂载激活。
    #[must_use]
    pub const fn is_admitted(self) -> bool {
        matches!(self, Self::Admitted | Self::AdmittedWithWarnings)
    }

    /// 是否被阻断隔离。
    #[must_use]
    pub const fn is_quarantined(self) -> bool {
        matches!(self, Self::Quarantined)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Admitted => 0,
            Self::AdmittedWithWarnings => 1,
            Self::Quarantined => 2,
        }
    }
}

/// 运行时诊断事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxDiagnosticEventKind {
    PackageAdmitted,
    PackageAdmittedWithWarnings,
    PackageQuarantined,
    DeltaPatchApplied,
    DeltaPatchQuarantined,
    QuarantineEvicted,
    QuarantineReleased,
    PolicyTierSwitched,
    ModStackReloaded,
}

impl ModSandboxDiagnosticEventKind {
    /// 返回规范小写蛇形事件类型名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PackageAdmitted => "package_admitted",
            Self::PackageAdmittedWithWarnings => "package_admitted_with_warnings",
            Self::PackageQuarantined => "package_quarantined",
            Self::DeltaPatchApplied => "delta_patch_applied",
            Self::DeltaPatchQuarantined => "delta_patch_quarantined",
            Self::QuarantineEvicted => "quarantine_evicted",
            Self::QuarantineReleased => "quarantine_released",
            Self::PolicyTierSwitched => "policy_tier_switched",
            Self::ModStackReloaded => "mod_stack_reloaded",
        }
    }

    /// 解析规范事件类型名称。
    pub fn parse_str(raw: &str) -> Result<Self, ModSandboxRuntimeBridgeError> {
        match raw {
            "package_admitted" => Ok(Self::PackageAdmitted),
            "package_admitted_with_warnings" => Ok(Self::PackageAdmittedWithWarnings),
            "package_quarantined" => Ok(Self::PackageQuarantined),
            "delta_patch_applied" => Ok(Self::DeltaPatchApplied),
            "delta_patch_quarantined" => Ok(Self::DeltaPatchQuarantined),
            "quarantine_evicted" => Ok(Self::QuarantineEvicted),
            "quarantine_released" => Ok(Self::QuarantineReleased),
            "policy_tier_switched" => Ok(Self::PolicyTierSwitched),
            "mod_stack_reloaded" => Ok(Self::ModStackReloaded),
            other => Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("unknown ModSandboxDiagnosticEventKind `{other}`"),
            }),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::PackageAdmitted => 0,
            Self::PackageAdmittedWithWarnings => 1,
            Self::PackageQuarantined => 2,
            Self::DeltaPatchApplied => 3,
            Self::DeltaPatchQuarantined => 4,
            Self::QuarantineEvicted => 5,
            Self::QuarantineReleased => 6,
            Self::PolicyTierSwitched => 7,
            Self::ModStackReloaded => 8,
        }
    }
}

/// 运行时沙箱桥接器策略配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxRuntimePolicy {
    pub tier: ModSandboxPolicyTier,
    pub quota_policy: ModSandboxQuotaPolicy,
    pub warning_admission_mode: ModSandboxWarningAdmissionMode,
    pub max_quarantined_mods: usize,
    pub max_diagnostics_len: usize,
    pub max_total_active_files: Option<u64>,
    pub max_total_active_bytes: Option<u64>,
}

impl Default for ModSandboxRuntimePolicy {
    fn default() -> Self {
        Self::standard()
    }
}

impl ModSandboxRuntimePolicy {
    /// 构造严格档运行时策略。
    #[must_use]
    pub fn strict() -> Self {
        Self {
            tier: ModSandboxPolicyTier::Strict,
            quota_policy: ModSandboxQuotaPolicy::strict(),
            warning_admission_mode: ModSandboxWarningAdmissionMode::AllowWithWarning,
            max_quarantined_mods: DEFAULT_MAX_QUARANTINED_MODS,
            max_diagnostics_len: DEFAULT_MAX_SANDBOX_DIAGNOSTICS,
            max_total_active_files: None,
            max_total_active_bytes: None,
        }
    }

    /// 构造标准档运行时策略。
    #[must_use]
    pub fn standard() -> Self {
        Self {
            tier: ModSandboxPolicyTier::Standard,
            quota_policy: ModSandboxQuotaPolicy::standard(),
            warning_admission_mode: ModSandboxWarningAdmissionMode::AllowWithWarning,
            max_quarantined_mods: DEFAULT_MAX_QUARANTINED_MODS,
            max_diagnostics_len: DEFAULT_MAX_SANDBOX_DIAGNOSTICS,
            max_total_active_files: None,
            max_total_active_bytes: None,
        }
    }

    /// 构造开发档运行时策略。
    #[must_use]
    pub fn development() -> Self {
        Self {
            tier: ModSandboxPolicyTier::Development,
            quota_policy: ModSandboxQuotaPolicy::permissive(),
            warning_admission_mode: ModSandboxWarningAdmissionMode::AllowWithWarning,
            max_quarantined_mods: DEFAULT_MAX_QUARANTINED_MODS,
            max_diagnostics_len: DEFAULT_MAX_SANDBOX_DIAGNOSTICS,
            max_total_active_files: None,
            max_total_active_bytes: None,
        }
    }

    /// 按档位构造默认策略。
    #[must_use]
    pub fn from_tier(tier: ModSandboxPolicyTier) -> Self {
        match tier {
            ModSandboxPolicyTier::Strict => Self::strict(),
            ModSandboxPolicyTier::Standard | ModSandboxPolicyTier::Custom => Self::standard(),
            ModSandboxPolicyTier::Development => Self::development(),
        }
    }

    /// 使用自定义资产层配额策略构造 `Custom` 档运行时策略。
    #[must_use]
    pub fn custom(quota_policy: ModSandboxQuotaPolicy) -> Self {
        let mut canonical = quota_policy.canonicalized();
        canonical.preset = ModSandboxQuotaPreset::Custom;
        Self {
            tier: ModSandboxPolicyTier::Custom,
            quota_policy: canonical,
            warning_admission_mode: ModSandboxWarningAdmissionMode::AllowWithWarning,
            max_quarantined_mods: DEFAULT_MAX_QUARANTINED_MODS,
            max_diagnostics_len: DEFAULT_MAX_SANDBOX_DIAGNOSTICS,
            max_total_active_files: None,
            max_total_active_bytes: None,
        }
    }

    /// 设置告警准入模式。
    #[must_use]
    pub const fn with_warning_admission_mode(
        mut self,
        mode: ModSandboxWarningAdmissionMode,
    ) -> Self {
        self.warning_admission_mode = mode;
        self
    }

    /// 设置有界隔离名单上限（必须大于 0）。
    #[must_use]
    pub const fn with_max_quarantined_mods(mut self, max_quarantined_mods: usize) -> Self {
        self.max_quarantined_mods = max_quarantined_mods;
        self
    }

    /// 设置有界诊断事件队列上限。
    #[must_use]
    pub const fn with_max_diagnostics_len(mut self, max_diagnostics_len: usize) -> Self {
        self.max_diagnostics_len = max_diagnostics_len;
        self
    }

    /// 设置全局激活账本总文件数上限。
    #[must_use]
    pub const fn with_max_total_active_files(mut self, limit: Option<u64>) -> Self {
        self.max_total_active_files = limit;
        self
    }

    /// 设置全局激活账本总字节数上限。
    #[must_use]
    pub const fn with_max_total_active_bytes(mut self, limit: Option<u64>) -> Self {
        self.max_total_active_bytes = limit;
        self
    }

    /// 校验运行时策略合法性。
    pub fn validate(&self) -> Result<(), ModSandboxRuntimeBridgeError> {
        self.quota_policy.validate()?;
        if self.max_quarantined_mods == 0 {
            return Err(ModSandboxRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_quarantined_mods must be greater than 0"),
            });
        }
        if self.max_total_active_files == Some(0) {
            return Err(ModSandboxRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_total_active_files must be greater than 0 when set"),
            });
        }
        if self.max_total_active_bytes == Some(0) {
            return Err(ModSandboxRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_total_active_bytes must be greater than 0 when set"),
            });
        }
        Ok(())
    }

    /// 返回规范化副本。
    #[must_use]
    pub fn canonicalized(&self) -> Self {
        let mut cloned = self.clone();
        cloned.quota_policy = self.quota_policy.canonicalized();
        cloned
    }
}

/// 桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxRuntimeBridgeError {
    QuotaError {
        message: String,
    },
    InvalidPolicy {
        reason: String,
    },
    InvalidPackageInput {
        reason: String,
    },
    DuplicateModInReloadBatch {
        mod_id: String,
    },
    ExpectedDeltaPatch {
        mod_id: String,
    },
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    Deserialize {
        message: String,
    },
    DigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    PieSessionAlreadyActive,
    PieSessionNotActive,
}

impl fmt::Display for ModSandboxRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QuotaError { message } => write!(f, "mod sandbox quota error: {message}"),
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid mod sandbox runtime policy: {reason}")
            }
            Self::InvalidPackageInput { reason } => {
                write!(f, "invalid mod package input: {reason}")
            }
            Self::DuplicateModInReloadBatch { mod_id } => {
                write!(f, "duplicate mod id `{mod_id}` in hot-reload batch")
            }
            Self::ExpectedDeltaPatch { mod_id } => {
                write!(
                    f,
                    "expected delta patch package for mod `{mod_id}`, got full bundle"
                )
            }
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod sandbox runtime bridge schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "serialized payload size {bytes} bytes exceeds limit {max_bytes} bytes"
            ),
            Self::Deserialize { message } => {
                write!(
                    f,
                    "failed to deserialize mod sandbox runtime payload: {message}"
                )
            }
            Self::DigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} digest mismatch: expected `{expected_hex}`, computed `{actual_hex}`"
            ),
            Self::PieSessionAlreadyActive => {
                write!(f, "PIE session is already active on mod sandbox bridge")
            }
            Self::PieSessionNotActive => {
                write!(f, "PIE session is not active on mod sandbox bridge")
            }
        }
    }
}

impl std::error::Error for ModSandboxRuntimeBridgeError {}

impl From<ModSandboxQuotaError> for ModSandboxRuntimeBridgeError {
    fn from(err: ModSandboxQuotaError) -> Self {
        Self::QuotaError {
            message: err.to_string(),
        }
    }
}

/// 单个已激活 Mod 的配额占用账本条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveModQuotaRecord {
    pub mod_id: String,
    pub package_kind: ModPackageKind,
    pub decision: ModSandboxAdmissionDecision,
    pub verdict: ModSandboxAuditVerdict,
    pub file_count: u64,
    pub total_bytes: u64,
    pub largest_file_bytes: u64,
    pub override_entry_count: u64,
    pub warning_count: u64,
    pub patch_count: u64,
    pub last_admitted_tick: u64,
    pub report_digest_hex: String,
}

/// 运行时激活 Mod 配额占用总账。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxQuotaLedger {
    pub entries: BTreeMap<String, ActiveModQuotaRecord>,
    pub total_active_mods: u64,
    pub total_active_files: u64,
    pub total_active_bytes: u64,
    pub total_active_overrides: u64,
    pub total_active_warnings: u64,
}

impl ModSandboxQuotaLedger {
    fn recompute_totals(&mut self) {
        self.total_active_mods = self.entries.len() as u64;
        let mut files: u64 = 0;
        let mut bytes: u64 = 0;
        let mut overrides: u64 = 0;
        let mut warnings: u64 = 0;
        for rec in self.entries.values() {
            files = files.saturating_add(rec.file_count);
            bytes = bytes.saturating_add(rec.total_bytes);
            overrides = overrides.saturating_add(rec.override_entry_count);
            warnings = warnings.saturating_add(rec.warning_count);
        }
        self.total_active_files = files;
        self.total_active_bytes = bytes;
        self.total_active_overrides = overrides;
        self.total_active_warnings = warnings;
    }

    fn totals_excluding(&self, mod_id: &str) -> (u64, u64) {
        match self.entries.get(mod_id) {
            Some(existing) => (
                self.total_active_files.saturating_sub(existing.file_count),
                self.total_active_bytes.saturating_sub(existing.total_bytes),
            ),
            None => (self.total_active_files, self.total_active_bytes),
        }
    }
}

/// 隔离名单中的 Mod 隔离记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedModRecord {
    pub mod_id: String,
    pub package_kind: ModPackageKind,
    pub quarantine_sequence: u64,
    pub quarantined_at_tick: u64,
    pub policy_tier: ModSandboxPolicyTier,
    pub warning_count: u64,
    pub block_count: u64,
    pub violation_kinds: Vec<ModSandboxViolationKind>,
    pub report_digest_hex: String,
    pub reason: String,
}

/// 运行时沙箱实时统计计数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModSandboxRuntimeStats {
    pub total_evaluations: u64,
    pub admitted_count: u64,
    pub admitted_with_warnings_count: u64,
    pub quarantined_count: u64,
    pub total_warning_violations: u64,
    pub total_block_violations: u64,
    pub tier_switch_count: u64,
    pub hot_reload_count: u64,
    pub quarantine_eviction_count: u64,
}

/// 确定性诊断事件条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxDiagnosticEvent {
    pub sequence: u64,
    pub tick: u64,
    pub kind: ModSandboxDiagnosticEventKind,
    pub mod_id: Option<String>,
    pub severity: String,
    pub code: String,
    pub detail: String,
}

/// 单次 Mod 资产包或增量补丁准入裁决结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAdmissionOutcome {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub tick: u64,
    pub mod_id: String,
    pub package_kind: ModPackageKind,
    pub policy_tier: ModSandboxPolicyTier,
    pub decision: ModSandboxAdmissionDecision,
    pub audit_report: ModSandboxAuditReport,
    pub aggregate_budget_exceeded: bool,
    pub evicted_quarantine_mod_id: Option<String>,
    pub state_digest_blake3: [u8; 32],
    pub outcome_digest_blake3: [u8; 32],
}

impl ModSandboxAdmissionOutcome {
    /// 是否放行（含带告警放行）。
    #[must_use]
    pub const fn is_admitted(&self) -> bool {
        self.decision.is_admitted()
    }

    /// 是否被阻断隔离。
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.decision.is_quarantined()
    }

    /// 返回运行态指纹十六进制字符串。
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    /// 返回单次准入审计摘要十六进制字符串。
    #[must_use]
    pub fn outcome_digest_hex(&self) -> String {
        hash_to_hex(&self.outcome_digest_blake3)
    }

    /// 复用目标缓冲区导出规范化 LF JSON 文本。
    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_admission_outcome_json(&mut writer, self);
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
        write_admission_outcome_ron(&mut writer, self);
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

/// 批量重算（档位切换或热重载）原子裁决汇总报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxRecomputeOutcome {
    pub runtime_generation_before: u64,
    pub runtime_generation_after: u64,
    pub tick: u64,
    pub policy_tier_before: ModSandboxPolicyTier,
    pub policy_tier_after: ModSandboxPolicyTier,
    pub admitted_mod_ids: Vec<String>,
    pub warned_mod_ids: Vec<String>,
    pub quarantined_mod_ids: Vec<String>,
    pub state_digest_before: [u8; 32],
    pub state_digest_after: [u8; 32],
}

/// 运行时沙箱轻量投影（支持 RON / JSON 往返与自完整性校验）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxRuntimeProjection {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub in_pie_session: bool,
    pub policy_tier: ModSandboxPolicyTier,
    pub warning_admission_mode: ModSandboxWarningAdmissionMode,
    pub policy_digest_hex: String,
    pub active_mod_ids: Vec<String>,
    pub quarantined_mod_ids: Vec<String>,
    pub total_active_files: u64,
    pub total_active_bytes: u64,
    pub total_active_warnings: u64,
    pub stats: ModSandboxRuntimeStats,
    pub state_digest_hex: String,
    pub projection_digest_blake3: [u8; 32],
    pub projection_digest_hex: String,
}

impl ModSandboxRuntimeProjection {
    /// 校验投影自完整性摘要。
    pub fn validate_integrity(&self) -> Result<(), ModSandboxRuntimeBridgeError> {
        if self.schema_version != MOD_SANDBOX_BRIDGE_SCHEMA_VERSION {
            return Err(ModSandboxRuntimeBridgeError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_BRIDGE_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let computed = compute_projection_digest(self);
        let computed_hex = hash_to_hex(&computed);
        if computed != self.projection_digest_blake3 || computed_hex != self.projection_digest_hex {
            return Err(ModSandboxRuntimeBridgeError::DigestMismatch {
                subject: "mod sandbox runtime projection",
                expected_hex: self.projection_digest_hex.clone(),
                actual_hex: computed_hex,
            });
        }
        Ok(())
    }

    /// 复用目标缓冲区导出规范化 LF JSON 文本。
    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_projection_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF JSON 文本。
    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    /// 从规范化 JSON（兼容 CRLF/LF）解析并校验投影完整性。
    pub fn from_canonical_json(input: &str) -> Result<Self, ModSandboxRuntimeBridgeError> {
        check_serialized_size(input)?;
        let value = parse_json_str(input)?;
        let projection = decode_projection_json(&value)?;
        projection.validate_integrity()?;
        Ok(projection)
    }

    /// 复用目标缓冲区导出规范化 LF RON 文本。
    pub fn to_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = RonWriter::new(out, pretty);
        write_projection_ron(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF RON 文本。
    #[must_use]
    pub fn to_canonical_ron(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out, pretty);
        out
    }

    /// 从规范化 RON（兼容 CRLF/LF）解析并校验投影完整性。
    pub fn from_canonical_ron(input: &str) -> Result<Self, ModSandboxRuntimeBridgeError> {
        check_serialized_size(input)?;
        let value = parse_ron_str(input)?;
        let projection = decode_projection_ron(&value)?;
        projection.validate_integrity()?;
        Ok(projection)
    }
}

/// 运行时沙箱完整确定性快照（支持 RON / JSON 往返与自完整性校验）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub event_sequence: u64,
    pub in_pie_session: bool,
    pub policy_tier: ModSandboxPolicyTier,
    pub warning_admission_mode: ModSandboxWarningAdmissionMode,
    pub policy_digest_hex: String,
    pub max_quarantined_mods: usize,
    pub max_diagnostics_len: usize,
    pub max_total_active_files: Option<u64>,
    pub max_total_active_bytes: Option<u64>,
    pub active_ledger: ModSandboxQuotaLedger,
    pub quarantined_mods: BTreeMap<String, QuarantinedModRecord>,
    pub stats: ModSandboxRuntimeStats,
    pub diagnostics: Vec<ModSandboxDiagnosticEvent>,
    pub state_digest_hex: String,
    pub snapshot_digest_blake3: [u8; 32],
    pub snapshot_digest_hex: String,
}

impl ModSandboxRuntimeSnapshot {
    /// 校验快照自完整性摘要。
    pub fn validate_integrity(&self) -> Result<(), ModSandboxRuntimeBridgeError> {
        if self.schema_version != MOD_SANDBOX_BRIDGE_SCHEMA_VERSION {
            return Err(ModSandboxRuntimeBridgeError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_BRIDGE_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let computed = compute_snapshot_digest(self);
        let computed_hex = hash_to_hex(&computed);
        if computed != self.snapshot_digest_blake3 || computed_hex != self.snapshot_digest_hex {
            return Err(ModSandboxRuntimeBridgeError::DigestMismatch {
                subject: "mod sandbox runtime snapshot",
                expected_hex: self.snapshot_digest_hex.clone(),
                actual_hex: computed_hex,
            });
        }
        Ok(())
    }

    /// 复用目标缓冲区导出规范化 LF JSON 文本。
    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_snapshot_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF JSON 文本。
    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    /// 从规范化 JSON（兼容 CRLF/LF）解析并校验快照完整性。
    pub fn from_canonical_json(input: &str) -> Result<Self, ModSandboxRuntimeBridgeError> {
        check_serialized_size(input)?;
        let value = parse_json_str(input)?;
        let snapshot = decode_snapshot_json(&value)?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    /// 复用目标缓冲区导出规范化 LF RON 文本。
    pub fn to_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = RonWriter::new(out, pretty);
        write_snapshot_ron(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范化 LF RON 文本。
    #[must_use]
    pub fn to_canonical_ron(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out, pretty);
        out
    }

    /// 从规范化 RON（兼容 CRLF/LF）解析并校验快照完整性。
    pub fn from_canonical_ron(input: &str) -> Result<Self, ModSandboxRuntimeBridgeError> {
        check_serialized_size(input)?;
        let value = parse_ron_str(input)?;
        let snapshot = decode_snapshot_ron(&value)?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }
}

#[derive(Debug, Clone)]
struct ModSandboxPieSnapshot {
    policy: ModSandboxRuntimePolicy,
    policy_digest_hex: String,
    runtime_generation: u64,
    event_sequence: u64,
    quarantine_sequence: u64,
    registered_packages: BTreeMap<String, ModAuditPackageInput>,
    active_ledger: ModSandboxQuotaLedger,
    quarantined_mods: BTreeMap<String, QuarantinedModRecord>,
    stats: ModSandboxRuntimeStats,
    diagnostics: Vec<ModSandboxDiagnosticEvent>,
    state_digest_blake3: [u8; 32],
}

/// L3 引擎运行时 Mod 资产包资源配额与安全边界守护桥接器。
#[derive(Debug, Clone)]
pub struct ModSandboxRuntimeBridge {
    policy: ModSandboxRuntimePolicy,
    policy_digest_hex: String,
    runtime_generation: u64,
    event_sequence: u64,
    quarantine_sequence: u64,
    registered_packages: BTreeMap<String, ModAuditPackageInput>,
    active_ledger: ModSandboxQuotaLedger,
    quarantined_mods: BTreeMap<String, QuarantinedModRecord>,
    stats: ModSandboxRuntimeStats,
    diagnostics: Vec<ModSandboxDiagnosticEvent>,
    state_digest_blake3: [u8; 32],
    pie_snapshot: Option<ModSandboxPieSnapshot>,
}

impl ModSandboxRuntimeBridge {
    /// 使用指定运行时策略创建沙箱守护桥接器。
    pub fn new(policy: ModSandboxRuntimePolicy) -> Result<Self, ModSandboxRuntimeBridgeError> {
        let canonical = policy.canonicalized();
        canonical.validate()?;
        let policy_digest_hex = canonical.quota_policy.digest_hex();
        let mut bridge = Self {
            policy: canonical,
            policy_digest_hex,
            runtime_generation: 0,
            event_sequence: 0,
            quarantine_sequence: 0,
            registered_packages: BTreeMap::new(),
            active_ledger: ModSandboxQuotaLedger::default(),
            quarantined_mods: BTreeMap::new(),
            stats: ModSandboxRuntimeStats::default(),
            diagnostics: Vec::new(),
            state_digest_blake3: [0_u8; 32],
            pie_snapshot: None,
        };
        bridge.refresh_state_digest();
        Ok(bridge)
    }

    /// 按策略档位创建桥接器。
    pub fn with_tier(tier: ModSandboxPolicyTier) -> Result<Self, ModSandboxRuntimeBridgeError> {
        Self::new(ModSandboxRuntimePolicy::from_tier(tier))
    }

    /// 使用默认标准档策略创建桥接器。
    pub fn with_default_policy() -> Result<Self, ModSandboxRuntimeBridgeError> {
        Self::new(ModSandboxRuntimePolicy::default())
    }

    /// 返回当前运行时策略。
    #[must_use]
    pub const fn policy(&self) -> &ModSandboxRuntimePolicy {
        &self.policy
    }

    /// 返回当前策略档位。
    #[must_use]
    pub const fn policy_tier(&self) -> ModSandboxPolicyTier {
        self.policy.tier
    }

    /// 返回当前资产配额策略的 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn policy_digest_hex(&self) -> &str {
        &self.policy_digest_hex
    }

    /// 返回当前桥接器逻辑世代号。
    #[must_use]
    pub const fn runtime_generation(&self) -> u64 {
        self.runtime_generation
    }

    /// 返回当前激活 Mod 配额占用账本。
    #[must_use]
    pub const fn active_ledger(&self) -> &ModSandboxQuotaLedger {
        &self.active_ledger
    }

    /// 返回指定激活 Mod 的配额占用记录。
    #[must_use]
    pub fn active_mod(&self, mod_id: &str) -> Option<&ActiveModQuotaRecord> {
        self.active_ledger.entries.get(mod_id)
    }

    /// 判断指定 Mod 当前是否处于激活状态。
    #[must_use]
    pub fn is_mod_active(&self, mod_id: &str) -> bool {
        self.active_ledger.entries.contains_key(mod_id)
    }

    /// 返回当前有界隔离名单。
    #[must_use]
    pub const fn quarantined_mods(&self) -> &BTreeMap<String, QuarantinedModRecord> {
        &self.quarantined_mods
    }

    /// 判断指定 Mod 当前是否处于隔离状态。
    #[must_use]
    pub fn is_mod_quarantined(&self, mod_id: &str) -> bool {
        self.quarantined_mods.contains_key(mod_id)
    }

    /// 返回实时运行统计计数。
    #[must_use]
    pub const fn stats(&self) -> &ModSandboxRuntimeStats {
        &self.stats
    }

    /// 返回确定性诊断事件队列切片。
    #[must_use]
    pub fn diagnostics(&self) -> &[ModSandboxDiagnosticEvent] {
        &self.diagnostics
    }

    /// 返回运行态域隔离 BLAKE3 指纹（32 字节）。
    #[must_use]
    pub const fn state_digest_blake3(&self) -> [u8; 32] {
        self.state_digest_blake3
    }

    /// 返回运行态域隔离 BLAKE3 指纹（64 字符小写十六进制）。
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    /// 当前是否处于 PIE 隔离会话中。
    #[must_use]
    pub const fn is_in_pie_session(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    /// 进入 PIE 隔离会话并返回进入前状态指纹。
    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], ModSandboxRuntimeBridgeError> {
        if self.pie_snapshot.is_some() {
            return Err(ModSandboxRuntimeBridgeError::PieSessionAlreadyActive);
        }
        let pre_pie_digest = self.state_digest_blake3;
        self.capture_pie_snapshot();
        Ok(pre_pie_digest)
    }

    /// 退出 PIE 隔离会话并零残留恢复进入前状态与指纹。
    pub fn exit_pie_session(&mut self) -> Result<[u8; 32], ModSandboxRuntimeBridgeError> {
        if self.pie_snapshot.is_none() {
            return Err(ModSandboxRuntimeBridgeError::PieSessionNotActive);
        }
        self.restore_pie_snapshot();
        Ok(self.state_digest_blake3)
    }

    /// 对候选 Mod 资产包或增量补丁执行沙箱配额审计与准入裁决。
    pub fn admit_package(
        &mut self,
        tick: u64,
        package: ModAuditPackageInput,
    ) -> Result<ModSandboxAdmissionOutcome, ModSandboxRuntimeBridgeError> {
        let audit_report = audit_mod_sandbox_quota(&package, &self.policy.quota_policy)?;
        let mod_id = package.mod_id.as_str().to_owned();
        let package_kind = package.package_kind;

        let mut shadow = self.clone_without_pie();
        let (decision, aggregate_budget_exceeded, evicted_quarantine_mod_id) =
            shadow.apply_single_audit_result(tick, &mod_id, package, &audit_report, false);
        shadow.runtime_generation = shadow.runtime_generation.saturating_add(1);
        shadow.refresh_state_digest();

        let state_digest_blake3 = shadow.state_digest_blake3;
        let runtime_generation = shadow.runtime_generation;
        let outcome_digest_blake3 = compute_admission_outcome_digest(
            runtime_generation,
            tick,
            &mod_id,
            package_kind,
            shadow.policy.tier,
            decision,
            &audit_report.report_digest_blake3,
            aggregate_budget_exceeded,
            evicted_quarantine_mod_id.as_deref(),
            &state_digest_blake3,
        );

        self.commit_shadow(shadow);

        Ok(ModSandboxAdmissionOutcome {
            schema_version: MOD_SANDBOX_BRIDGE_SCHEMA_VERSION,
            runtime_generation,
            tick,
            mod_id,
            package_kind,
            policy_tier: self.policy.tier,
            decision,
            audit_report,
            aggregate_budget_exceeded,
            evicted_quarantine_mod_id,
            state_digest_blake3,
            outcome_digest_blake3,
        })
    }

    /// 对增量补丁包执行沙箱审计与原子准入/隔离裁决。
    pub fn apply_delta_patch(
        &mut self,
        tick: u64,
        patch: ModAuditPackageInput,
    ) -> Result<ModSandboxAdmissionOutcome, ModSandboxRuntimeBridgeError> {
        if patch.package_kind != ModPackageKind::DeltaPatch {
            return Err(ModSandboxRuntimeBridgeError::ExpectedDeltaPatch {
                mod_id: patch.mod_id.as_str().to_owned(),
            });
        }
        let audit_report = audit_mod_sandbox_quota(&patch, &self.policy.quota_policy)?;
        let mod_id = patch.mod_id.as_str().to_owned();
        let package_kind = patch.package_kind;

        let mut shadow = self.clone_without_pie();
        let (decision, aggregate_budget_exceeded, evicted_quarantine_mod_id) =
            shadow.apply_single_audit_result(tick, &mod_id, patch, &audit_report, true);
        shadow.runtime_generation = shadow.runtime_generation.saturating_add(1);
        shadow.refresh_state_digest();

        let state_digest_blake3 = shadow.state_digest_blake3;
        let runtime_generation = shadow.runtime_generation;
        let outcome_digest_blake3 = compute_admission_outcome_digest(
            runtime_generation,
            tick,
            &mod_id,
            package_kind,
            shadow.policy.tier,
            decision,
            &audit_report.report_digest_blake3,
            aggregate_budget_exceeded,
            evicted_quarantine_mod_id.as_deref(),
            &state_digest_blake3,
        );

        self.commit_shadow(shadow);

        Ok(ModSandboxAdmissionOutcome {
            schema_version: MOD_SANDBOX_BRIDGE_SCHEMA_VERSION,
            runtime_generation,
            tick,
            mod_id,
            package_kind,
            policy_tier: self.policy.tier,
            decision,
            audit_report,
            aggregate_budget_exceeded,
            evicted_quarantine_mod_id,
            state_digest_blake3,
            outcome_digest_blake3,
        })
    }

    /// 运行期切换沙箱档位并原子重算全部已登记 Mod 的激活与隔离状态。
    pub fn switch_policy_tier(
        &mut self,
        tick: u64,
        tier: ModSandboxPolicyTier,
    ) -> Result<ModSandboxRecomputeOutcome, ModSandboxRuntimeBridgeError> {
        let mut next_policy = ModSandboxRuntimePolicy::from_tier(tier);
        next_policy.warning_admission_mode = self.policy.warning_admission_mode;
        next_policy.max_quarantined_mods = self.policy.max_quarantined_mods;
        next_policy.max_diagnostics_len = self.policy.max_diagnostics_len;
        next_policy.max_total_active_files = self.policy.max_total_active_files;
        next_policy.max_total_active_bytes = self.policy.max_total_active_bytes;
        self.switch_policy(tick, next_policy)
    }

    /// 运行期切换完整沙箱策略并原子重算全部已登记 Mod 的激活与隔离状态。
    pub fn switch_policy(
        &mut self,
        tick: u64,
        new_policy: ModSandboxRuntimePolicy,
    ) -> Result<ModSandboxRecomputeOutcome, ModSandboxRuntimeBridgeError> {
        let canonical = new_policy.canonicalized();
        canonical.validate()?;

        let generation_before = self.runtime_generation;
        let tier_before = self.policy.tier;
        let state_digest_before = self.state_digest_blake3;

        let packages: Vec<ModAuditPackageInput> =
            self.registered_packages.values().cloned().collect();
        let mut shadow = self.clone_without_pie();
        shadow.policy_digest_hex = canonical.quota_policy.digest_hex();
        shadow.policy = canonical;
        shadow.stats.tier_switch_count = shadow.stats.tier_switch_count.saturating_add(1);

        let (admitted_mod_ids, warned_mod_ids, quarantined_mod_ids) =
            shadow.recompute_all_packages(tick, packages)?;

        shadow.push_diagnostic(
            tick,
            ModSandboxDiagnosticEventKind::PolicyTierSwitched,
            None,
            "info",
            "MOD_SANDBOX_POLICY_SWITCHED",
            format!(
                "switched sandbox tier `{}` -> `{}` (admitted={}, warned={}, quarantined={})",
                tier_before.as_str(),
                shadow.policy.tier.as_str(),
                admitted_mod_ids.len(),
                warned_mod_ids.len(),
                quarantined_mod_ids.len()
            ),
        );
        shadow.runtime_generation = shadow.runtime_generation.saturating_add(1);
        shadow.refresh_state_digest();

        let generation_after = shadow.runtime_generation;
        let tier_after = shadow.policy.tier;
        let state_digest_after = shadow.state_digest_blake3;
        self.commit_shadow(shadow);

        Ok(ModSandboxRecomputeOutcome {
            runtime_generation_before: generation_before,
            runtime_generation_after: generation_after,
            tick,
            policy_tier_before: tier_before,
            policy_tier_after: tier_after,
            admitted_mod_ids,
            warned_mod_ids,
            quarantined_mod_ids,
            state_digest_before,
            state_digest_after,
        })
    }

    /// 热重载完整 Mod 栈并原子重算激活账本与隔离名单（输入顺序无关）。
    pub fn reload_mod_stack<I>(
        &mut self,
        tick: u64,
        packages: I,
    ) -> Result<ModSandboxRecomputeOutcome, ModSandboxRuntimeBridgeError>
    where
        I: IntoIterator<Item = ModAuditPackageInput>,
    {
        let mut ordered = BTreeMap::new();
        for pkg in packages {
            let key = pkg.mod_id.as_str().to_owned();
            if ordered.contains_key(&key) {
                return Err(ModSandboxRuntimeBridgeError::DuplicateModInReloadBatch {
                    mod_id: key,
                });
            }
            ordered.insert(key, pkg);
        }

        let generation_before = self.runtime_generation;
        let tier_before = self.policy.tier;
        let state_digest_before = self.state_digest_blake3;

        let mut shadow = self.clone_without_pie();
        shadow.stats.hot_reload_count = shadow.stats.hot_reload_count.saturating_add(1);
        let ordered_vec: Vec<ModAuditPackageInput> = ordered.into_values().collect();
        let (admitted_mod_ids, warned_mod_ids, quarantined_mod_ids) =
            shadow.recompute_all_packages(tick, ordered_vec)?;

        shadow.push_diagnostic(
            tick,
            ModSandboxDiagnosticEventKind::ModStackReloaded,
            None,
            "info",
            "MOD_SANDBOX_STACK_RELOADED",
            format!(
                "reloaded mod stack under tier `{}` (admitted={}, warned={}, quarantined={})",
                shadow.policy.tier.as_str(),
                admitted_mod_ids.len(),
                warned_mod_ids.len(),
                quarantined_mod_ids.len()
            ),
        );
        shadow.runtime_generation = shadow.runtime_generation.saturating_add(1);
        shadow.refresh_state_digest();

        let generation_after = shadow.runtime_generation;
        let tier_after = shadow.policy.tier;
        let state_digest_after = shadow.state_digest_blake3;
        self.commit_shadow(shadow);

        Ok(ModSandboxRecomputeOutcome {
            runtime_generation_before: generation_before,
            runtime_generation_after: generation_after,
            tick,
            policy_tier_before: tier_before,
            policy_tier_after: tier_after,
            admitted_mod_ids,
            warned_mod_ids,
            quarantined_mod_ids,
            state_digest_before,
            state_digest_after,
        })
    }

    /// 显式从隔离名单中移除指定 Mod（不自动激活，需重新准入）。
    pub fn release_quarantined_mod(&mut self, tick: u64, mod_id: &str) -> bool {
        if self.quarantined_mods.remove(mod_id).is_none() {
            return false;
        }
        self.registered_packages.remove(mod_id);
        self.push_diagnostic(
            tick,
            ModSandboxDiagnosticEventKind::QuarantineReleased,
            Some(mod_id.to_owned()),
            "info",
            "MOD_SANDBOX_QUARANTINE_RELEASED",
            format!("released mod `{mod_id}` from sandbox quarantine roster"),
        );
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.refresh_state_digest();
        true
    }

    /// 导出轻量运行时投影。
    #[must_use]
    pub fn export_projection(&self) -> ModSandboxRuntimeProjection {
        let mut projection = ModSandboxRuntimeProjection {
            schema_version: MOD_SANDBOX_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            in_pie_session: self.is_in_pie_session(),
            policy_tier: self.policy.tier,
            warning_admission_mode: self.policy.warning_admission_mode,
            policy_digest_hex: self.policy_digest_hex.clone(),
            active_mod_ids: self.active_ledger.entries.keys().cloned().collect(),
            quarantined_mod_ids: self.quarantined_mods.keys().cloned().collect(),
            total_active_files: self.active_ledger.total_active_files,
            total_active_bytes: self.active_ledger.total_active_bytes,
            total_active_warnings: self.active_ledger.total_active_warnings,
            stats: self.stats,
            state_digest_hex: hash_to_hex(&self.state_digest_blake3),
            projection_digest_blake3: [0_u8; 32],
            projection_digest_hex: String::new(),
        };
        let digest = compute_projection_digest(&projection);
        projection.projection_digest_blake3 = digest;
        projection.projection_digest_hex = hash_to_hex(&digest);
        projection
    }

    /// 导出完整运行时确定性快照。
    #[must_use]
    pub fn export_snapshot(&self) -> ModSandboxRuntimeSnapshot {
        let mut snapshot = ModSandboxRuntimeSnapshot {
            schema_version: MOD_SANDBOX_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            event_sequence: self.event_sequence,
            in_pie_session: self.is_in_pie_session(),
            policy_tier: self.policy.tier,
            warning_admission_mode: self.policy.warning_admission_mode,
            policy_digest_hex: self.policy_digest_hex.clone(),
            max_quarantined_mods: self.policy.max_quarantined_mods,
            max_diagnostics_len: self.policy.max_diagnostics_len,
            max_total_active_files: self.policy.max_total_active_files,
            max_total_active_bytes: self.policy.max_total_active_bytes,
            active_ledger: self.active_ledger.clone(),
            quarantined_mods: self.quarantined_mods.clone(),
            stats: self.stats,
            diagnostics: self.diagnostics.clone(),
            state_digest_hex: hash_to_hex(&self.state_digest_blake3),
            snapshot_digest_blake3: [0_u8; 32],
            snapshot_digest_hex: String::new(),
        };
        let digest = compute_snapshot_digest(&snapshot);
        snapshot.snapshot_digest_blake3 = digest;
        snapshot.snapshot_digest_hex = hash_to_hex(&digest);
        snapshot
    }

    /// 复用缓冲区直接导出规范化 LF JSON 快照。
    pub fn export_canonical_json_into(&self, out: &mut String, pretty: bool) {
        self.export_snapshot().to_canonical_json_into(out, pretty);
    }

    /// 导出规范化 LF JSON 快照。
    #[must_use]
    pub fn export_canonical_json(&self, pretty: bool) -> String {
        self.export_snapshot().to_canonical_json(pretty)
    }

    /// 复用缓冲区直接导出规范化 LF RON 快照。
    pub fn export_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        self.export_snapshot().to_canonical_ron_into(out, pretty);
    }

    /// 导出规范化 LF RON 快照。
    #[must_use]
    pub fn export_canonical_ron(&self, pretty: bool) -> String {
        self.export_snapshot().to_canonical_ron(pretty)
    }

    /// 复用缓冲区直接导出规范化 LF JSON 投影。
    pub fn export_projection_json_into(&self, out: &mut String, pretty: bool) {
        self.export_projection().to_canonical_json_into(out, pretty);
    }

    /// 导出规范化 LF JSON 投影。
    #[must_use]
    pub fn export_projection_json(&self, pretty: bool) -> String {
        self.export_projection().to_canonical_json(pretty)
    }

    /// 复用缓冲区直接导出规范化 LF RON 投影。
    pub fn export_projection_ron_into(&self, out: &mut String, pretty: bool) {
        self.export_projection().to_canonical_ron_into(out, pretty);
    }

    /// 导出规范化 LF RON 投影。
    #[must_use]
    pub fn export_projection_ron(&self, pretty: bool) -> String {
        self.export_projection().to_canonical_ron(pretty)
    }

    fn clone_without_pie(&self) -> Self {
        Self {
            policy: self.policy.clone(),
            policy_digest_hex: self.policy_digest_hex.clone(),
            runtime_generation: self.runtime_generation,
            event_sequence: self.event_sequence,
            quarantine_sequence: self.quarantine_sequence,
            registered_packages: self.registered_packages.clone(),
            active_ledger: self.active_ledger.clone(),
            quarantined_mods: self.quarantined_mods.clone(),
            stats: self.stats,
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
            pie_snapshot: None,
        }
    }

    fn commit_shadow(&mut self, shadow: Self) {
        self.policy = shadow.policy;
        self.policy_digest_hex = shadow.policy_digest_hex;
        self.runtime_generation = shadow.runtime_generation;
        self.event_sequence = shadow.event_sequence;
        self.quarantine_sequence = shadow.quarantine_sequence;
        self.registered_packages = shadow.registered_packages;
        self.active_ledger = shadow.active_ledger;
        self.quarantined_mods = shadow.quarantined_mods;
        self.stats = shadow.stats;
        self.diagnostics = shadow.diagnostics;
        self.state_digest_blake3 = shadow.state_digest_blake3;
    }

    #[allow(clippy::type_complexity)]
    fn recompute_all_packages(
        &mut self,
        tick: u64,
        packages: Vec<ModAuditPackageInput>,
    ) -> Result<(Vec<String>, Vec<String>, Vec<String>), ModSandboxRuntimeBridgeError> {
        let mut audited = Vec::with_capacity(packages.len());
        for pkg in packages {
            let report = audit_mod_sandbox_quota(&pkg, &self.policy.quota_policy)?;
            audited.push((pkg, report));
        }
        audited.sort_by(|a, b| a.0.mod_id.cmp(&b.0.mod_id));

        self.registered_packages.clear();
        self.active_ledger = ModSandboxQuotaLedger::default();
        self.quarantined_mods.clear();

        let mut admitted_mod_ids = Vec::new();
        let mut warned_mod_ids = Vec::new();
        let mut quarantined_mod_ids = Vec::new();

        for (pkg, report) in audited {
            let mod_id = pkg.mod_id.as_str().to_owned();
            let is_delta = pkg.package_kind == ModPackageKind::DeltaPatch;
            let (decision, _, _) =
                self.apply_single_audit_result(tick, &mod_id, pkg, &report, is_delta);
            match decision {
                ModSandboxAdmissionDecision::Admitted => admitted_mod_ids.push(mod_id),
                ModSandboxAdmissionDecision::AdmittedWithWarnings => {
                    admitted_mod_ids.push(mod_id.clone());
                    warned_mod_ids.push(mod_id);
                }
                ModSandboxAdmissionDecision::Quarantined => quarantined_mod_ids.push(mod_id),
            }
        }

        Ok((admitted_mod_ids, warned_mod_ids, quarantined_mod_ids))
    }

    fn apply_single_audit_result(
        &mut self,
        tick: u64,
        mod_id: &str,
        package: ModAuditPackageInput,
        report: &ModSandboxAuditReport,
        is_delta_op: bool,
    ) -> (ModSandboxAdmissionDecision, bool, Option<String>) {
        self.stats.total_evaluations = self.stats.total_evaluations.saturating_add(1);
        self.stats.total_warning_violations = self
            .stats
            .total_warning_violations
            .saturating_add(report.warning_count);
        self.stats.total_block_violations = self
            .stats
            .total_block_violations
            .saturating_add(report.block_count);

        self.registered_packages
            .insert(mod_id.to_owned(), package.clone());

        let (base_files, base_bytes) = self.active_ledger.totals_excluding(mod_id);
        let projected_files = base_files.saturating_add(report.utilization.file_count);
        let projected_bytes = base_bytes.saturating_add(report.utilization.total_bytes);

        let files_budget_exceeded = self
            .policy
            .max_total_active_files
            .is_some_and(|limit| projected_files > limit);
        let bytes_budget_exceeded = self
            .policy
            .max_total_active_bytes
            .is_some_and(|limit| projected_bytes > limit);
        let aggregate_budget_exceeded = files_budget_exceeded || bytes_budget_exceeded;

        let decision =
            if report.verdict == ModSandboxAuditVerdict::Block || aggregate_budget_exceeded {
                ModSandboxAdmissionDecision::Quarantined
            } else if report.verdict == ModSandboxAuditVerdict::Warn {
                match self.policy.warning_admission_mode {
                    ModSandboxWarningAdmissionMode::AllowWithWarning => {
                        ModSandboxAdmissionDecision::AdmittedWithWarnings
                    }
                    ModSandboxWarningAdmissionMode::QuarantineOnWarning => {
                        ModSandboxAdmissionDecision::Quarantined
                    }
                }
            } else {
                ModSandboxAdmissionDecision::Admitted
            };

        let mut evicted_quarantine_mod_id = None;

        match decision {
            ModSandboxAdmissionDecision::Admitted
            | ModSandboxAdmissionDecision::AdmittedWithWarnings => {
                let prev_patch_count = self
                    .active_ledger
                    .entries
                    .get(mod_id)
                    .map_or(0, |rec| rec.patch_count);
                let patch_count = if is_delta_op {
                    prev_patch_count.saturating_add(1)
                } else {
                    prev_patch_count
                };

                self.quarantined_mods.remove(mod_id);
                self.active_ledger.entries.insert(
                    mod_id.to_owned(),
                    ActiveModQuotaRecord {
                        mod_id: mod_id.to_owned(),
                        package_kind: report.package_kind,
                        decision,
                        verdict: report.verdict,
                        file_count: report.utilization.file_count,
                        total_bytes: report.utilization.total_bytes,
                        largest_file_bytes: report.utilization.largest_file_bytes,
                        override_entry_count: report.utilization.override_entry_count,
                        warning_count: report.warning_count,
                        patch_count,
                        last_admitted_tick: tick,
                        report_digest_hex: report.report_digest_hex(),
                    },
                );
                self.active_ledger.recompute_totals();

                if decision == ModSandboxAdmissionDecision::Admitted {
                    self.stats.admitted_count = self.stats.admitted_count.saturating_add(1);
                    let (kind, code) = if is_delta_op {
                        (
                            ModSandboxDiagnosticEventKind::DeltaPatchApplied,
                            "MOD_SANDBOX_DELTA_PATCH_ADMITTED",
                        )
                    } else {
                        (
                            ModSandboxDiagnosticEventKind::PackageAdmitted,
                            "MOD_SANDBOX_PACKAGE_ADMITTED",
                        )
                    };
                    self.push_diagnostic(
                        tick,
                        kind,
                        Some(mod_id.to_owned()),
                        "info",
                        code,
                        format!(
                            "admitted `{mod_id}` ({}, files={}, bytes={}) under tier `{}`",
                            report.package_kind.as_str(),
                            report.utilization.file_count,
                            report.utilization.total_bytes,
                            self.policy.tier.as_str()
                        ),
                    );
                } else {
                    self.stats.admitted_with_warnings_count =
                        self.stats.admitted_with_warnings_count.saturating_add(1);
                    let (kind, code) = if is_delta_op {
                        (
                            ModSandboxDiagnosticEventKind::DeltaPatchApplied,
                            "MOD_SANDBOX_DELTA_PATCH_ADMITTED_WITH_WARNINGS",
                        )
                    } else {
                        (
                            ModSandboxDiagnosticEventKind::PackageAdmittedWithWarnings,
                            "MOD_SANDBOX_PACKAGE_ADMITTED_WITH_WARNINGS",
                        )
                    };
                    self.push_diagnostic(
                        tick,
                        kind,
                        Some(mod_id.to_owned()),
                        "warning",
                        code,
                        format!(
                            "admitted `{mod_id}` with {} warning(s) under tier `{}`",
                            report.warning_count,
                            self.policy.tier.as_str()
                        ),
                    );
                }
            }
            ModSandboxAdmissionDecision::Quarantined => {
                self.stats.quarantined_count = self.stats.quarantined_count.saturating_add(1);
                self.active_ledger.entries.remove(mod_id);
                self.active_ledger.recompute_totals();

                if !self.quarantined_mods.contains_key(mod_id)
                    && self.quarantined_mods.len() >= self.policy.max_quarantined_mods
                    && let Some(evicted_id) = self.evict_oldest_quarantined_mod(tick)
                {
                    evicted_quarantine_mod_id = Some(evicted_id);
                }

                self.quarantine_sequence = self.quarantine_sequence.saturating_add(1);
                let mut violation_kinds: BTreeSet<ModSandboxViolationKind> =
                    report.violation_counts.keys().copied().collect();
                if files_budget_exceeded {
                    violation_kinds.insert(ModSandboxViolationKind::FileCountQuotaExceeded);
                }
                if bytes_budget_exceeded {
                    violation_kinds.insert(ModSandboxViolationKind::TotalBytesQuotaExceeded);
                }
                let reason = if aggregate_budget_exceeded {
                    format!(
                        "aggregate active sandbox budget exceeded (files={projected_files}, bytes={projected_bytes})"
                    )
                } else if report.block_count > 0 {
                    format!(
                        "blocked by {} sandbox violation(s) under tier `{}`",
                        report.block_count,
                        self.policy.tier.as_str()
                    )
                } else {
                    format!(
                        "quarantined due to {} warning(s) under quarantine_on_warning policy",
                        report.warning_count
                    )
                };

                self.quarantined_mods.insert(
                    mod_id.to_owned(),
                    QuarantinedModRecord {
                        mod_id: mod_id.to_owned(),
                        package_kind: report.package_kind,
                        quarantine_sequence: self.quarantine_sequence,
                        quarantined_at_tick: tick,
                        policy_tier: self.policy.tier,
                        warning_count: report.warning_count,
                        block_count: report.block_count,
                        violation_kinds: violation_kinds.into_iter().collect(),
                        report_digest_hex: report.report_digest_hex(),
                        reason: reason.clone(),
                    },
                );

                let (kind, code) = if is_delta_op {
                    (
                        ModSandboxDiagnosticEventKind::DeltaPatchQuarantined,
                        "MOD_SANDBOX_DELTA_PATCH_QUARANTINED",
                    )
                } else {
                    (
                        ModSandboxDiagnosticEventKind::PackageQuarantined,
                        "MOD_SANDBOX_PACKAGE_QUARANTINED",
                    )
                };
                self.push_diagnostic(
                    tick,
                    kind,
                    Some(mod_id.to_owned()),
                    "error",
                    code,
                    format!("quarantined `{mod_id}`: {reason}"),
                );
            }
        }

        (
            decision,
            aggregate_budget_exceeded,
            evicted_quarantine_mod_id,
        )
    }

    fn evict_oldest_quarantined_mod(&mut self, tick: u64) -> Option<String> {
        let victim = self
            .quarantined_mods
            .values()
            .min_by(|a, b| {
                a.quarantine_sequence
                    .cmp(&b.quarantine_sequence)
                    .then_with(|| a.mod_id.cmp(&b.mod_id))
            })
            .map(|rec| rec.mod_id.clone())?;

        self.quarantined_mods.remove(&victim);
        self.stats.quarantine_eviction_count =
            self.stats.quarantine_eviction_count.saturating_add(1);
        self.push_diagnostic(
            tick,
            ModSandboxDiagnosticEventKind::QuarantineEvicted,
            Some(victim.clone()),
            "warning",
            "MOD_SANDBOX_QUARANTINE_EVICTED",
            format!(
                "evicted oldest quarantined mod `{victim}` to enforce max_quarantined_mods={}",
                self.policy.max_quarantined_mods
            ),
        );
        Some(victim)
    }

    fn push_diagnostic(
        &mut self,
        tick: u64,
        kind: ModSandboxDiagnosticEventKind,
        mod_id: Option<String>,
        severity: &str,
        code: &str,
        detail: String,
    ) {
        self.event_sequence = self.event_sequence.saturating_add(1);
        if self.policy.max_diagnostics_len == 0 {
            return;
        }
        self.diagnostics.push(ModSandboxDiagnosticEvent {
            sequence: self.event_sequence,
            tick,
            kind,
            mod_id,
            severity: severity.to_owned(),
            code: code.to_owned(),
            detail,
        });
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let overflow = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..overflow);
        }
    }

    fn refresh_state_digest(&mut self) {
        self.state_digest_blake3 = compute_runtime_state_digest(
            self.runtime_generation,
            self.event_sequence,
            self.policy.tier,
            self.policy.warning_admission_mode,
            &self.policy_digest_hex,
            self.policy.max_quarantined_mods,
            self.policy.max_diagnostics_len,
            self.policy.max_total_active_files,
            self.policy.max_total_active_bytes,
            &self.active_ledger,
            &self.quarantined_mods,
            &self.stats,
            &self.diagnostics,
        );
    }
}

impl PieParticipant for ModSandboxRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        MOD_SANDBOX_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ModSandboxPieSnapshot {
            policy: self.policy.clone(),
            policy_digest_hex: self.policy_digest_hex.clone(),
            runtime_generation: self.runtime_generation,
            event_sequence: self.event_sequence,
            quarantine_sequence: self.quarantine_sequence,
            registered_packages: self.registered_packages.clone(),
            active_ledger: self.active_ledger.clone(),
            quarantined_mods: self.quarantined_mods.clone(),
            stats: self.stats,
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
        });
    }

    fn reset_pie_state(&mut self) {
        if let Some(saved) = self.pie_snapshot.as_ref() {
            self.policy = saved.policy.clone();
            self.policy_digest_hex = saved.policy_digest_hex.clone();
            self.runtime_generation = saved.runtime_generation;
            self.event_sequence = saved.event_sequence;
            self.quarantine_sequence = saved.quarantine_sequence;
            self.registered_packages = saved.registered_packages.clone();
            self.active_ledger = saved.active_ledger.clone();
            self.quarantined_mods = saved.quarantined_mods.clone();
            self.stats = saved.stats;
            self.diagnostics = saved.diagnostics.clone();
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.policy = saved.policy;
            self.policy_digest_hex = saved.policy_digest_hex;
            self.runtime_generation = saved.runtime_generation;
            self.event_sequence = saved.event_sequence;
            self.quarantine_sequence = saved.quarantine_sequence;
            self.registered_packages = saved.registered_packages;
            self.active_ledger = saved.active_ledger;
            self.quarantined_mods = saved.quarantined_mods;
            self.stats = saved.stats;
            self.diagnostics = saved.diagnostics;
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest_blake3
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_runtime_state_digest(
    runtime_generation: u64,
    event_sequence: u64,
    policy_tier: ModSandboxPolicyTier,
    warning_admission_mode: ModSandboxWarningAdmissionMode,
    policy_digest_hex: &str,
    max_quarantined_mods: usize,
    max_diagnostics_len: usize,
    max_total_active_files: Option<u64>,
    max_total_active_bytes: Option<u64>,
    active_ledger: &ModSandboxQuotaLedger,
    quarantined_mods: &BTreeMap<String, QuarantinedModRecord>,
    stats: &ModSandboxRuntimeStats,
    diagnostics: &[ModSandboxDiagnosticEvent],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_BRIDGE_STATE_DIGEST_DOMAIN);
    hasher.write_u32(MOD_SANDBOX_BRIDGE_SCHEMA_VERSION);
    hasher.write_u64(runtime_generation);
    hasher.write_u64(event_sequence);
    hasher.write_bytes(&[policy_tier.tag()]);
    hasher.write_bytes(&[warning_admission_mode.tag()]);
    hash_len_str(&mut hasher, policy_digest_hex);
    hasher.write_u64(max_quarantined_mods as u64);
    hasher.write_u64(max_diagnostics_len as u64);
    hash_opt_u64(&mut hasher, max_total_active_files);
    hash_opt_u64(&mut hasher, max_total_active_bytes);
    hash_ledger(&mut hasher, active_ledger);
    hash_quarantined_map(&mut hasher, quarantined_mods);
    hash_stats(&mut hasher, stats);
    hash_diagnostics(&mut hasher, diagnostics);
    hasher.finalize()
}

#[allow(clippy::too_many_arguments)]
fn compute_admission_outcome_digest(
    runtime_generation: u64,
    tick: u64,
    mod_id: &str,
    package_kind: ModPackageKind,
    policy_tier: ModSandboxPolicyTier,
    decision: ModSandboxAdmissionDecision,
    report_digest_blake3: &[u8; 32],
    aggregate_budget_exceeded: bool,
    evicted_quarantine_mod_id: Option<&str>,
    state_digest_blake3: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_BRIDGE_ADMISSION_DIGEST_DOMAIN);
    hasher.write_u32(MOD_SANDBOX_BRIDGE_SCHEMA_VERSION);
    hasher.write_u64(runtime_generation);
    hasher.write_u64(tick);
    hash_len_str(&mut hasher, mod_id);
    hash_len_str(&mut hasher, package_kind.as_str());
    hasher.write_bytes(&[policy_tier.tag()]);
    hasher.write_bytes(&[decision.tag()]);
    hasher.write_bytes(report_digest_blake3);
    hasher.write_bool(aggregate_budget_exceeded);
    hash_opt_str(&mut hasher, evicted_quarantine_mod_id);
    hasher.write_bytes(state_digest_blake3);
    hasher.finalize()
}

fn compute_projection_digest(projection: &ModSandboxRuntimeProjection) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_BRIDGE_PROJECTION_DIGEST_DOMAIN);
    hasher.write_u32(projection.schema_version);
    hasher.write_u64(projection.runtime_generation);
    hasher.write_bool(projection.in_pie_session);
    hasher.write_bytes(&[projection.policy_tier.tag()]);
    hasher.write_bytes(&[projection.warning_admission_mode.tag()]);
    hash_len_str(&mut hasher, &projection.policy_digest_hex);
    hasher.write_u64(projection.active_mod_ids.len() as u64);
    for id in &projection.active_mod_ids {
        hash_len_str(&mut hasher, id);
    }
    hasher.write_u64(projection.quarantined_mod_ids.len() as u64);
    for id in &projection.quarantined_mod_ids {
        hash_len_str(&mut hasher, id);
    }
    hasher.write_u64(projection.total_active_files);
    hasher.write_u64(projection.total_active_bytes);
    hasher.write_u64(projection.total_active_warnings);
    hash_stats(&mut hasher, &projection.stats);
    hash_len_str(&mut hasher, &projection.state_digest_hex);
    hasher.finalize()
}

fn compute_snapshot_digest(snapshot: &ModSandboxRuntimeSnapshot) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
    hasher.write_u32(snapshot.schema_version);
    hasher.write_u64(snapshot.runtime_generation);
    hasher.write_u64(snapshot.event_sequence);
    hasher.write_bool(snapshot.in_pie_session);
    hasher.write_bytes(&[snapshot.policy_tier.tag()]);
    hasher.write_bytes(&[snapshot.warning_admission_mode.tag()]);
    hash_len_str(&mut hasher, &snapshot.policy_digest_hex);
    hasher.write_u64(snapshot.max_quarantined_mods as u64);
    hasher.write_u64(snapshot.max_diagnostics_len as u64);
    hash_opt_u64(&mut hasher, snapshot.max_total_active_files);
    hash_opt_u64(&mut hasher, snapshot.max_total_active_bytes);
    hash_ledger(&mut hasher, &snapshot.active_ledger);
    hash_quarantined_map(&mut hasher, &snapshot.quarantined_mods);
    hash_stats(&mut hasher, &snapshot.stats);
    hash_diagnostics(&mut hasher, &snapshot.diagnostics);
    hash_len_str(&mut hasher, &snapshot.state_digest_hex);
    hasher.finalize()
}

fn hash_ledger(hasher: &mut Blake3Hasher, ledger: &ModSandboxQuotaLedger) {
    hasher.write_u64(ledger.total_active_mods);
    hasher.write_u64(ledger.total_active_files);
    hasher.write_u64(ledger.total_active_bytes);
    hasher.write_u64(ledger.total_active_overrides);
    hasher.write_u64(ledger.total_active_warnings);
    hasher.write_u64(ledger.entries.len() as u64);
    for (key, rec) in &ledger.entries {
        hash_len_str(hasher, key);
        hash_len_str(hasher, &rec.mod_id);
        hash_len_str(hasher, rec.package_kind.as_str());
        hasher.write_bytes(&[rec.decision.tag()]);
        hash_len_str(hasher, rec.verdict.as_str());
        hasher.write_u64(rec.file_count);
        hasher.write_u64(rec.total_bytes);
        hasher.write_u64(rec.largest_file_bytes);
        hasher.write_u64(rec.override_entry_count);
        hasher.write_u64(rec.warning_count);
        hasher.write_u64(rec.patch_count);
        hasher.write_u64(rec.last_admitted_tick);
        hash_len_str(hasher, &rec.report_digest_hex);
    }
}

fn hash_quarantined_map(
    hasher: &mut Blake3Hasher,
    quarantined: &BTreeMap<String, QuarantinedModRecord>,
) {
    hasher.write_u64(quarantined.len() as u64);
    for (key, rec) in quarantined {
        hash_len_str(hasher, key);
        hash_len_str(hasher, &rec.mod_id);
        hash_len_str(hasher, rec.package_kind.as_str());
        hasher.write_u64(rec.quarantine_sequence);
        hasher.write_u64(rec.quarantined_at_tick);
        hasher.write_bytes(&[rec.policy_tier.tag()]);
        hasher.write_u64(rec.warning_count);
        hasher.write_u64(rec.block_count);
        hasher.write_u64(rec.violation_kinds.len() as u64);
        for kind in &rec.violation_kinds {
            hash_len_str(hasher, kind.as_str());
        }
        hash_len_str(hasher, &rec.report_digest_hex);
        hash_len_str(hasher, &rec.reason);
    }
}

fn hash_stats(hasher: &mut Blake3Hasher, stats: &ModSandboxRuntimeStats) {
    hasher.write_u64(stats.total_evaluations);
    hasher.write_u64(stats.admitted_count);
    hasher.write_u64(stats.admitted_with_warnings_count);
    hasher.write_u64(stats.quarantined_count);
    hasher.write_u64(stats.total_warning_violations);
    hasher.write_u64(stats.total_block_violations);
    hasher.write_u64(stats.tier_switch_count);
    hasher.write_u64(stats.hot_reload_count);
    hasher.write_u64(stats.quarantine_eviction_count);
}

fn hash_diagnostics(hasher: &mut Blake3Hasher, diagnostics: &[ModSandboxDiagnosticEvent]) {
    hasher.write_u64(diagnostics.len() as u64);
    for ev in diagnostics {
        hasher.write_u64(ev.sequence);
        hasher.write_u64(ev.tick);
        hasher.write_bytes(&[ev.kind.tag()]);
        hash_opt_str(hasher, ev.mod_id.as_deref());
        hash_len_str(hasher, &ev.severity);
        hash_len_str(hasher, &ev.code);
        hash_len_str(hasher, &ev.detail);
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

fn check_serialized_size(raw: &str) -> Result<(), ModSandboxRuntimeBridgeError> {
    if raw.len() > MAX_SANDBOX_SERIALIZED_BYTES {
        return Err(ModSandboxRuntimeBridgeError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_SANDBOX_SERIALIZED_BYTES,
        });
    }
    Ok(())
}

fn decode_lower_hex_32(value: &str) -> Result<[u8; 32], ModSandboxRuntimeBridgeError> {
    if value.len() != 64 {
        return Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("expected 64-char hex digest, got {} bytes", value.len()),
        });
    }
    let bytes = value.as_bytes();
    let mut out = [0_u8; 32];
    for idx in 0..32 {
        let hi = decode_hex_nibble(bytes[idx * 2])?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(byte: u8) -> Result<u8, ModSandboxRuntimeBridgeError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("invalid lowercase hex character `{}`", byte as char),
        }),
    }
}

fn parse_package_kind(raw: &str) -> Result<ModPackageKind, ModSandboxRuntimeBridgeError> {
    match raw {
        "FullBundle" => Ok(ModPackageKind::FullBundle),
        "DeltaPatch" => Ok(ModPackageKind::DeltaPatch),
        other => Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("unknown ModPackageKind `{other}`"),
        }),
    }
}

fn parse_audit_verdict(raw: &str) -> Result<ModSandboxAuditVerdict, ModSandboxRuntimeBridgeError> {
    match raw {
        "Pass" => Ok(ModSandboxAuditVerdict::Pass),
        "Warn" => Ok(ModSandboxAuditVerdict::Warn),
        "Block" => Ok(ModSandboxAuditVerdict::Block),
        other => Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("unknown ModSandboxAuditVerdict `{other}`"),
        }),
    }
}

fn parse_violation_kind(
    raw: &str,
) -> Result<ModSandboxViolationKind, ModSandboxRuntimeBridgeError> {
    match raw {
        "FileCountQuotaExceeded" => Ok(ModSandboxViolationKind::FileCountQuotaExceeded),
        "TotalBytesQuotaExceeded" => Ok(ModSandboxViolationKind::TotalBytesQuotaExceeded),
        "OverrideRatioQuotaExceeded" => Ok(ModSandboxViolationKind::OverrideRatioQuotaExceeded),
        "SingleFileSizeExceeded" => Ok(ModSandboxViolationKind::SingleFileSizeExceeded),
        "PathDepthExceeded" => Ok(ModSandboxViolationKind::PathDepthExceeded),
        "DisallowedExtension" => Ok(ModSandboxViolationKind::DisallowedExtension),
        "ForbiddenMountPrefix" => Ok(ModSandboxViolationKind::ForbiddenMountPrefix),
        "PathTraversalOrReserved" => Ok(ModSandboxViolationKind::PathTraversalOrReserved),
        "DuplicateCanonicalPath" => Ok(ModSandboxViolationKind::DuplicateCanonicalPath),
        "InvalidContentDigest" => Ok(ModSandboxViolationKind::InvalidContentDigest),
        "QuotaWarningThresholdReached" => Ok(ModSandboxViolationKind::QuotaWarningThresholdReached),
        other => Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("unknown ModSandboxViolationKind `{other}`"),
        }),
    }
}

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

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &ModSandboxRuntimeStats) {
    writer.write_object(|obj| {
        obj.field("total_evaluations", |w| {
            w.write_u64(stats.total_evaluations)
        });
        obj.field("admitted_count", |w| w.write_u64(stats.admitted_count));
        obj.field("admitted_with_warnings_count", |w| {
            w.write_u64(stats.admitted_with_warnings_count)
        });
        obj.field("quarantined_count", |w| {
            w.write_u64(stats.quarantined_count)
        });
        obj.field("total_warning_violations", |w| {
            w.write_u64(stats.total_warning_violations)
        });
        obj.field("total_block_violations", |w| {
            w.write_u64(stats.total_block_violations)
        });
        obj.field("tier_switch_count", |w| {
            w.write_u64(stats.tier_switch_count)
        });
        obj.field("hot_reload_count", |w| w.write_u64(stats.hot_reload_count));
        obj.field("quarantine_eviction_count", |w| {
            w.write_u64(stats.quarantine_eviction_count)
        });
    });
}

fn write_stats_ron(writer: &mut RonWriter<'_>, stats: &ModSandboxRuntimeStats) {
    writer.write_struct(|st| {
        st.field("total_evaluations", |w| {
            w.write_u64(stats.total_evaluations)
        });
        st.field("admitted_count", |w| w.write_u64(stats.admitted_count));
        st.field("admitted_with_warnings_count", |w| {
            w.write_u64(stats.admitted_with_warnings_count)
        });
        st.field("quarantined_count", |w| {
            w.write_u64(stats.quarantined_count)
        });
        st.field("total_warning_violations", |w| {
            w.write_u64(stats.total_warning_violations)
        });
        st.field("total_block_violations", |w| {
            w.write_u64(stats.total_block_violations)
        });
        st.field("tier_switch_count", |w| {
            w.write_u64(stats.tier_switch_count)
        });
        st.field("hot_reload_count", |w| w.write_u64(stats.hot_reload_count));
        st.field("quarantine_eviction_count", |w| {
            w.write_u64(stats.quarantine_eviction_count)
        });
    });
}

fn write_active_record_json(writer: &mut JsonWriter<'_>, rec: &ActiveModQuotaRecord) {
    writer.write_object(|obj| {
        obj.field("mod_id", |w| w.write_str(&rec.mod_id));
        obj.field("package_kind", |w| w.write_str(rec.package_kind.as_str()));
        obj.field("decision", |w| w.write_str(rec.decision.as_str()));
        obj.field("verdict", |w| w.write_str(rec.verdict.as_str()));
        obj.field("file_count", |w| w.write_u64(rec.file_count));
        obj.field("total_bytes", |w| w.write_u64(rec.total_bytes));
        obj.field("largest_file_bytes", |w| {
            w.write_u64(rec.largest_file_bytes)
        });
        obj.field("override_entry_count", |w| {
            w.write_u64(rec.override_entry_count)
        });
        obj.field("warning_count", |w| w.write_u64(rec.warning_count));
        obj.field("patch_count", |w| w.write_u64(rec.patch_count));
        obj.field("last_admitted_tick", |w| {
            w.write_u64(rec.last_admitted_tick)
        });
        obj.field("report_digest_hex", |w| w.write_str(&rec.report_digest_hex));
    });
}

fn write_active_record_ron(writer: &mut RonWriter<'_>, rec: &ActiveModQuotaRecord) {
    writer.write_struct(|st| {
        st.field("mod_id", |w| w.write_str(&rec.mod_id));
        st.field("package_kind", |w| w.write_str(rec.package_kind.as_str()));
        st.field("decision", |w| w.write_str(rec.decision.as_str()));
        st.field("verdict", |w| w.write_str(rec.verdict.as_str()));
        st.field("file_count", |w| w.write_u64(rec.file_count));
        st.field("total_bytes", |w| w.write_u64(rec.total_bytes));
        st.field("largest_file_bytes", |w| {
            w.write_u64(rec.largest_file_bytes)
        });
        st.field("override_entry_count", |w| {
            w.write_u64(rec.override_entry_count)
        });
        st.field("warning_count", |w| w.write_u64(rec.warning_count));
        st.field("patch_count", |w| w.write_u64(rec.patch_count));
        st.field("last_admitted_tick", |w| {
            w.write_u64(rec.last_admitted_tick)
        });
        st.field("report_digest_hex", |w| w.write_str(&rec.report_digest_hex));
    });
}

fn write_quarantined_record_json(writer: &mut JsonWriter<'_>, rec: &QuarantinedModRecord) {
    writer.write_object(|obj| {
        obj.field("mod_id", |w| w.write_str(&rec.mod_id));
        obj.field("package_kind", |w| w.write_str(rec.package_kind.as_str()));
        obj.field("quarantine_sequence", |w| {
            w.write_u64(rec.quarantine_sequence)
        });
        obj.field("quarantined_at_tick", |w| {
            w.write_u64(rec.quarantined_at_tick)
        });
        obj.field("policy_tier", |w| w.write_str(rec.policy_tier.as_str()));
        obj.field("warning_count", |w| w.write_u64(rec.warning_count));
        obj.field("block_count", |w| w.write_u64(rec.block_count));
        obj.field("violation_kinds", |w| {
            w.write_array(|arr| {
                for kind in &rec.violation_kinds {
                    arr.item(|iw| iw.write_str(kind.as_str()));
                }
            });
        });
        obj.field("report_digest_hex", |w| w.write_str(&rec.report_digest_hex));
        obj.field("reason", |w| w.write_str(&rec.reason));
    });
}

fn write_quarantined_record_ron(writer: &mut RonWriter<'_>, rec: &QuarantinedModRecord) {
    writer.write_struct(|st| {
        st.field("mod_id", |w| w.write_str(&rec.mod_id));
        st.field("package_kind", |w| w.write_str(rec.package_kind.as_str()));
        st.field("quarantine_sequence", |w| {
            w.write_u64(rec.quarantine_sequence)
        });
        st.field("quarantined_at_tick", |w| {
            w.write_u64(rec.quarantined_at_tick)
        });
        st.field("policy_tier", |w| w.write_str(rec.policy_tier.as_str()));
        st.field("warning_count", |w| w.write_u64(rec.warning_count));
        st.field("block_count", |w| w.write_u64(rec.block_count));
        st.field("violation_kinds", |w| {
            w.write_list(|list| {
                for kind in &rec.violation_kinds {
                    list.item(|iw| iw.write_str(kind.as_str()));
                }
            });
        });
        st.field("report_digest_hex", |w| w.write_str(&rec.report_digest_hex));
        st.field("reason", |w| w.write_str(&rec.reason));
    });
}

fn write_diagnostic_json(writer: &mut JsonWriter<'_>, ev: &ModSandboxDiagnosticEvent) {
    writer.write_object(|obj| {
        obj.field("sequence", |w| w.write_u64(ev.sequence));
        obj.field("tick", |w| w.write_u64(ev.tick));
        obj.field("kind", |w| w.write_str(ev.kind.as_str()));
        obj.field("mod_id", |w| w.write_opt_str(ev.mod_id.as_deref()));
        obj.field("severity", |w| w.write_str(&ev.severity));
        obj.field("code", |w| w.write_str(&ev.code));
        obj.field("detail", |w| w.write_str(&ev.detail));
    });
}

fn write_diagnostic_ron(writer: &mut RonWriter<'_>, ev: &ModSandboxDiagnosticEvent) {
    writer.write_struct(|st| {
        st.field("sequence", |w| w.write_u64(ev.sequence));
        st.field("tick", |w| w.write_u64(ev.tick));
        st.field("kind", |w| w.write_str(ev.kind.as_str()));
        st.field("mod_id", |w| w.write_opt_str(ev.mod_id.as_deref()));
        st.field("severity", |w| w.write_str(&ev.severity));
        st.field("code", |w| w.write_str(&ev.code));
        st.field("detail", |w| w.write_str(&ev.detail));
    });
}

fn write_admission_outcome_json(writer: &mut JsonWriter<'_>, outcome: &ModSandboxAdmissionOutcome) {
    let report_hex = outcome.audit_report.report_digest_hex();
    let state_hex = outcome.state_digest_hex();
    let outcome_hex = outcome.outcome_digest_hex();
    writer.write_object(|obj| {
        obj.field("schema_version", |w| {
            w.write_u64(u64::from(outcome.schema_version))
        });
        obj.field("runtime_generation", |w| {
            w.write_u64(outcome.runtime_generation)
        });
        obj.field("tick", |w| w.write_u64(outcome.tick));
        obj.field("mod_id", |w| w.write_str(&outcome.mod_id));
        obj.field("package_kind", |w| {
            w.write_str(outcome.package_kind.as_str())
        });
        obj.field("policy_tier", |w| w.write_str(outcome.policy_tier.as_str()));
        obj.field("decision", |w| w.write_str(outcome.decision.as_str()));
        obj.field("verdict", |w| {
            w.write_str(outcome.audit_report.verdict.as_str())
        });
        obj.field("warning_count", |w| {
            w.write_u64(outcome.audit_report.warning_count)
        });
        obj.field("block_count", |w| {
            w.write_u64(outcome.audit_report.block_count)
        });
        obj.field("aggregate_budget_exceeded", |w| {
            w.write_bool(outcome.aggregate_budget_exceeded)
        });
        obj.field("evicted_quarantine_mod_id", |w| {
            w.write_opt_str(outcome.evicted_quarantine_mod_id.as_deref())
        });
        obj.field("report_digest_hex", |w| w.write_str(&report_hex));
        obj.field("state_digest_hex", |w| w.write_str(&state_hex));
        obj.field("outcome_digest_hex", |w| w.write_str(&outcome_hex));
    });
}

fn write_admission_outcome_ron(writer: &mut RonWriter<'_>, outcome: &ModSandboxAdmissionOutcome) {
    let report_hex = outcome.audit_report.report_digest_hex();
    let state_hex = outcome.state_digest_hex();
    let outcome_hex = outcome.outcome_digest_hex();
    writer.write_struct(|st| {
        st.field("schema_version", |w| {
            w.write_u64(u64::from(outcome.schema_version))
        });
        st.field("runtime_generation", |w| {
            w.write_u64(outcome.runtime_generation)
        });
        st.field("tick", |w| w.write_u64(outcome.tick));
        st.field("mod_id", |w| w.write_str(&outcome.mod_id));
        st.field("package_kind", |w| {
            w.write_str(outcome.package_kind.as_str())
        });
        st.field("policy_tier", |w| w.write_str(outcome.policy_tier.as_str()));
        st.field("decision", |w| w.write_str(outcome.decision.as_str()));
        st.field("verdict", |w| {
            w.write_str(outcome.audit_report.verdict.as_str())
        });
        st.field("warning_count", |w| {
            w.write_u64(outcome.audit_report.warning_count)
        });
        st.field("block_count", |w| {
            w.write_u64(outcome.audit_report.block_count)
        });
        st.field("aggregate_budget_exceeded", |w| {
            w.write_bool(outcome.aggregate_budget_exceeded)
        });
        st.field("evicted_quarantine_mod_id", |w| {
            w.write_opt_str(outcome.evicted_quarantine_mod_id.as_deref())
        });
        st.field("report_digest_hex", |w| w.write_str(&report_hex));
        st.field("state_digest_hex", |w| w.write_str(&state_hex));
        st.field("outcome_digest_hex", |w| w.write_str(&outcome_hex));
    });
}

fn write_projection_json(writer: &mut JsonWriter<'_>, proj: &ModSandboxRuntimeProjection) {
    writer.write_object(|obj| {
        obj.field("schema_version", |w| {
            w.write_u64(u64::from(proj.schema_version))
        });
        obj.field("runtime_generation", |w| {
            w.write_u64(proj.runtime_generation)
        });
        obj.field("in_pie_session", |w| w.write_bool(proj.in_pie_session));
        obj.field("policy_tier", |w| w.write_str(proj.policy_tier.as_str()));
        obj.field("warning_admission_mode", |w| {
            w.write_str(proj.warning_admission_mode.as_str())
        });
        obj.field("policy_digest_hex", |w| {
            w.write_str(&proj.policy_digest_hex)
        });
        obj.field("active_mod_ids", |w| {
            w.write_array(|arr| {
                for id in &proj.active_mod_ids {
                    arr.item(|iw| iw.write_str(id));
                }
            });
        });
        obj.field("quarantined_mod_ids", |w| {
            w.write_array(|arr| {
                for id in &proj.quarantined_mod_ids {
                    arr.item(|iw| iw.write_str(id));
                }
            });
        });
        obj.field("total_active_files", |w| {
            w.write_u64(proj.total_active_files)
        });
        obj.field("total_active_bytes", |w| {
            w.write_u64(proj.total_active_bytes)
        });
        obj.field("total_active_warnings", |w| {
            w.write_u64(proj.total_active_warnings)
        });
        obj.field("stats", |w| write_stats_json(w, &proj.stats));
        obj.field("state_digest_hex", |w| w.write_str(&proj.state_digest_hex));
        obj.field("projection_digest_hex", |w| {
            w.write_str(&proj.projection_digest_hex)
        });
    });
}

fn write_projection_ron(writer: &mut RonWriter<'_>, proj: &ModSandboxRuntimeProjection) {
    writer.write_struct(|st| {
        st.field("schema_version", |w| {
            w.write_u64(u64::from(proj.schema_version))
        });
        st.field("runtime_generation", |w| {
            w.write_u64(proj.runtime_generation)
        });
        st.field("in_pie_session", |w| w.write_bool(proj.in_pie_session));
        st.field("policy_tier", |w| w.write_str(proj.policy_tier.as_str()));
        st.field("warning_admission_mode", |w| {
            w.write_str(proj.warning_admission_mode.as_str())
        });
        st.field("policy_digest_hex", |w| {
            w.write_str(&proj.policy_digest_hex)
        });
        st.field("active_mod_ids", |w| {
            w.write_list(|list| {
                for id in &proj.active_mod_ids {
                    list.item(|iw| iw.write_str(id));
                }
            });
        });
        st.field("quarantined_mod_ids", |w| {
            w.write_list(|list| {
                for id in &proj.quarantined_mod_ids {
                    list.item(|iw| iw.write_str(id));
                }
            });
        });
        st.field("total_active_files", |w| {
            w.write_u64(proj.total_active_files)
        });
        st.field("total_active_bytes", |w| {
            w.write_u64(proj.total_active_bytes)
        });
        st.field("total_active_warnings", |w| {
            w.write_u64(proj.total_active_warnings)
        });
        st.field("stats", |w| write_stats_ron(w, &proj.stats));
        st.field("state_digest_hex", |w| w.write_str(&proj.state_digest_hex));
        st.field("projection_digest_hex", |w| {
            w.write_str(&proj.projection_digest_hex)
        });
    });
}

fn write_snapshot_json(writer: &mut JsonWriter<'_>, snap: &ModSandboxRuntimeSnapshot) {
    writer.write_object(|obj| {
        obj.field("schema_version", |w| {
            w.write_u64(u64::from(snap.schema_version))
        });
        obj.field("runtime_generation", |w| {
            w.write_u64(snap.runtime_generation)
        });
        obj.field("event_sequence", |w| w.write_u64(snap.event_sequence));
        obj.field("in_pie_session", |w| w.write_bool(snap.in_pie_session));
        obj.field("policy_tier", |w| w.write_str(snap.policy_tier.as_str()));
        obj.field("warning_admission_mode", |w| {
            w.write_str(snap.warning_admission_mode.as_str())
        });
        obj.field("policy_digest_hex", |w| {
            w.write_str(&snap.policy_digest_hex)
        });
        obj.field("max_quarantined_mods", |w| {
            w.write_u64(snap.max_quarantined_mods as u64)
        });
        obj.field("max_diagnostics_len", |w| {
            w.write_u64(snap.max_diagnostics_len as u64)
        });
        obj.field("max_total_active_files", |w| {
            w.write_opt_u64(snap.max_total_active_files)
        });
        obj.field("max_total_active_bytes", |w| {
            w.write_opt_u64(snap.max_total_active_bytes)
        });
        obj.field("active_ledger", |w| {
            w.write_object(|lo| {
                lo.field("total_active_mods", |lw| {
                    lw.write_u64(snap.active_ledger.total_active_mods)
                });
                lo.field("total_active_files", |lw| {
                    lw.write_u64(snap.active_ledger.total_active_files)
                });
                lo.field("total_active_bytes", |lw| {
                    lw.write_u64(snap.active_ledger.total_active_bytes)
                });
                lo.field("total_active_overrides", |lw| {
                    lw.write_u64(snap.active_ledger.total_active_overrides)
                });
                lo.field("total_active_warnings", |lw| {
                    lw.write_u64(snap.active_ledger.total_active_warnings)
                });
                lo.field("entries", |lw| {
                    lw.write_object(|mo| {
                        for (k, rec) in &snap.active_ledger.entries {
                            mo.field(k, |rw| write_active_record_json(rw, rec));
                        }
                    });
                });
            });
        });
        obj.field("quarantined_mods", |w| {
            w.write_object(|mo| {
                for (k, rec) in &snap.quarantined_mods {
                    mo.field(k, |rw| write_quarantined_record_json(rw, rec));
                }
            });
        });
        obj.field("stats", |w| write_stats_json(w, &snap.stats));
        obj.field("diagnostics", |w| {
            w.write_array(|arr| {
                for ev in &snap.diagnostics {
                    arr.item(|ew| write_diagnostic_json(ew, ev));
                }
            });
        });
        obj.field("state_digest_hex", |w| w.write_str(&snap.state_digest_hex));
        obj.field("snapshot_digest_hex", |w| {
            w.write_str(&snap.snapshot_digest_hex)
        });
    });
}

fn write_snapshot_ron(writer: &mut RonWriter<'_>, snap: &ModSandboxRuntimeSnapshot) {
    writer.write_struct(|st| {
        st.field("schema_version", |w| {
            w.write_u64(u64::from(snap.schema_version))
        });
        st.field("runtime_generation", |w| {
            w.write_u64(snap.runtime_generation)
        });
        st.field("event_sequence", |w| w.write_u64(snap.event_sequence));
        st.field("in_pie_session", |w| w.write_bool(snap.in_pie_session));
        st.field("policy_tier", |w| w.write_str(snap.policy_tier.as_str()));
        st.field("warning_admission_mode", |w| {
            w.write_str(snap.warning_admission_mode.as_str())
        });
        st.field("policy_digest_hex", |w| {
            w.write_str(&snap.policy_digest_hex)
        });
        st.field("max_quarantined_mods", |w| {
            w.write_u64(snap.max_quarantined_mods as u64)
        });
        st.field("max_diagnostics_len", |w| {
            w.write_u64(snap.max_diagnostics_len as u64)
        });
        st.field("max_total_active_files", |w| {
            w.write_opt_u64(snap.max_total_active_files)
        });
        st.field("max_total_active_bytes", |w| {
            w.write_opt_u64(snap.max_total_active_bytes)
        });
        st.field("active_ledger", |w| {
            w.write_struct(|lo| {
                lo.field("total_active_mods", |lw| {
                    lw.write_u64(snap.active_ledger.total_active_mods)
                });
                lo.field("total_active_files", |lw| {
                    lw.write_u64(snap.active_ledger.total_active_files)
                });
                lo.field("total_active_bytes", |lw| {
                    lw.write_u64(snap.active_ledger.total_active_bytes)
                });
                lo.field("total_active_overrides", |lw| {
                    lw.write_u64(snap.active_ledger.total_active_overrides)
                });
                lo.field("total_active_warnings", |lw| {
                    lw.write_u64(snap.active_ledger.total_active_warnings)
                });
                lo.field("entries", |lw| {
                    lw.write_map(|mo| {
                        for (k, rec) in &snap.active_ledger.entries {
                            mo.entry(k, |rw| write_active_record_ron(rw, rec));
                        }
                    });
                });
            });
        });
        st.field("quarantined_mods", |w| {
            w.write_map(|mo| {
                for (k, rec) in &snap.quarantined_mods {
                    mo.entry(k, |rw| write_quarantined_record_ron(rw, rec));
                }
            });
        });
        st.field("stats", |w| write_stats_ron(w, &snap.stats));
        st.field("diagnostics", |w| {
            w.write_list(|list| {
                for ev in &snap.diagnostics {
                    list.item(|ew| write_diagnostic_ron(ew, ev));
                }
            });
        });
        st.field("state_digest_hex", |w| w.write_str(&snap.state_digest_hex));
        st.field("snapshot_digest_hex", |w| {
            w.write_str(&snap.snapshot_digest_hex)
        });
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedValue {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<ParsedValue>),
    Map(BTreeMap<String, ParsedValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<ParsedValue, ModSandboxRuntimeBridgeError> {
        self.skip_ws();
        let byte = self
            .peek()
            .ok_or_else(|| ModSandboxRuntimeBridgeError::Deserialize {
                message: String::from("unexpected end of JSON input"),
            })?;
        match byte {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(ParsedValue::String),
            b't' => self.expect_literal(b"true", ParsedValue::Bool(true)),
            b'f' => self.expect_literal(b"false", ParsedValue::Bool(false)),
            b'n' => self.expect_literal(b"null", ParsedValue::Null),
            b'0'..=b'9' => self.parse_u64().map(ParsedValue::U64),
            other => Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!(
                    "unexpected JSON token `{}` at byte {}",
                    other as char, self.pos
                ),
            }),
        }
    }

    fn expect_literal(
        &mut self,
        literal: &[u8],
        value: ParsedValue,
    ) -> Result<ParsedValue, ModSandboxRuntimeBridgeError> {
        if self.bytes.get(self.pos..self.pos + literal.len()) == Some(literal) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("invalid JSON literal at byte {}", self.pos),
            })
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ModSandboxRuntimeBridgeError> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
            ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("invalid UTF-8 integer: {err}"),
            }
        })?;
        if slice.len() > 1 && slice.starts_with('0') {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("leading zeros are not allowed in JSON integer `{slice}`"),
            });
        }
        slice
            .parse::<u64>()
            .map_err(|err| ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("invalid u64 `{slice}`: {err}"),
            })
    }

    fn parse_string(&mut self) -> Result<String, ModSandboxRuntimeBridgeError> {
        if self.peek() != Some(b'"') {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("expected `\"` at byte {}", self.pos),
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc =
                        self.peek()
                            .ok_or_else(|| ModSandboxRuntimeBridgeError::Deserialize {
                                message: String::from("unterminated JSON escape"),
                            })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self.bytes.get(self.pos..self.pos + 4).ok_or_else(|| {
                                ModSandboxRuntimeBridgeError::Deserialize {
                                    message: String::from("truncated \\u escape"),
                                }
                            })?;
                            let hex_str = std::str::from_utf8(hex).map_err(|_| {
                                ModSandboxRuntimeBridgeError::Deserialize {
                                    message: String::from("invalid \\u escape"),
                                }
                            })?;
                            let code = u32::from_str_radix(hex_str, 16).map_err(|_| {
                                ModSandboxRuntimeBridgeError::Deserialize {
                                    message: format!("invalid \\u escape `{hex_str}`"),
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                ModSandboxRuntimeBridgeError::Deserialize {
                                    message: format!("invalid Unicode scalar U+{code:04X}"),
                                }
                            })?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        other => {
                            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                                message: format!("unsupported JSON escape `\\{}`", other as char),
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(ModSandboxRuntimeBridgeError::Deserialize {
                        message: format!(
                            "unescaped control character in JSON string at byte {}",
                            self.pos
                        ),
                    });
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|err| {
                        ModSandboxRuntimeBridgeError::Deserialize {
                            message: format!("invalid UTF-8 in JSON string: {err}"),
                        }
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        ModSandboxRuntimeBridgeError::Deserialize {
                            message: String::from("unexpected end of JSON string"),
                        }
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: String::from("unterminated JSON string"),
        })
    }

    fn parse_array(&mut self) -> Result<ParsedValue, ModSandboxRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: String::from("JSON nesting depth exceeded"),
            });
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedValue::Array(items));
                }
                _ => {
                    return Err(ModSandboxRuntimeBridgeError::Deserialize {
                        message: format!("expected `,` or `]` at byte {}", self.pos),
                    });
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<ParsedValue, ModSandboxRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: String::from("JSON nesting depth exceeded"),
            });
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ModSandboxRuntimeBridgeError::Deserialize {
                    message: format!("expected `:` at byte {}", self.pos),
                });
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModSandboxRuntimeBridgeError::Deserialize {
                    message: format!("duplicate JSON object key `{key}`"),
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedValue::Map(map));
                }
                _ => {
                    return Err(ModSandboxRuntimeBridgeError::Deserialize {
                        message: format!("expected `,` or `}}` at byte {}", self.pos),
                    });
                }
            }
        }
    }
}

fn parse_json_str(raw: &str) -> Result<ParsedValue, ModSandboxRuntimeBridgeError> {
    let mut parser = JsonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("trailing JSON content at byte {}", parser.pos),
        });
    }
    Ok(value)
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<ParsedValue, ModSandboxRuntimeBridgeError> {
        self.skip_ws();
        let byte = self
            .peek()
            .ok_or_else(|| ModSandboxRuntimeBridgeError::Deserialize {
                message: String::from("unexpected end of RON input"),
            })?;
        match byte {
            b'(' => self.parse_struct(),
            b'{' => self.parse_map(),
            b'[' => self.parse_list(),
            b'"' => self.parse_string().map(ParsedValue::String),
            b'0'..=b'9' => self.parse_u64().map(ParsedValue::U64),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.parse_ident_or_option(),
            other => Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!(
                    "unexpected RON token `{}` at byte {}",
                    other as char, self.pos
                ),
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<&'a str, ModSandboxRuntimeBridgeError> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
            ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("invalid UTF-8 RON identifier: {err}"),
            }
        })
    }

    fn parse_ident_or_option(&mut self) -> Result<ParsedValue, ModSandboxRuntimeBridgeError> {
        let ident = self.parse_ident()?;
        match ident {
            "true" => Ok(ParsedValue::Bool(true)),
            "false" => Ok(ParsedValue::Bool(false)),
            "None" => Ok(ParsedValue::Null),
            "Some" => {
                self.skip_ws();
                if self.peek() != Some(b'(') {
                    return Err(ModSandboxRuntimeBridgeError::Deserialize {
                        message: format!("expected `(` after `Some` at byte {}", self.pos),
                    });
                }
                self.pos += 1;
                let inner = self.parse_value()?;
                self.skip_ws();
                if self.peek() != Some(b')') {
                    return Err(ModSandboxRuntimeBridgeError::Deserialize {
                        message: format!("expected `)` closing `Some(...)` at byte {}", self.pos),
                    });
                }
                self.pos += 1;
                Ok(inner)
            }
            other => Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("unexpected RON identifier `{other}`"),
            }),
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ModSandboxRuntimeBridgeError> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
            ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("invalid UTF-8 RON integer: {err}"),
            }
        })?;
        slice
            .parse::<u64>()
            .map_err(|err| ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("invalid RON u64 `{slice}`: {err}"),
            })
    }

    fn parse_string(&mut self) -> Result<String, ModSandboxRuntimeBridgeError> {
        if self.peek() != Some(b'"') {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("expected `\"` at byte {}", self.pos),
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc =
                        self.peek()
                            .ok_or_else(|| ModSandboxRuntimeBridgeError::Deserialize {
                                message: String::from("unterminated RON escape"),
                            })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.peek() != Some(b'{') {
                                return Err(ModSandboxRuntimeBridgeError::Deserialize {
                                    message: String::from("expected `{` in RON \\u{...} escape"),
                                });
                            }
                            self.pos += 1;
                            let hex_start = self.pos;
                            while let Some(&hb) = self.bytes.get(self.pos) {
                                if hb == b'}' {
                                    break;
                                }
                                self.pos += 1;
                            }
                            if self.peek() != Some(b'}') {
                                return Err(ModSandboxRuntimeBridgeError::Deserialize {
                                    message: String::from("unterminated RON \\u{...} escape"),
                                });
                            }
                            let hex_str = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                                .map_err(|_| ModSandboxRuntimeBridgeError::Deserialize {
                                    message: String::from("invalid RON \\u escape"),
                                })?;
                            let code = u32::from_str_radix(hex_str, 16).map_err(|_| {
                                ModSandboxRuntimeBridgeError::Deserialize {
                                    message: format!("invalid RON \\u escape `{hex_str}`"),
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                ModSandboxRuntimeBridgeError::Deserialize {
                                    message: format!("invalid Unicode scalar U+{code:04X}"),
                                }
                            })?;
                            out.push(ch);
                            self.pos += 1;
                        }
                        other => {
                            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                                message: format!("unsupported RON escape `\\{}`", other as char),
                            });
                        }
                    }
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|err| {
                        ModSandboxRuntimeBridgeError::Deserialize {
                            message: format!("invalid UTF-8 in RON string: {err}"),
                        }
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        ModSandboxRuntimeBridgeError::Deserialize {
                            message: String::from("unexpected end of RON string"),
                        }
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: String::from("unterminated RON string"),
        })
    }

    fn parse_list(&mut self) -> Result<ParsedValue, ModSandboxRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: String::from("RON nesting depth exceeded"),
            });
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(ParsedValue::Array(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedValue::Array(items));
                }
                _ => {
                    return Err(ModSandboxRuntimeBridgeError::Deserialize {
                        message: format!("expected `,` or `]` at byte {}", self.pos),
                    });
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<ParsedValue, ModSandboxRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: String::from("RON nesting depth exceeded"),
            });
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b')') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_ident()?.to_owned();
            if key.is_empty() {
                return Err(ModSandboxRuntimeBridgeError::Deserialize {
                    message: format!("expected RON field name at byte {}", self.pos),
                });
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ModSandboxRuntimeBridgeError::Deserialize {
                    message: format!("expected `:` at byte {}", self.pos),
                });
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModSandboxRuntimeBridgeError::Deserialize {
                    message: format!("duplicate RON struct field `{key}`"),
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b')') {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(ParsedValue::Map(map));
                    }
                }
                Some(b')') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedValue::Map(map));
                }
                _ => {
                    return Err(ModSandboxRuntimeBridgeError::Deserialize {
                        message: format!("expected `,` or `)` at byte {}", self.pos),
                    });
                }
            }
        }
    }

    fn parse_map(&mut self) -> Result<ParsedValue, ModSandboxRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: String::from("RON nesting depth exceeded"),
            });
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ModSandboxRuntimeBridgeError::Deserialize {
                    message: format!("expected `:` at byte {}", self.pos),
                });
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModSandboxRuntimeBridgeError::Deserialize {
                    message: format!("duplicate RON map key `{key}`"),
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(ParsedValue::Map(map));
                    }
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ParsedValue::Map(map));
                }
                _ => {
                    return Err(ModSandboxRuntimeBridgeError::Deserialize {
                        message: format!("expected `,` or `}}` at byte {}", self.pos),
                    });
                }
            }
        }
    }
}

fn parse_ron_str(raw: &str) -> Result<ParsedValue, ModSandboxRuntimeBridgeError> {
    let mut parser = RonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("trailing RON content at byte {}", parser.pos),
        });
    }
    Ok(value)
}

fn expect_map<'a>(
    value: &'a ParsedValue,
    context: &str,
) -> Result<&'a BTreeMap<String, ParsedValue>, ModSandboxRuntimeBridgeError> {
    match value {
        ParsedValue::Map(map) => Ok(map),
        _ => Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("expected object/struct for {context}"),
        }),
    }
}

fn expect_exact_keys(
    map: &BTreeMap<String, ParsedValue>,
    expected: &[&str],
    context: &str,
) -> Result<(), ModSandboxRuntimeBridgeError> {
    for key in map.keys() {
        if !expected.contains(&key.as_str()) {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("unknown field `{key}` in {context}"),
            });
        }
    }
    for key in expected {
        if !map.contains_key(*key) {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("missing field `{key}` in {context}"),
            });
        }
    }
    Ok(())
}

fn expect_u64(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<u64, ModSandboxRuntimeBridgeError> {
    match map.get(key) {
        Some(ParsedValue::U64(num)) => Ok(*num),
        _ => Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("expected u64 for field `{key}`"),
        }),
    }
}

fn expect_opt_u64(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<Option<u64>, ModSandboxRuntimeBridgeError> {
    match map.get(key) {
        Some(ParsedValue::U64(num)) => Ok(Some(*num)),
        Some(ParsedValue::Null) => Ok(None),
        _ => Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("expected optional u64 for field `{key}`"),
        }),
    }
}

fn expect_u32(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<u32, ModSandboxRuntimeBridgeError> {
    let val = expect_u64(map, key)?;
    u32::try_from(val).map_err(|_| ModSandboxRuntimeBridgeError::Deserialize {
        message: format!("u32 overflow for field `{key}`: {val}"),
    })
}

fn expect_usize(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<usize, ModSandboxRuntimeBridgeError> {
    let val = expect_u64(map, key)?;
    usize::try_from(val).map_err(|_| ModSandboxRuntimeBridgeError::Deserialize {
        message: format!("usize overflow for field `{key}`: {val}"),
    })
}

fn expect_bool(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<bool, ModSandboxRuntimeBridgeError> {
    match map.get(key) {
        Some(ParsedValue::Bool(flag)) => Ok(*flag),
        _ => Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("expected bool for field `{key}`"),
        }),
    }
}

fn expect_str<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<&'a str, ModSandboxRuntimeBridgeError> {
    match map.get(key) {
        Some(ParsedValue::String(text)) => Ok(text.as_str()),
        _ => Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("expected string for field `{key}`"),
        }),
    }
}

fn expect_opt_str(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<Option<String>, ModSandboxRuntimeBridgeError> {
    match map.get(key) {
        Some(ParsedValue::String(text)) => Ok(Some(text.clone())),
        Some(ParsedValue::Null) => Ok(None),
        _ => Err(ModSandboxRuntimeBridgeError::Deserialize {
            message: format!("expected optional string for field `{key}`"),
        }),
    }
}

fn expect_str_vec(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<Vec<String>, ModSandboxRuntimeBridgeError> {
    let items = match map.get(key) {
        Some(ParsedValue::Array(items)) => items,
        _ => {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("expected string array for field `{key}`"),
            });
        }
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            ParsedValue::String(s) => out.push(s.clone()),
            _ => {
                return Err(ModSandboxRuntimeBridgeError::Deserialize {
                    message: format!("expected string element in `{key}`"),
                });
            }
        }
    }
    Ok(out)
}

fn decode_stats(
    value: &ParsedValue,
) -> Result<ModSandboxRuntimeStats, ModSandboxRuntimeBridgeError> {
    let obj = expect_map(value, "ModSandboxRuntimeStats")?;
    expect_exact_keys(
        obj,
        &[
            "total_evaluations",
            "admitted_count",
            "admitted_with_warnings_count",
            "quarantined_count",
            "total_warning_violations",
            "total_block_violations",
            "tier_switch_count",
            "hot_reload_count",
            "quarantine_eviction_count",
        ],
        "ModSandboxRuntimeStats",
    )?;
    Ok(ModSandboxRuntimeStats {
        total_evaluations: expect_u64(obj, "total_evaluations")?,
        admitted_count: expect_u64(obj, "admitted_count")?,
        admitted_with_warnings_count: expect_u64(obj, "admitted_with_warnings_count")?,
        quarantined_count: expect_u64(obj, "quarantined_count")?,
        total_warning_violations: expect_u64(obj, "total_warning_violations")?,
        total_block_violations: expect_u64(obj, "total_block_violations")?,
        tier_switch_count: expect_u64(obj, "tier_switch_count")?,
        hot_reload_count: expect_u64(obj, "hot_reload_count")?,
        quarantine_eviction_count: expect_u64(obj, "quarantine_eviction_count")?,
    })
}

fn decode_active_record(
    value: &ParsedValue,
) -> Result<ActiveModQuotaRecord, ModSandboxRuntimeBridgeError> {
    let obj = expect_map(value, "ActiveModQuotaRecord")?;
    expect_exact_keys(
        obj,
        &[
            "mod_id",
            "package_kind",
            "decision",
            "verdict",
            "file_count",
            "total_bytes",
            "largest_file_bytes",
            "override_entry_count",
            "warning_count",
            "patch_count",
            "last_admitted_tick",
            "report_digest_hex",
        ],
        "ActiveModQuotaRecord",
    )?;
    Ok(ActiveModQuotaRecord {
        mod_id: expect_str(obj, "mod_id")?.to_owned(),
        package_kind: parse_package_kind(expect_str(obj, "package_kind")?)?,
        decision: ModSandboxAdmissionDecision::parse_str(expect_str(obj, "decision")?)?,
        verdict: parse_audit_verdict(expect_str(obj, "verdict")?)?,
        file_count: expect_u64(obj, "file_count")?,
        total_bytes: expect_u64(obj, "total_bytes")?,
        largest_file_bytes: expect_u64(obj, "largest_file_bytes")?,
        override_entry_count: expect_u64(obj, "override_entry_count")?,
        warning_count: expect_u64(obj, "warning_count")?,
        patch_count: expect_u64(obj, "patch_count")?,
        last_admitted_tick: expect_u64(obj, "last_admitted_tick")?,
        report_digest_hex: expect_str(obj, "report_digest_hex")?.to_owned(),
    })
}

fn decode_quarantined_record(
    value: &ParsedValue,
) -> Result<QuarantinedModRecord, ModSandboxRuntimeBridgeError> {
    let obj = expect_map(value, "QuarantinedModRecord")?;
    expect_exact_keys(
        obj,
        &[
            "mod_id",
            "package_kind",
            "quarantine_sequence",
            "quarantined_at_tick",
            "policy_tier",
            "warning_count",
            "block_count",
            "violation_kinds",
            "report_digest_hex",
            "reason",
        ],
        "QuarantinedModRecord",
    )?;
    let kind_strs = expect_str_vec(obj, "violation_kinds")?;
    let mut violation_kinds = Vec::with_capacity(kind_strs.len());
    for raw_kind in &kind_strs {
        violation_kinds.push(parse_violation_kind(raw_kind)?);
    }
    Ok(QuarantinedModRecord {
        mod_id: expect_str(obj, "mod_id")?.to_owned(),
        package_kind: parse_package_kind(expect_str(obj, "package_kind")?)?,
        quarantine_sequence: expect_u64(obj, "quarantine_sequence")?,
        quarantined_at_tick: expect_u64(obj, "quarantined_at_tick")?,
        policy_tier: ModSandboxPolicyTier::parse_str(expect_str(obj, "policy_tier")?)?,
        warning_count: expect_u64(obj, "warning_count")?,
        block_count: expect_u64(obj, "block_count")?,
        violation_kinds,
        report_digest_hex: expect_str(obj, "report_digest_hex")?.to_owned(),
        reason: expect_str(obj, "reason")?.to_owned(),
    })
}

fn decode_diagnostic(
    value: &ParsedValue,
) -> Result<ModSandboxDiagnosticEvent, ModSandboxRuntimeBridgeError> {
    let obj = expect_map(value, "ModSandboxDiagnosticEvent")?;
    expect_exact_keys(
        obj,
        &[
            "sequence", "tick", "kind", "mod_id", "severity", "code", "detail",
        ],
        "ModSandboxDiagnosticEvent",
    )?;
    Ok(ModSandboxDiagnosticEvent {
        sequence: expect_u64(obj, "sequence")?,
        tick: expect_u64(obj, "tick")?,
        kind: ModSandboxDiagnosticEventKind::parse_str(expect_str(obj, "kind")?)?,
        mod_id: expect_opt_str(obj, "mod_id")?,
        severity: expect_str(obj, "severity")?.to_owned(),
        code: expect_str(obj, "code")?.to_owned(),
        detail: expect_str(obj, "detail")?.to_owned(),
    })
}

fn decode_projection_value(
    value: &ParsedValue,
) -> Result<ModSandboxRuntimeProjection, ModSandboxRuntimeBridgeError> {
    let obj = expect_map(value, "ModSandboxRuntimeProjection")?;
    expect_exact_keys(
        obj,
        &[
            "schema_version",
            "runtime_generation",
            "in_pie_session",
            "policy_tier",
            "warning_admission_mode",
            "policy_digest_hex",
            "active_mod_ids",
            "quarantined_mod_ids",
            "total_active_files",
            "total_active_bytes",
            "total_active_warnings",
            "stats",
            "state_digest_hex",
            "projection_digest_hex",
        ],
        "ModSandboxRuntimeProjection",
    )?;
    let stats_val = obj
        .get("stats")
        .ok_or_else(|| ModSandboxRuntimeBridgeError::Deserialize {
            message: String::from("missing `stats`"),
        })?;
    let projection_digest_hex = expect_str(obj, "projection_digest_hex")?.to_owned();
    let projection_digest_blake3 = decode_lower_hex_32(&projection_digest_hex)?;

    Ok(ModSandboxRuntimeProjection {
        schema_version: expect_u32(obj, "schema_version")?,
        runtime_generation: expect_u64(obj, "runtime_generation")?,
        in_pie_session: expect_bool(obj, "in_pie_session")?,
        policy_tier: ModSandboxPolicyTier::parse_str(expect_str(obj, "policy_tier")?)?,
        warning_admission_mode: ModSandboxWarningAdmissionMode::parse_str(expect_str(
            obj,
            "warning_admission_mode",
        )?)?,
        policy_digest_hex: expect_str(obj, "policy_digest_hex")?.to_owned(),
        active_mod_ids: expect_str_vec(obj, "active_mod_ids")?,
        quarantined_mod_ids: expect_str_vec(obj, "quarantined_mod_ids")?,
        total_active_files: expect_u64(obj, "total_active_files")?,
        total_active_bytes: expect_u64(obj, "total_active_bytes")?,
        total_active_warnings: expect_u64(obj, "total_active_warnings")?,
        stats: decode_stats(stats_val)?,
        state_digest_hex: expect_str(obj, "state_digest_hex")?.to_owned(),
        projection_digest_blake3,
        projection_digest_hex,
    })
}

fn decode_projection_json(
    value: &ParsedValue,
) -> Result<ModSandboxRuntimeProjection, ModSandboxRuntimeBridgeError> {
    decode_projection_value(value)
}

fn decode_projection_ron(
    value: &ParsedValue,
) -> Result<ModSandboxRuntimeProjection, ModSandboxRuntimeBridgeError> {
    decode_projection_value(value)
}

fn decode_snapshot_value(
    value: &ParsedValue,
) -> Result<ModSandboxRuntimeSnapshot, ModSandboxRuntimeBridgeError> {
    let obj = expect_map(value, "ModSandboxRuntimeSnapshot")?;
    expect_exact_keys(
        obj,
        &[
            "schema_version",
            "runtime_generation",
            "event_sequence",
            "in_pie_session",
            "policy_tier",
            "warning_admission_mode",
            "policy_digest_hex",
            "max_quarantined_mods",
            "max_diagnostics_len",
            "max_total_active_files",
            "max_total_active_bytes",
            "active_ledger",
            "quarantined_mods",
            "stats",
            "diagnostics",
            "state_digest_hex",
            "snapshot_digest_hex",
        ],
        "ModSandboxRuntimeSnapshot",
    )?;

    let ledger_val =
        obj.get("active_ledger")
            .ok_or_else(|| ModSandboxRuntimeBridgeError::Deserialize {
                message: String::from("missing `active_ledger`"),
            })?;
    let ledger_obj = expect_map(ledger_val, "ModSandboxQuotaLedger")?;
    expect_exact_keys(
        ledger_obj,
        &[
            "total_active_mods",
            "total_active_files",
            "total_active_bytes",
            "total_active_overrides",
            "total_active_warnings",
            "entries",
        ],
        "ModSandboxQuotaLedger",
    )?;
    let entries_val =
        ledger_obj
            .get("entries")
            .ok_or_else(|| ModSandboxRuntimeBridgeError::Deserialize {
                message: String::from("missing `active_ledger.entries`"),
            })?;
    let entries_map = expect_map(entries_val, "active_ledger.entries")?;
    let mut entries = BTreeMap::new();
    for (k, v) in entries_map {
        let _ =
            ModId::parse(k.clone()).map_err(|err| ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("invalid active mod_id `{k}`: {err}"),
            })?;
        entries.insert(k.clone(), decode_active_record(v)?);
    }
    let active_ledger = ModSandboxQuotaLedger {
        entries,
        total_active_mods: expect_u64(ledger_obj, "total_active_mods")?,
        total_active_files: expect_u64(ledger_obj, "total_active_files")?,
        total_active_bytes: expect_u64(ledger_obj, "total_active_bytes")?,
        total_active_overrides: expect_u64(ledger_obj, "total_active_overrides")?,
        total_active_warnings: expect_u64(ledger_obj, "total_active_warnings")?,
    };

    let q_val =
        obj.get("quarantined_mods")
            .ok_or_else(|| ModSandboxRuntimeBridgeError::Deserialize {
                message: String::from("missing `quarantined_mods`"),
            })?;
    let q_map = expect_map(q_val, "quarantined_mods")?;
    let mut quarantined_mods = BTreeMap::new();
    for (k, v) in q_map {
        let _ =
            ModId::parse(k.clone()).map_err(|err| ModSandboxRuntimeBridgeError::Deserialize {
                message: format!("invalid quarantined mod_id `{k}`: {err}"),
            })?;
        quarantined_mods.insert(k.clone(), decode_quarantined_record(v)?);
    }

    let stats_val = obj
        .get("stats")
        .ok_or_else(|| ModSandboxRuntimeBridgeError::Deserialize {
            message: String::from("missing `stats`"),
        })?;
    let stats = decode_stats(stats_val)?;

    let diag_items = match obj.get("diagnostics") {
        Some(ParsedValue::Array(items)) => items,
        _ => {
            return Err(ModSandboxRuntimeBridgeError::Deserialize {
                message: String::from("expected array for `diagnostics`"),
            });
        }
    };
    let mut diagnostics = Vec::with_capacity(diag_items.len());
    for item in diag_items {
        diagnostics.push(decode_diagnostic(item)?);
    }

    let snapshot_digest_hex = expect_str(obj, "snapshot_digest_hex")?.to_owned();
    let snapshot_digest_blake3 = decode_lower_hex_32(&snapshot_digest_hex)?;

    Ok(ModSandboxRuntimeSnapshot {
        schema_version: expect_u32(obj, "schema_version")?,
        runtime_generation: expect_u64(obj, "runtime_generation")?,
        event_sequence: expect_u64(obj, "event_sequence")?,
        in_pie_session: expect_bool(obj, "in_pie_session")?,
        policy_tier: ModSandboxPolicyTier::parse_str(expect_str(obj, "policy_tier")?)?,
        warning_admission_mode: ModSandboxWarningAdmissionMode::parse_str(expect_str(
            obj,
            "warning_admission_mode",
        )?)?,
        policy_digest_hex: expect_str(obj, "policy_digest_hex")?.to_owned(),
        max_quarantined_mods: expect_usize(obj, "max_quarantined_mods")?,
        max_diagnostics_len: expect_usize(obj, "max_diagnostics_len")?,
        max_total_active_files: expect_opt_u64(obj, "max_total_active_files")?,
        max_total_active_bytes: expect_opt_u64(obj, "max_total_active_bytes")?,
        active_ledger,
        quarantined_mods,
        stats,
        diagnostics,
        state_digest_hex: expect_str(obj, "state_digest_hex")?.to_owned(),
        snapshot_digest_blake3,
        snapshot_digest_hex,
    })
}

fn decode_snapshot_json(
    value: &ParsedValue,
) -> Result<ModSandboxRuntimeSnapshot, ModSandboxRuntimeBridgeError> {
    decode_snapshot_value(value)
}

fn decode_snapshot_ron(
    value: &ParsedValue,
) -> Result<ModSandboxRuntimeSnapshot, ModSandboxRuntimeBridgeError> {
    decode_snapshot_value(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::{ModAuditAssetEntry, ModDeltaEntryAction};

    fn make_clean_package(mod_id: &str, bytes: u64) -> ModAuditPackageInput {
        let digest = hash_to_hex(blake3_digest(mod_id.as_bytes()));
        ModAuditPackageInput::full_bundle(
            ModId::parse(mod_id).expect("valid mod id"),
            vec![
                ModAuditAssetEntry::new(format!("data/{mod_id}.ron"), bytes)
                    .with_content_blake3_hex(digest),
            ],
        )
    }

    fn blake3_digest(bytes: &[u8]) -> &[u8; 32] {
        let _ = bytes;
        &[0xab; 32]
    }

    #[test]
    fn unit_multi_tier_admission_and_pie_rollback_zero_residue() {
        let mut bridge = ModSandboxRuntimeBridge::with_tier(ModSandboxPolicyTier::Standard)
            .expect("create standard bridge");

        let ok = bridge
            .admit_package(1, make_clean_package("core_pack", 1024))
            .expect("admit clean package");
        assert_eq!(ok.decision, ModSandboxAdmissionDecision::Admitted);
        assert!(bridge.is_mod_active("core_pack"));

        let pre_pie = bridge.enter_pie_session().expect("enter PIE");
        assert!(bridge.is_in_pie_session());

        let switched = bridge
            .switch_policy_tier(2, ModSandboxPolicyTier::Strict)
            .expect("switch to strict in PIE");
        assert_eq!(switched.policy_tier_after, ModSandboxPolicyTier::Strict);

        let bad_delta = ModAuditPackageInput::delta_patch(
            ModId::parse("bad_patch").expect("valid mod id"),
            vec![
                ModAuditAssetEntry::new("scripts/exploit.dll", 512)
                    .with_delta_action(ModDeltaEntryAction::Add),
            ],
        );
        let q = bridge
            .apply_delta_patch(3, bad_delta)
            .expect("quarantine bad delta");
        assert_eq!(q.decision, ModSandboxAdmissionDecision::Quarantined);
        assert!(bridge.is_mod_quarantined("bad_patch"));
        assert_ne!(bridge.state_digest_blake3(), pre_pie);

        let restored = bridge.exit_pie_session().expect("exit PIE");
        assert_eq!(restored, pre_pie);
        assert!(!bridge.is_in_pie_session());
        assert_eq!(bridge.policy_tier(), ModSandboxPolicyTier::Standard);
        assert!(bridge.is_mod_active("core_pack"));
        assert!(!bridge.is_mod_quarantined("bad_patch"));
    }

    #[test]
    fn unit_ron_json_roundtrip_and_into_reuse() {
        let mut bridge = ModSandboxRuntimeBridge::with_default_policy().expect("create bridge");
        let _ = bridge
            .admit_package(10, make_clean_package("alpha_mod", 2048))
            .expect("admit alpha");

        let snap = bridge.export_snapshot();
        let json = snap.to_canonical_json(true);
        let ron = snap.to_canonical_ron(true);
        assert!(!json.contains('\r'));
        assert!(!ron.contains('\r'));

        let parsed_json =
            ModSandboxRuntimeSnapshot::from_canonical_json(&json.replace('\n', "\r\n"))
                .expect("roundtrip json crlf");
        let parsed_ron = ModSandboxRuntimeSnapshot::from_canonical_ron(&ron.replace('\n', "\r\n"))
            .expect("roundtrip ron crlf");
        assert_eq!(parsed_json, snap);
        assert_eq!(parsed_ron, snap);

        let mut buf = String::with_capacity(8192);
        buf.push_str("DIRTY_SENTINEL");
        let cap_before = buf.capacity();
        snap.to_canonical_json_into(&mut buf, true);
        assert_eq!(buf, json);
        assert_eq!(buf.capacity(), cap_before);

        snap.to_canonical_ron_into(&mut buf, true);
        assert_eq!(buf, ron);
        assert_eq!(buf.capacity(), cap_before);
    }
}

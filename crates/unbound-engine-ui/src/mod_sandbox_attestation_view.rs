//! Mod 沙箱合规证据包与吊销审阅无头视图模型（Spec #293）。
//!
//! 本模块面向 UI 层提供纯无头、零外部依赖、跨平台字节级确定性的审阅视图模型与两阶段安全处置状态机：
//! - 投影 Mod 沙箱合规证据包列表与详情（签发者、有效期窗口、完整性摘要状态、配额利用率与违规项、四类吊销命中状态）；
//! - 支持多维确定性筛选与排序，保证任意输入顺序输出完全一致的域隔离 BLAKE3 视图摘要；
//! - 实现 `Idle -> Previewed -> AwaitingConfirmation -> Approved / Quarantined / Rejected / Cancelled` 两阶段安全处置状态机，强制拦截已吊销、完整性篡改、阻断态或有效期异常证据包的放行操作；
//! - 提供基线与目标证据包的版本差异对比预览，以及带 `*_into(&mut String)` 缓冲复用的只读规范化 JSON/RON 导出与严格往返校验。

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

/// Mod 沙箱合规证据包与吊销审阅视图快照的 Schema 版本号。
pub const MOD_SANDBOX_ATTESTATION_VIEW_SCHEMA_VERSION: u32 = 1;

/// 配额满载（100.00%）对应的万分比（bps）常量。
pub const MOD_SANDBOX_ATTESTATION_QUOTA_FULL_BPS: u32 = 10_000;

/// 配额高水位默认告警阈值（80.00% = 8000 bps）。
pub const MOD_SANDBOX_ATTESTATION_DEFAULT_WARN_THRESHOLD_BPS: u32 = 8_000;

/// 视图模型原始状态 BLAKE3 摘要域隔离前缀。
pub const MOD_SANDBOX_ATTESTATION_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-sandbox-attestation-state-v1";

/// 视图快照整体 BLAKE3 摘要域隔离前缀。
pub const MOD_SANDBOX_ATTESTATION_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-sandbox-attestation-view-v1";

/// 单条合规证据包投影条目 BLAKE3 摘要域隔离前缀。
pub const MOD_SANDBOX_ATTESTATION_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-sandbox-attestation-item-v1";

/// 版本差异对比预览 BLAKE3 摘要域隔离前缀。
pub const MOD_SANDBOX_ATTESTATION_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-sandbox-attestation-diff-v1";

/// 两阶段处置确认令牌 BLAKE3 域隔离前缀。
pub const MOD_SANDBOX_ATTESTATION_TOKEN_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-sandbox-attestation-token-v1";

/// Mod 资源包形态分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationPackageKind {
    /// 完整资源包。
    FullBundle,
    /// 增量补丁包。
    DeltaPatch,
}

impl AttestationPackageKind {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullBundle => "full_bundle",
            Self::DeltaPatch => "delta_patch",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "full_bundle" => Some(Self::FullBundle),
            "delta_patch" => Some(Self::DeltaPatch),
            _ => None,
        }
    }
}

/// 沙箱安全策略预设档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationPolicyPreset {
    /// 严格模式。
    Strict,
    /// 标准模式。
    Standard,
    /// 宽松模式。
    Permissive,
    /// 自定义策略。
    Custom,
}

impl AttestationPolicyPreset {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Standard => "standard",
            Self::Permissive => "permissive",
            Self::Custom => "custom",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "strict" => Some(Self::Strict),
            "standard" => Some(Self::Standard),
            "permissive" => Some(Self::Permissive),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

/// 沙箱审计原始裁决等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationAuditVerdict {
    /// 审计通过。
    Pass,
    /// 存在告警但未阻断。
    Warn,
    /// 审计阻断。
    Block,
}

impl AttestationAuditVerdict {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "pass" => Some(Self::Pass),
            "warn" => Some(Self::Warn),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
}

/// 合规证据包完整性摘要核验状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationIntegrityStatus {
    /// 所有摘要与 Schema 均核验通过。
    Verified,
    /// 证据包自检摘要被篡改。
    SelfDigestTampered,
    /// 策略摘要发生漂移。
    PolicyDrift,
    /// 资源包内容摘要不匹配。
    PackageDigestMismatch,
    /// 审计报告摘要不匹配。
    AuditReportMismatch,
    /// 不支持的证据包 Schema 版本。
    UnsupportedSchemaVersion,
}

impl AttestationIntegrityStatus {
    /// 返回是否完整性完全通过。
    #[must_use]
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified)
    }

    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::SelfDigestTampered => "self_digest_tampered",
            Self::PolicyDrift => "policy_drift",
            Self::PackageDigestMismatch => "package_digest_mismatch",
            Self::AuditReportMismatch => "audit_report_mismatch",
            Self::UnsupportedSchemaVersion => "unsupported_schema_version",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "verified" => Some(Self::Verified),
            "self_digest_tampered" => Some(Self::SelfDigestTampered),
            "policy_drift" => Some(Self::PolicyDrift),
            "package_digest_mismatch" => Some(Self::PackageDigestMismatch),
            "audit_report_mismatch" => Some(Self::AuditReportMismatch),
            "unsupported_schema_version" => Some(Self::UnsupportedSchemaVersion),
            _ => None,
        }
    }
}

/// 合规证据包逻辑纪元（epoch）有效期窗口状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationEpochWindowStatus {
    /// 当前纪元位于有效窗口内。
    Active,
    /// 尚未到生效纪元。
    NotYetValid,
    /// 已超过有效截止纪元。
    Expired,
    /// 签发纪元大于截止纪元（窗口倒置非法）。
    Inverted,
}

impl AttestationEpochWindowStatus {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::NotYetValid => "not_yet_valid",
            Self::Expired => "expired",
            Self::Inverted => "inverted",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "active" => Some(Self::Active),
            "not_yet_valid" => Some(Self::NotYetValid),
            "expired" => Some(Self::Expired),
            "inverted" => Some(Self::Inverted),
            _ => None,
        }
    }
}

/// 四类吊销清单命中通道。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationRevocationChannel {
    /// 按证据包自身 BLAKE3 摘要吊销。
    AttestationDigest,
    /// 按资源包 BLAKE3 摘要吊销。
    PackageDigest,
    /// 按 Mod ID 吊销。
    ModId,
    /// 按签发者 ID 吊销。
    Issuer,
}

impl AttestationRevocationChannel {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttestationDigest => "attestation_digest",
            Self::PackageDigest => "package_digest",
            Self::ModId => "mod_id",
            Self::Issuer => "issuer",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "attestation_digest" => Some(Self::AttestationDigest),
            "package_digest" => Some(Self::PackageDigest),
            "mod_id" => Some(Self::ModId),
            "issuer" => Some(Self::Issuer),
            _ => None,
        }
    }
}

/// 单条证据包的四类吊销命中投影结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationRevocationHitView {
    /// 是否命中证据包摘要吊销。
    pub attestation_digest_hit: bool,
    /// 是否命中资源包摘要吊销。
    pub package_digest_hit: bool,
    /// 是否命中 Mod ID 吊销。
    pub mod_id_hit: bool,
    /// 是否命中签发者吊销。
    pub issuer_hit: bool,
    /// 命中的所有吊销通道（按规范化枚举顺序排列）。
    pub hit_channels: Vec<AttestationRevocationChannel>,
    /// 命中的首个规范化吊销说明（若存在）。
    pub matched_reason: Option<String>,
}

impl AttestationRevocationHitView {
    /// 返回是否命中任意一类吊销规则。
    #[must_use]
    pub fn any_hit(&self) -> bool {
        !self.hit_channels.is_empty()
    }

    /// 返回命中的吊销通道数量。
    #[must_use]
    pub fn hit_count(&self) -> usize {
        self.hit_channels.len()
    }
}

/// 证据包综合合规状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationComplianceStatus {
    /// 完全合规且无告警。
    Compliant,
    /// 合规但存在非阻断告警。
    CompliantWithWarnings,
    /// 不合规（存在吊销、完整性损坏、阻断违规或有效期异常）。
    NonCompliant,
}

impl AttestationComplianceStatus {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compliant => "compliant",
            Self::CompliantWithWarnings => "compliant_with_warnings",
            Self::NonCompliant => "non_compliant",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "compliant" => Some(Self::Compliant),
            "compliant_with_warnings" => Some(Self::CompliantWithWarnings),
            "non_compliant" => Some(Self::NonCompliant),
            _ => None,
        }
    }
}

/// 证据包综合风险严重度分级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationRiskLevel {
    /// 低风险（合规通过）。
    Low,
    /// 中风险（含告警或配额高水位）。
    Medium,
    /// 高风险（有效期异常或存在阻断项）。
    High,
    /// 严重风险（命中吊销或完整性篡改/不匹配）。
    Critical,
}

impl AttestationRiskLevel {
    /// 返回用于排序和阈值比较的数值等级（越大越严重）。
    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Medium => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }

    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// 沙箱违规项严重度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationViolationSeverity {
    /// 告警级。
    Warning,
    /// 阻断级。
    Blocker,
}

impl AttestationViolationSeverity {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Blocker => "blocker",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "warning" => Some(Self::Warning),
            "blocker" => Some(Self::Blocker),
            _ => None,
        }
    }
}

/// 沙箱违规项输入与视图条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AttestationViolationView {
    /// 违规规则编码。
    pub code: String,
    /// 严重度（告警/阻断）。
    pub severity: AttestationViolationSeverity,
    /// 关联的沙箱虚拟路径。
    pub path: String,
    /// 违规详情说明。
    pub detail: String,
}

/// 沙箱配额利用率输入与投影数据（纯整数万分比 bps，零浮点）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationQuotaUtilizationView {
    /// 实际文件总数。
    pub file_count: u32,
    /// 允许最大文件总数。
    pub max_file_count: u32,
    /// 文件数配额利用率（bps，10000 = 100.00%）。
    pub file_count_bps: u32,
    /// 实际总字节数。
    pub total_bytes: u64,
    /// 允许最大总字节数。
    pub max_total_bytes: u64,
    /// 总字节数配额利用率（bps）。
    pub total_bytes_bps: u32,
    /// 单个最大文件字节数。
    pub largest_file_bytes: u64,
    /// 允许最大单文件字节数。
    pub max_single_file_bytes: u64,
    /// 单文件配额利用率（bps）。
    pub largest_file_bps: u32,
    /// 观测到的最大路径深度。
    pub max_observed_path_depth: u16,
    /// 允许的最大路径深度。
    pub max_allowed_path_depth: u16,
    /// 覆盖条目数量。
    pub override_entry_count: u32,
    /// 实际覆盖占比（bps）。
    pub override_ratio_bps: u32,
    /// 允许最大覆盖占比（bps）。
    pub max_override_ratio_bps: u32,
    /// 各项指标中的峰值配额利用率（bps）。
    pub peak_utilization_bps: u32,
}

impl AttestationQuotaUtilizationView {
    /// 从原始计数与上限构建规范化配额利用率视图（自动计算各维度 bps 与峰值 bps）。
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_raw(
        file_count: u32,
        max_file_count: u32,
        total_bytes: u64,
        max_total_bytes: u64,
        largest_file_bytes: u64,
        max_single_file_bytes: u64,
        max_observed_path_depth: u16,
        max_allowed_path_depth: u16,
        override_entry_count: u32,
        override_ratio_bps: u32,
        max_override_ratio_bps: u32,
    ) -> Self {
        let file_count_bps =
            compute_attestation_quota_bps(u64::from(file_count), u64::from(max_file_count));
        let total_bytes_bps = compute_attestation_quota_bps(total_bytes, max_total_bytes);
        let largest_file_bps =
            compute_attestation_quota_bps(largest_file_bytes, max_single_file_bytes);
        let override_limit_bps = compute_attestation_quota_bps(
            u64::from(override_ratio_bps),
            u64::from(max_override_ratio_bps),
        );
        let peak_utilization_bps = file_count_bps
            .max(total_bytes_bps)
            .max(largest_file_bps)
            .max(override_limit_bps);
        Self {
            file_count,
            max_file_count,
            file_count_bps,
            total_bytes,
            max_total_bytes,
            total_bytes_bps,
            largest_file_bytes,
            max_single_file_bytes,
            largest_file_bps,
            max_observed_path_depth,
            max_allowed_path_depth,
            override_entry_count,
            override_ratio_bps,
            max_override_ratio_bps,
            peak_utilization_bps,
        }
    }
}

/// 使用纯整数算术计算配额利用率（万分比 bps，10000 = 100.00%，零浮点）。
#[must_use]
pub fn compute_attestation_quota_bps(used: u64, limit: u64) -> u32 {
    if limit == 0 {
        return if used == 0 {
            0
        } else {
            MOD_SANDBOX_ATTESTATION_QUOTA_FULL_BPS
        };
    }
    let scaled = u128::from(used)
        .saturating_mul(u128::from(MOD_SANDBOX_ATTESTATION_QUOTA_FULL_BPS))
        / u128::from(limit);
    u32::try_from(scaled).unwrap_or(u32::MAX)
}

/// 吊销清单输入结构（覆盖证据包摘要、资源包摘要、Mod ID、签发者四类吊销通道）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxRevocationListInput {
    /// 吊销清单单调递增版本号。
    pub list_version: u64,
    /// 被吊销的证据包 BLAKE3 摘要集合。
    pub revoked_attestation_digests: BTreeSet<String>,
    /// 被吊销的资源包 BLAKE3 摘要集合。
    pub revoked_package_digests: BTreeSet<String>,
    /// 被吊销的 Mod ID 集合。
    pub revoked_mod_ids: BTreeSet<String>,
    /// 被吊销的签发者 ID 集合。
    pub revoked_issuers: BTreeSet<String>,
    /// 可选吊销原因映射表（键为对应的摘要、Mod ID 或签发者 ID）。
    pub revocation_reasons: BTreeMap<String, String>,
}

impl ModSandboxRevocationListInput {
    /// 返回规范化副本（摘要统一转为小写并去除首尾空白）。
    #[must_use]
    pub fn canonicalized(&self) -> Self {
        let norm_hex = |set: &BTreeSet<String>| -> BTreeSet<String> {
            set.iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        };
        let norm_id = |set: &BTreeSet<String>| -> BTreeSet<String> {
            set.iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };
        let mut reasons = BTreeMap::new();
        for (k, v) in &self.revocation_reasons {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty() && !val.is_empty() {
                reasons.insert(key.to_string(), val.to_string());
            }
        }
        Self {
            list_version: self.list_version,
            revoked_attestation_digests: norm_hex(&self.revoked_attestation_digests),
            revoked_package_digests: norm_hex(&self.revoked_package_digests),
            revoked_mod_ids: norm_id(&self.revoked_mod_ids),
            revoked_issuers: norm_id(&self.revoked_issuers),
            revocation_reasons: reasons,
        }
    }
}

/// 单条 Mod 沙箱合规证据包的视图模型输入结构。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationEntryInput {
    /// 证据包在审阅列表中的唯一标识。
    pub attestation_id: String,
    /// 关联的 Mod ID。
    pub mod_id: String,
    /// 关联的 Mod 版本号。
    pub mod_version: String,
    /// 资源包形态。
    pub package_kind: AttestationPackageKind,
    /// 签发者标识。
    pub issuer_id: String,
    /// 签发生效逻辑纪元。
    pub issued_epoch: u64,
    /// 有效截止逻辑纪元（含）。
    pub valid_until_epoch: u64,
    /// 审计所采用的策略预设。
    pub policy_preset: AttestationPolicyPreset,
    /// 策略摘要（64 位小写十六进制 BLAKE3）。
    pub policy_digest_blake3: String,
    /// 资源包内容摘要（64 位小写十六进制 BLAKE3）。
    pub package_digest_blake3: String,
    /// 审计报告摘要（64 位小写十六进制 BLAKE3）。
    pub audit_report_digest_blake3: String,
    /// 证据包自身摘要（64 位小写十六进制 BLAKE3）。
    pub attestation_digest_blake3: String,
    /// 完整性核验状态。
    pub integrity_status: AttestationIntegrityStatus,
    /// 沙箱审计裁决等级。
    pub verdict: AttestationAuditVerdict,
    /// 配额利用率明细。
    pub utilization: AttestationQuotaUtilizationView,
    /// 违规项列表（告警与阻断）。
    pub violations: Vec<AttestationViolationView>,
    /// 附加标签列表。
    pub tags: Vec<String>,
}

/// 两阶段安全处置目标动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationDispositionTarget {
    /// 审批放行（受强制安全拦截保护）。
    Approve,
    /// 移入安全隔离区。
    Quarantine,
    /// 拒绝并阻断加载。
    Reject,
}

impl AttestationDispositionTarget {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "approve" => Some(Self::Approve),
            "quarantine" => Some(Self::Quarantine),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

/// 两阶段安全审阅与处置状态机阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttestationReviewPhase {
    /// 空闲态，尚未发起处置。
    Idle,
    /// 已预览处置影响，等待进入二次确认。
    Previewed,
    /// 已生成确认令牌，等待显式提交确认。
    AwaitingConfirmation,
    /// 已确认放行。
    Approved,
    /// 已确认隔离。
    Quarantined,
    /// 已确认拒绝。
    Rejected,
    /// 审阅流程已取消。
    Cancelled,
}

impl AttestationReviewPhase {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Previewed => "previewed",
            Self::AwaitingConfirmation => "awaiting_confirmation",
            Self::Approved => "approved",
            Self::Quarantined => "quarantined",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "idle" => Some(Self::Idle),
            "previewed" => Some(Self::Previewed),
            "awaiting_confirmation" => Some(Self::AwaitingConfirmation),
            "approved" => Some(Self::Approved),
            "quarantined" => Some(Self::Quarantined),
            "rejected" => Some(Self::Rejected),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// 单条合规证据包的投影视图条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationItemView {
    /// 证据包唯一标识。
    pub attestation_id: String,
    /// Mod ID。
    pub mod_id: String,
    /// Mod 版本号。
    pub mod_version: String,
    /// 资源包形态。
    pub package_kind: AttestationPackageKind,
    /// 签发者标识。
    pub issuer_id: String,
    /// 签发逻辑纪元。
    pub issued_epoch: u64,
    /// 有效截止逻辑纪元。
    pub valid_until_epoch: u64,
    /// 相对当前纪元的有效期窗口状态。
    pub epoch_status: AttestationEpochWindowStatus,
    /// 策略预设。
    pub policy_preset: AttestationPolicyPreset,
    /// 策略摘要（64 位十六进制 BLAKE3）。
    pub policy_digest_blake3: String,
    /// 资源包摘要（64 位十六进制 BLAKE3）。
    pub package_digest_blake3: String,
    /// 审计报告摘要（64 位十六进制 BLAKE3）。
    pub audit_report_digest_blake3: String,
    /// 证据包自身摘要（64 位十六进制 BLAKE3）。
    pub attestation_digest_blake3: String,
    /// 完整性核验状态。
    pub integrity_status: AttestationIntegrityStatus,
    /// 沙箱审计裁决等级。
    pub verdict: AttestationAuditVerdict,
    /// 四类吊销命中结果。
    pub revocation: AttestationRevocationHitView,
    /// 综合合规状态。
    pub compliance_status: AttestationComplianceStatus,
    /// 综合风险严重度。
    pub risk_level: AttestationRiskLevel,
    /// 配额利用率投影。
    pub utilization: AttestationQuotaUtilizationView,
    /// 告警数量。
    pub warning_count: u32,
    /// 阻断项数量。
    pub blocker_count: u32,
    /// 规范化排序后的违规项列表。
    pub violations: Vec<AttestationViolationView>,
    /// 规范化去重排序后的标签列表。
    pub tags: Vec<String>,
    /// 是否允许通过审批放行。
    pub approval_allowed: bool,
    /// 若禁止放行，列出全部强制拦截原因码。
    pub approval_block_reasons: Vec<String>,
    /// 该证据包最近一次已落盘确认的处置结果（若存在）。
    pub committed_disposition: Option<AttestationDispositionTarget>,
    /// 条目域隔离 BLAKE3 摘要。
    pub item_digest_blake3: String,
}

/// 审阅列表多维确定性筛选条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxAttestationFilter {
    /// 按合规状态筛选。
    pub compliance_status: Option<AttestationComplianceStatus>,
    /// 按最低风险严重度筛选（包含该级别及更高风险）。
    pub min_risk_level: Option<AttestationRiskLevel>,
    /// 仅保留命中任意吊销规则的证据包。
    pub revocation_hit_only: bool,
    /// 仅保留命中指定吊销通道的证据包。
    pub revocation_channel: Option<AttestationRevocationChannel>,
    /// 仅保留完整性核验失败的证据包。
    pub integrity_issue_only: bool,
    /// 按精确签发者 ID 筛选。
    pub issuer_id: Option<String>,
    /// 关键词过滤（ASCII 大小写不敏感匹配 ID、Mod、签发者、标签与违规项）。
    pub keyword: String,
}

/// 审阅列表确定性排序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModSandboxAttestationSortOrder {
    /// 风险严重度降序，其次按证据包 ID 字典序升序（默认）。
    #[default]
    RiskDescThenIdAsc,
    /// 按证据包 ID 字典序升序。
    IdAsc,
    /// 按签发纪元降序，其次按证据包 ID 升序。
    IssuedEpochDescThenIdAsc,
    /// 按有效截止纪元升序（最快过期优先），其次按证据包 ID 升序。
    ValidUntilAscThenIdAsc,
    /// 按峰值配额利用率降序，其次按证据包 ID 升序。
    PeakQuotaDescThenIdAsc,
    /// 按违规总数降序，其次按证据包 ID 升序。
    ViolationCountDescThenIdAsc,
}

impl ModSandboxAttestationSortOrder {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskDescThenIdAsc => "risk_desc_then_id_asc",
            Self::IdAsc => "id_asc",
            Self::IssuedEpochDescThenIdAsc => "issued_epoch_desc_then_id_asc",
            Self::ValidUntilAscThenIdAsc => "valid_until_asc_then_id_asc",
            Self::PeakQuotaDescThenIdAsc => "peak_quota_desc_then_id_asc",
            Self::ViolationCountDescThenIdAsc => "violation_count_desc_then_id_asc",
        }
    }

    /// 从规范化标识字符串解析。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "risk_desc_then_id_asc" => Some(Self::RiskDescThenIdAsc),
            "id_asc" => Some(Self::IdAsc),
            "issued_epoch_desc_then_id_asc" => Some(Self::IssuedEpochDescThenIdAsc),
            "valid_until_asc_then_id_asc" => Some(Self::ValidUntilAscThenIdAsc),
            "peak_quota_desc_then_id_asc" => Some(Self::PeakQuotaDescThenIdAsc),
            "violation_count_desc_then_id_asc" => Some(Self::ViolationCountDescThenIdAsc),
            _ => None,
        }
    }
}

/// 两阶段安全处置状态机对外投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationDispositionStateView {
    /// 当前审阅状态机阶段。
    pub phase: AttestationReviewPhase,
    /// 当前正在处置的目标证据包 ID。
    pub target_attestation_id: Option<String>,
    /// 当前目标处置动作。
    pub target_disposition: Option<AttestationDispositionTarget>,
    /// 等待二次确认时颁发的确定性 BLAKE3 确认令牌。
    pub confirmation_token: Option<String>,
    /// 审阅人填写的处置说明。
    pub reason: Option<String>,
    /// 当前目标是否触发放行拦截。
    pub approval_blocked: bool,
    /// 拦截原因列表。
    pub block_reasons: Vec<String>,
}

impl Default for AttestationDispositionStateView {
    fn default() -> Self {
        Self {
            phase: AttestationReviewPhase::Idle,
            target_attestation_id: None,
            target_disposition: None,
            confirmation_token: None,
            reason: None,
            approval_blocked: false,
            block_reasons: Vec::new(),
        }
    }
}

/// 基线与目标证据包的版本差异对比预览视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDiffView {
    /// 基线证据包 ID。
    pub baseline_attestation_id: String,
    /// 目标证据包 ID。
    pub target_attestation_id: String,
    /// Mod ID 是否变化。
    pub mod_id_changed: bool,
    /// Mod 版本号是否变化。
    pub version_changed: bool,
    /// 签发者是否变化。
    pub issuer_changed: bool,
    /// 策略预设是否变化。
    pub policy_preset_changed: bool,
    /// 策略摘要是否变化。
    pub policy_digest_changed: bool,
    /// 资源包摘要是否变化。
    pub package_digest_changed: bool,
    /// 审计报告摘要是否变化。
    pub audit_report_digest_changed: bool,
    /// 签发纪元差值（目标 - 基线）。
    pub issued_epoch_delta: i64,
    /// 有效截止纪元差值（目标 - 基线）。
    pub valid_until_epoch_delta: i64,
    /// 峰值配额利用率差值（目标 - 基线，bps）。
    pub peak_quota_bps_delta: i32,
    /// 告警数量差值（目标 - 基线）。
    pub warning_count_delta: i32,
    /// 阻断项数量差值（目标 - 基线）。
    pub blocker_count_delta: i32,
    /// 目标版本新增的违规编码（规范化升序）。
    pub added_violation_codes: Vec<String>,
    /// 较基线消除的违规编码（规范化升序）。
    pub removed_violation_codes: Vec<String>,
    /// 目标版本新增的标签（规范化升序）。
    pub added_tags: Vec<String>,
    /// 较基线移除的标签（规范化升序）。
    pub removed_tags: Vec<String>,
    /// 目标版本新增命中的吊销通道。
    pub newly_revoked_channels: Vec<AttestationRevocationChannel>,
    /// 较基线解除命中的吊销通道。
    pub cleared_revoked_channels: Vec<AttestationRevocationChannel>,
    /// 差异视图域隔离 BLAKE3 摘要。
    pub diff_digest_blake3: String,
}

/// 审阅面板顶部汇总统计指标。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxAttestationSummary {
    /// 证据包总数。
    pub total_count: u32,
    /// 当前筛选条件下可见条目数。
    pub visible_count: u32,
    /// 完全合规条目数。
    pub compliant_count: u32,
    /// 含告警合规条目数。
    pub compliant_with_warnings_count: u32,
    /// 不合规条目数。
    pub non_compliant_count: u32,
    /// 命中任意吊销通道的条目数。
    pub revoked_count: u32,
    /// 完整性异常条目数。
    pub integrity_issue_count: u32,
    /// 有效期异常（未生效/过期/倒置）条目数。
    pub invalid_epoch_count: u32,
    /// 严重风险条目数。
    pub critical_risk_count: u32,
    /// 高风险条目数。
    pub high_risk_count: u32,
    /// 已确认放行条目数。
    pub approved_count: u32,
    /// 已确认隔离条目数。
    pub quarantined_count: u32,
    /// 已确认拒绝条目数。
    pub rejected_count: u32,
}

/// 完整的 Mod 沙箱合规证据包与吊销审阅只读快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationView {
    /// 视图快照 Schema 版本号。
    pub schema_version: u32,
    /// 视图模型单调递增修订号。
    pub view_revision: u64,
    /// 当前评估所用的逻辑纪元。
    pub current_epoch: u64,
    /// 当前生效的吊销清单版本号。
    pub revocation_list_version: u64,
    /// 当前筛选条件。
    pub filter: ModSandboxAttestationFilter,
    /// 当前排序策略。
    pub sort_order: ModSandboxAttestationSortOrder,
    /// 当前选中的证据包 ID。
    pub selected_attestation_id: Option<String>,
    /// 当前用于版本对比的基线证据包 ID。
    pub baseline_attestation_id: Option<String>,
    /// 全局汇总统计。
    pub summary: ModSandboxAttestationSummary,
    /// 经过筛选和排序后的可见证据包投影列表。
    pub items: Vec<ModSandboxAttestationItemView>,
    /// 当前选中证据包的完整详情投影。
    pub selected_detail: Option<ModSandboxAttestationItemView>,
    /// 基线与当前选中证据包的版本差异预览（若两者均有效）。
    pub version_diff: Option<ModSandboxAttestationDiffView>,
    /// 两阶段处置状态机当前状态。
    pub disposition_state: AttestationDispositionStateView,
    /// 视图模型原始状态域隔离 BLAKE3 摘要。
    pub state_digest_blake3: String,
    /// 视图快照整体域隔离 BLAKE3 摘要。
    pub view_digest_blake3: String,
}

/// 视图模型可派发的审阅操作指令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationAction {
    /// 选中指定证据包（传 `None` 清空选择）。
    SelectAttestation {
        /// 目标证据包 ID。
        attestation_id: Option<String>,
    },
    /// 设置版本差异对比基线证据包（传 `None` 清空基线）。
    SetDiffBaseline {
        /// 基线证据包 ID。
        attestation_id: Option<String>,
    },
    /// 更新多维筛选条件。
    SetFilter {
        /// 新的筛选条件。
        filter: ModSandboxAttestationFilter,
    },
    /// 重置全部筛选条件为默认状态。
    ResetFilter,
    /// 切换列表确定性排序策略。
    SetSortOrder {
        /// 新的排序策略。
        sort_order: ModSandboxAttestationSortOrder,
    },
    /// 更新当前评估用的逻辑纪元。
    SetCurrentEpoch {
        /// 新的逻辑纪元值。
        current_epoch: u64,
    },
    /// 热更新吊销清单。
    UpdateRevocationList {
        /// 新的吊销清单输入。
        revocation_list: ModSandboxRevocationListInput,
    },
    /// 阶段一：预览指定证据包的处置动作（放行动作受强制安全拦截）。
    PreviewDisposition {
        /// 目标证据包 ID。
        attestation_id: String,
        /// 目标处置动作。
        target: AttestationDispositionTarget,
        /// 可选处置说明。
        reason: Option<String>,
    },
    /// 阶段二前奏：基于当前预览进入等待二次确认态并颁发确定性确认令牌。
    RequestDispositionConfirmation,
    /// 阶段二提交：携带确认令牌落盘确认处置动作并输出业务意图。
    ConfirmDisposition {
        /// 与当前状态机颁发的确认令牌一致的十六进制令牌。
        confirmation_token: String,
    },
    /// 取消当前处于预览或等待确认态的处置流程。
    CancelDisposition,
    /// 将处置状态机复位回 `Idle`。
    ResetDispositionReview,
}

/// 视图模型在确认处置后发出的外部业务执行意图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationIntent {
    /// 请求上层引擎/持久化层执行已确认的证据包处置。
    CommitDisposition {
        /// 目标证据包 ID。
        attestation_id: String,
        /// 关联的 Mod ID。
        mod_id: String,
        /// 确认执行的处置动作。
        disposition: AttestationDispositionTarget,
        /// 核验通过的确认令牌。
        confirmation_token: String,
        /// 审阅说明。
        reason: Option<String>,
        /// 确认时刻的条目摘要。
        item_digest_blake3: String,
    },
}

/// 单次派发操作的结果回报。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationActionOutcome {
    /// 本次操作是否引发了状态变化。
    pub changed: bool,
    /// 操作后的最新视图修订号。
    pub view_revision: u64,
    /// 操作后的审阅状态机阶段。
    pub phase: AttestationReviewPhase,
    /// 若进入等待确认态，返回颁发的确认令牌。
    pub confirmation_token: Option<String>,
    /// 本次操作产生的外部业务意图（若有）。
    pub emitted_intent: Option<ModSandboxAttestationIntent>,
}

/// 视图模型操作错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationError {
    /// 指定的证据包 ID 不存在。
    AttestationNotFound {
        /// 未找到的证据包 ID。
        attestation_id: String,
    },
    /// 强制安全拦截：目标证据包因吊销、篡改、阻断违规或有效期异常禁止放行。
    ApprovalBlocked {
        /// 被拦截的证据包 ID。
        attestation_id: String,
        /// 全部拦截原因码。
        reasons: Vec<String>,
    },
    /// 当前状态机阶段不允许执行该流转。
    InvalidReviewTransition {
        /// 当前阶段。
        current_phase: AttestationReviewPhase,
        /// 期望阶段描述。
        expected: &'static str,
    },
    /// 二次确认令牌不匹配或缺失。
    InvalidConfirmationToken {
        /// 实际传入的令牌。
        provided: String,
    },
}

impl fmt::Display for ModSandboxAttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AttestationNotFound { attestation_id } => {
                write!(f, "未找到合规证据包：{attestation_id}")
            }
            Self::ApprovalBlocked {
                attestation_id,
                reasons,
            } => write!(
                f,
                "强制安全拦截：证据包 {attestation_id} 禁止放行（原因：{}）",
                reasons.join(", ")
            ),
            Self::InvalidReviewTransition {
                current_phase,
                expected,
            } => write!(
                f,
                "非法审阅状态流转：当前阶段 {}，期望 {}",
                current_phase.as_str(),
                expected
            ),
            Self::InvalidConfirmationToken { provided } => {
                write!(f, "二次确认令牌无效：{provided}")
            }
        }
    }
}

impl std::error::Error for ModSandboxAttestationError {}

/// 只读快照 JSON/RON 严格解析与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationCodecError {
    /// 词法或语法错误。
    Syntax {
        /// 错误位置字节偏移。
        offset: usize,
        /// 错误详情。
        message: String,
    },
    /// 字段类型或取值非法。
    InvalidValue {
        /// 字段路径。
        field: String,
        /// 错误详情。
        message: String,
    },
    /// 存在未声明的未知字段。
    UnknownField {
        /// 字段名。
        field: String,
    },
    /// 同一对象中出现重复字段。
    DuplicateField {
        /// 字段名。
        field: String,
    },
    /// 缺失必填字段。
    MissingField {
        /// 字段名。
        field: String,
    },
    /// 不支持的 Schema 版本号。
    UnsupportedSchemaVersion {
        /// 输入中的版本号。
        found: u32,
        /// 期望的版本号。
        expected: u32,
    },
    /// BLAKE3 摘要核验失败（内容被篡改）。
    DigestMismatch {
        /// 摘要字段名称。
        field: String,
        /// 重新计算得到的期望摘要。
        expected: String,
        /// 输入中声称的摘要。
        found: String,
    },
}

impl fmt::Display for ModSandboxAttestationCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { offset, message } => {
                write!(f, "语法错误（偏移 {offset}）：{message}")
            }
            Self::InvalidValue { field, message } => {
                write!(f, "字段 `{field}` 取值非法：{message}")
            }
            Self::UnknownField { field } => write!(f, "存在未知字段：`{field}`"),
            Self::DuplicateField { field } => write!(f, "存在重复字段：`{field}`"),
            Self::MissingField { field } => write!(f, "缺失必填字段：`{field}`"),
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(f, "不支持的 Schema 版本：{found}（期望 {expected}）")
            }
            Self::DigestMismatch {
                field,
                expected,
                found,
            } => write!(f, "摘要核验失败（{field}）：期望 {expected}，实际 {found}"),
        }
    }
}

impl std::error::Error for ModSandboxAttestationCodecError {}

/// 计算两阶段处置确认令牌（域隔离 BLAKE3 64 位小写十六进制）。
#[must_use]
pub fn compute_attestation_disposition_confirmation_token(
    attestation_id: &str,
    item_digest_blake3: &str,
    target: AttestationDispositionTarget,
    state_digest_blake3: &str,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_TOKEN_DOMAIN);
    hash_str(&mut hasher, attestation_id);
    hash_str(&mut hasher, item_digest_blake3);
    hash_str(&mut hasher, target.as_str());
    hash_str(&mut hasher, state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

/// 评估证据包逻辑纪元窗口状态。
#[must_use]
pub const fn evaluate_epoch_window(
    issued_epoch: u64,
    valid_until_epoch: u64,
    current_epoch: u64,
) -> AttestationEpochWindowStatus {
    if issued_epoch > valid_until_epoch {
        AttestationEpochWindowStatus::Inverted
    } else if current_epoch < issued_epoch {
        AttestationEpochWindowStatus::NotYetValid
    } else if current_epoch > valid_until_epoch {
        AttestationEpochWindowStatus::Expired
    } else {
        AttestationEpochWindowStatus::Active
    }
}

/// Mod 沙箱合规证据包与吊销审阅无头视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationViewModel {
    entries: BTreeMap<String, ModSandboxAttestationEntryInput>,
    revocation_list: ModSandboxRevocationListInput,
    current_epoch: u64,
    warn_threshold_bps: u32,
    filter: ModSandboxAttestationFilter,
    sort_order: ModSandboxAttestationSortOrder,
    selected_attestation_id: Option<String>,
    baseline_attestation_id: Option<String>,
    committed_dispositions: BTreeMap<String, AttestationDispositionTarget>,
    disposition_state: AttestationDispositionStateView,
    pending_intents: Vec<ModSandboxAttestationIntent>,
    view_revision: u64,
}

impl ModSandboxAttestationViewModel {
    /// 使用证据包集合、吊销清单与当前逻辑纪元创建视图模型。
    ///
    /// 内部使用 `BTreeMap` 并对违规项、标签与吊销集合做规范化排序去重，确保跨输入顺序完全确定。
    #[must_use]
    pub fn new(
        entries: Vec<ModSandboxAttestationEntryInput>,
        revocation_list: ModSandboxRevocationListInput,
        current_epoch: u64,
    ) -> Self {
        let mut map = BTreeMap::new();
        for entry in entries {
            let canonical = canonicalize_entry_input(entry);
            if !canonical.attestation_id.is_empty() {
                map.insert(canonical.attestation_id.clone(), canonical);
            }
        }
        Self {
            entries: map,
            revocation_list: revocation_list.canonicalized(),
            current_epoch,
            warn_threshold_bps: MOD_SANDBOX_ATTESTATION_DEFAULT_WARN_THRESHOLD_BPS,
            filter: ModSandboxAttestationFilter::default(),
            sort_order: ModSandboxAttestationSortOrder::default(),
            selected_attestation_id: None,
            baseline_attestation_id: None,
            committed_dispositions: BTreeMap::new(),
            disposition_state: AttestationDispositionStateView::default(),
            pending_intents: Vec::new(),
            view_revision: 0,
        }
    }

    /// 设置配额高水位告警阈值（bps）。
    #[must_use]
    pub fn with_warn_threshold_bps(mut self, threshold_bps: u32) -> Self {
        self.warn_threshold_bps = threshold_bps.min(MOD_SANDBOX_ATTESTATION_QUOTA_FULL_BPS);
        self
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回当前评估用的逻辑纪元。
    #[must_use]
    pub const fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// 返回当前待消费的外部业务意图只读切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[ModSandboxAttestationIntent] {
        &self.pending_intents
    }

    /// 取出并清空当前累积的全部待消费外部业务意图。
    pub fn drain_pending_intents(&mut self) -> Vec<ModSandboxAttestationIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 返回当前原始状态的域隔离 BLAKE3 摘要（与输入顺序无关）。
    #[must_use]
    pub fn state_digest_blake3(&self) -> String {
        compute_state_digest(self)
    }

    /// 投影生成当前只读审阅视图快照。
    #[must_use]
    pub fn snapshot(&self) -> ModSandboxAttestationView {
        let state_digest_blake3 = self.state_digest_blake3();
        let mut all_items: BTreeMap<String, ModSandboxAttestationItemView> = BTreeMap::new();
        let mut summary = ModSandboxAttestationSummary {
            total_count: u32::try_from(self.entries.len()).unwrap_or(u32::MAX),
            ..ModSandboxAttestationSummary::default()
        };

        for (id, entry) in &self.entries {
            let committed = self.committed_dispositions.get(id).copied();
            let projected = project_entry(
                entry,
                &self.revocation_list,
                self.current_epoch,
                self.warn_threshold_bps,
                committed,
            );
            match projected.compliance_status {
                AttestationComplianceStatus::Compliant => summary.compliant_count += 1,
                AttestationComplianceStatus::CompliantWithWarnings => {
                    summary.compliant_with_warnings_count += 1;
                }
                AttestationComplianceStatus::NonCompliant => summary.non_compliant_count += 1,
            }
            if projected.revocation.any_hit() {
                summary.revoked_count += 1;
            }
            if !projected.integrity_status.is_verified() {
                summary.integrity_issue_count += 1;
            }
            if projected.epoch_status != AttestationEpochWindowStatus::Active {
                summary.invalid_epoch_count += 1;
            }
            match projected.risk_level {
                AttestationRiskLevel::Critical => summary.critical_risk_count += 1,
                AttestationRiskLevel::High => summary.high_risk_count += 1,
                AttestationRiskLevel::Medium | AttestationRiskLevel::Low => {}
            }
            match projected.committed_disposition {
                Some(AttestationDispositionTarget::Approve) => summary.approved_count += 1,
                Some(AttestationDispositionTarget::Quarantine) => summary.quarantined_count += 1,
                Some(AttestationDispositionTarget::Reject) => summary.rejected_count += 1,
                None => {}
            }
            all_items.insert(id.clone(), projected);
        }

        let mut visible: Vec<ModSandboxAttestationItemView> = all_items
            .values()
            .filter(|item| matches_filter(item, &self.filter))
            .cloned()
            .collect();
        sort_items(&mut visible, self.sort_order);
        summary.visible_count = u32::try_from(visible.len()).unwrap_or(u32::MAX);

        let selected_detail = self
            .selected_attestation_id
            .as_ref()
            .and_then(|id| all_items.get(id).cloned());
        let version_diff = match (&self.baseline_attestation_id, &selected_detail) {
            (Some(base_id), Some(target_item)) => all_items
                .get(base_id)
                .map(|base_item| build_version_diff(base_item, target_item)),
            _ => None,
        };

        let mut view = ModSandboxAttestationView {
            schema_version: MOD_SANDBOX_ATTESTATION_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            current_epoch: self.current_epoch,
            revocation_list_version: self.revocation_list.list_version,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            selected_attestation_id: self.selected_attestation_id.clone(),
            baseline_attestation_id: self.baseline_attestation_id.clone(),
            summary,
            items: visible,
            selected_detail,
            version_diff,
            disposition_state: self.disposition_state.clone(),
            state_digest_blake3,
            view_digest_blake3: String::new(),
        };
        view.view_digest_blake3 = compute_view_digest(&view);
        view
    }

    /// 纯函数式派发操作：不修改原实例，返回更新后的新视图模型与操作回报。
    pub fn with_action(
        &self,
        action: ModSandboxAttestationAction,
    ) -> Result<(Self, ModSandboxAttestationActionOutcome), ModSandboxAttestationError> {
        let mut next = self.clone();
        let outcome = next.dispatch(action)?;
        Ok((next, outcome))
    }

    /// 原地派发审阅或处置操作指令。
    pub fn dispatch(
        &mut self,
        action: ModSandboxAttestationAction,
    ) -> Result<ModSandboxAttestationActionOutcome, ModSandboxAttestationError> {
        let mut changed = false;
        let mut emitted_intent = None;

        match action {
            ModSandboxAttestationAction::SelectAttestation { attestation_id } => {
                if let Some(ref id) = attestation_id
                    && !self.entries.contains_key(id)
                {
                    return Err(ModSandboxAttestationError::AttestationNotFound {
                        attestation_id: id.clone(),
                    });
                }
                if self.selected_attestation_id != attestation_id {
                    self.selected_attestation_id = attestation_id;
                    changed = true;
                }
            }
            ModSandboxAttestationAction::SetDiffBaseline { attestation_id } => {
                if let Some(ref id) = attestation_id
                    && !self.entries.contains_key(id)
                {
                    return Err(ModSandboxAttestationError::AttestationNotFound {
                        attestation_id: id.clone(),
                    });
                }
                if self.baseline_attestation_id != attestation_id {
                    self.baseline_attestation_id = attestation_id;
                    changed = true;
                }
            }
            ModSandboxAttestationAction::SetFilter { filter } => {
                let normalized = normalize_filter(filter);
                if self.filter != normalized {
                    self.filter = normalized;
                    changed = true;
                }
            }
            ModSandboxAttestationAction::ResetFilter => {
                let default_filter = ModSandboxAttestationFilter::default();
                if self.filter != default_filter {
                    self.filter = default_filter;
                    changed = true;
                }
            }
            ModSandboxAttestationAction::SetSortOrder { sort_order } => {
                if self.sort_order != sort_order {
                    self.sort_order = sort_order;
                    changed = true;
                }
            }
            ModSandboxAttestationAction::SetCurrentEpoch { current_epoch } => {
                if self.current_epoch != current_epoch {
                    self.current_epoch = current_epoch;
                    self.invalidate_stale_confirmation_if_needed();
                    changed = true;
                }
            }
            ModSandboxAttestationAction::UpdateRevocationList { revocation_list } => {
                let canonical = revocation_list.canonicalized();
                if self.revocation_list != canonical {
                    self.revocation_list = canonical;
                    self.invalidate_stale_confirmation_if_needed();
                    changed = true;
                }
            }
            ModSandboxAttestationAction::PreviewDisposition {
                attestation_id,
                target,
                reason,
            } => {
                let projected = self.project_by_id(&attestation_id)?;
                if target == AttestationDispositionTarget::Approve && !projected.approval_allowed {
                    return Err(ModSandboxAttestationError::ApprovalBlocked {
                        attestation_id,
                        reasons: projected.approval_block_reasons,
                    });
                }
                self.selected_attestation_id = Some(attestation_id.clone());
                self.disposition_state = AttestationDispositionStateView {
                    phase: AttestationReviewPhase::Previewed,
                    target_attestation_id: Some(attestation_id),
                    target_disposition: Some(target),
                    confirmation_token: None,
                    reason: normalize_optional_text(reason),
                    approval_blocked: !projected.approval_allowed,
                    block_reasons: projected.approval_block_reasons,
                };
                changed = true;
            }
            ModSandboxAttestationAction::RequestDispositionConfirmation => {
                if self.disposition_state.phase != AttestationReviewPhase::Previewed {
                    return Err(ModSandboxAttestationError::InvalidReviewTransition {
                        current_phase: self.disposition_state.phase,
                        expected: "previewed",
                    });
                }
                let Some(target_id) = self.disposition_state.target_attestation_id.clone() else {
                    return Err(ModSandboxAttestationError::InvalidReviewTransition {
                        current_phase: self.disposition_state.phase,
                        expected: "previewed with target_attestation_id",
                    });
                };
                let Some(target_disp) = self.disposition_state.target_disposition else {
                    return Err(ModSandboxAttestationError::InvalidReviewTransition {
                        current_phase: self.disposition_state.phase,
                        expected: "previewed with target_disposition",
                    });
                };
                let projected = self.project_by_id(&target_id)?;
                if target_disp == AttestationDispositionTarget::Approve
                    && !projected.approval_allowed
                {
                    self.disposition_state.approval_blocked = true;
                    self.disposition_state.block_reasons = projected.approval_block_reasons.clone();
                    return Err(ModSandboxAttestationError::ApprovalBlocked {
                        attestation_id: target_id,
                        reasons: projected.approval_block_reasons,
                    });
                }
                let state_digest = self.state_digest_blake3();
                let token = compute_attestation_disposition_confirmation_token(
                    &target_id,
                    &projected.item_digest_blake3,
                    target_disp,
                    &state_digest,
                );
                self.disposition_state.phase = AttestationReviewPhase::AwaitingConfirmation;
                self.disposition_state.confirmation_token = Some(token);
                self.disposition_state.approval_blocked = !projected.approval_allowed;
                self.disposition_state.block_reasons = projected.approval_block_reasons;
                changed = true;
            }
            ModSandboxAttestationAction::ConfirmDisposition { confirmation_token } => {
                if self.disposition_state.phase != AttestationReviewPhase::AwaitingConfirmation {
                    return Err(ModSandboxAttestationError::InvalidReviewTransition {
                        current_phase: self.disposition_state.phase,
                        expected: "awaiting_confirmation",
                    });
                }
                let expected_token = self
                    .disposition_state
                    .confirmation_token
                    .as_deref()
                    .unwrap_or("");
                if confirmation_token.trim() != expected_token || expected_token.is_empty() {
                    return Err(ModSandboxAttestationError::InvalidConfirmationToken {
                        provided: confirmation_token,
                    });
                }
                let Some(target_id) = self.disposition_state.target_attestation_id.clone() else {
                    return Err(ModSandboxAttestationError::InvalidReviewTransition {
                        current_phase: self.disposition_state.phase,
                        expected: "awaiting_confirmation with target_attestation_id",
                    });
                };
                let Some(target_disp) = self.disposition_state.target_disposition else {
                    return Err(ModSandboxAttestationError::InvalidReviewTransition {
                        current_phase: self.disposition_state.phase,
                        expected: "awaiting_confirmation with target_disposition",
                    });
                };
                let projected = self.project_by_id(&target_id)?;
                if target_disp == AttestationDispositionTarget::Approve
                    && !projected.approval_allowed
                {
                    self.disposition_state.approval_blocked = true;
                    self.disposition_state.block_reasons = projected.approval_block_reasons.clone();
                    return Err(ModSandboxAttestationError::ApprovalBlocked {
                        attestation_id: target_id,
                        reasons: projected.approval_block_reasons,
                    });
                }
                let next_phase = match target_disp {
                    AttestationDispositionTarget::Approve => AttestationReviewPhase::Approved,
                    AttestationDispositionTarget::Quarantine => AttestationReviewPhase::Quarantined,
                    AttestationDispositionTarget::Reject => AttestationReviewPhase::Rejected,
                };
                self.committed_dispositions
                    .insert(target_id.clone(), target_disp);
                self.disposition_state.phase = next_phase;
                let intent = ModSandboxAttestationIntent::CommitDisposition {
                    attestation_id: target_id,
                    mod_id: projected.mod_id,
                    disposition: target_disp,
                    confirmation_token: expected_token.to_string(),
                    reason: self.disposition_state.reason.clone(),
                    item_digest_blake3: projected.item_digest_blake3,
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);
                changed = true;
            }
            ModSandboxAttestationAction::CancelDisposition => match self.disposition_state.phase {
                AttestationReviewPhase::Previewed
                | AttestationReviewPhase::AwaitingConfirmation => {
                    self.disposition_state.phase = AttestationReviewPhase::Cancelled;
                    self.disposition_state.confirmation_token = None;
                    changed = true;
                }
                AttestationReviewPhase::Idle | AttestationReviewPhase::Cancelled => {}
                other => {
                    return Err(ModSandboxAttestationError::InvalidReviewTransition {
                        current_phase: other,
                        expected: "previewed or awaiting_confirmation",
                    });
                }
            },
            ModSandboxAttestationAction::ResetDispositionReview => {
                let idle = AttestationDispositionStateView::default();
                if self.disposition_state != idle {
                    self.disposition_state = idle;
                    changed = true;
                }
            }
        }

        if changed {
            self.view_revision = self.view_revision.saturating_add(1);
        }

        Ok(ModSandboxAttestationActionOutcome {
            changed,
            view_revision: self.view_revision,
            phase: self.disposition_state.phase,
            confirmation_token: self.disposition_state.confirmation_token.clone(),
            emitted_intent,
        })
    }

    fn project_by_id(
        &self,
        attestation_id: &str,
    ) -> Result<ModSandboxAttestationItemView, ModSandboxAttestationError> {
        let Some(entry) = self.entries.get(attestation_id) else {
            return Err(ModSandboxAttestationError::AttestationNotFound {
                attestation_id: attestation_id.to_string(),
            });
        };
        let committed = self.committed_dispositions.get(attestation_id).copied();
        Ok(project_entry(
            entry,
            &self.revocation_list,
            self.current_epoch,
            self.warn_threshold_bps,
            committed,
        ))
    }

    fn invalidate_stale_confirmation_if_needed(&mut self) {
        if self.disposition_state.phase == AttestationReviewPhase::AwaitingConfirmation {
            // 当纪元或吊销清单变化时，既有令牌绑定旧状态摘要，需退回 Previewed 重新确认。
            self.disposition_state.phase = AttestationReviewPhase::Previewed;
            self.disposition_state.confirmation_token = None;
        }
        if let Some(ref target_id) = self.disposition_state.target_attestation_id
            && let Ok(projected) = self.project_by_id(target_id)
        {
            self.disposition_state.approval_blocked = !projected.approval_allowed;
            self.disposition_state.block_reasons = projected.approval_block_reasons;
        }
    }
}

fn canonicalize_entry_input(
    mut entry: ModSandboxAttestationEntryInput,
) -> ModSandboxAttestationEntryInput {
    entry.attestation_id = entry.attestation_id.trim().to_string();
    entry.mod_id = entry.mod_id.trim().to_string();
    entry.mod_version = entry.mod_version.trim().to_string();
    entry.issuer_id = entry.issuer_id.trim().to_string();
    entry.policy_digest_blake3 = entry.policy_digest_blake3.trim().to_ascii_lowercase();
    entry.package_digest_blake3 = entry.package_digest_blake3.trim().to_ascii_lowercase();
    entry.audit_report_digest_blake3 = entry.audit_report_digest_blake3.trim().to_ascii_lowercase();
    entry.attestation_digest_blake3 = entry.attestation_digest_blake3.trim().to_ascii_lowercase();

    for v in &mut entry.violations {
        v.code = v.code.trim().to_string();
        v.path = v.path.trim().to_string();
        v.detail = v.detail.trim().to_string();
    }
    entry.violations.sort();
    entry.violations.dedup();

    let tag_set: BTreeSet<String> = entry
        .tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    entry.tags = tag_set.into_iter().collect();
    entry
}

fn normalize_filter(mut filter: ModSandboxAttestationFilter) -> ModSandboxAttestationFilter {
    filter.issuer_id = normalize_optional_text(filter.issuer_id);
    filter.keyword = filter.keyword.trim().to_string();
    filter
}

fn normalize_optional_text(input: Option<String>) -> Option<String> {
    input.and_then(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn evaluate_revocation(
    entry: &ModSandboxAttestationEntryInput,
    revocation_list: &ModSandboxRevocationListInput,
) -> AttestationRevocationHitView {
    let attestation_digest_hit = revocation_list
        .revoked_attestation_digests
        .contains(&entry.attestation_digest_blake3);
    let package_digest_hit = revocation_list
        .revoked_package_digests
        .contains(&entry.package_digest_blake3);
    let mod_id_hit = revocation_list.revoked_mod_ids.contains(&entry.mod_id);
    let issuer_hit = revocation_list.revoked_issuers.contains(&entry.issuer_id);

    let mut hit_channels = Vec::new();
    let mut matched_reason = None;

    if attestation_digest_hit {
        hit_channels.push(AttestationRevocationChannel::AttestationDigest);
        if matched_reason.is_none() {
            matched_reason = revocation_list
                .revocation_reasons
                .get(&entry.attestation_digest_blake3)
                .cloned();
        }
    }
    if package_digest_hit {
        hit_channels.push(AttestationRevocationChannel::PackageDigest);
        if matched_reason.is_none() {
            matched_reason = revocation_list
                .revocation_reasons
                .get(&entry.package_digest_blake3)
                .cloned();
        }
    }
    if mod_id_hit {
        hit_channels.push(AttestationRevocationChannel::ModId);
        if matched_reason.is_none() {
            matched_reason = revocation_list
                .revocation_reasons
                .get(&entry.mod_id)
                .cloned();
        }
    }
    if issuer_hit {
        hit_channels.push(AttestationRevocationChannel::Issuer);
        if matched_reason.is_none() {
            matched_reason = revocation_list
                .revocation_reasons
                .get(&entry.issuer_id)
                .cloned();
        }
    }

    AttestationRevocationHitView {
        attestation_digest_hit,
        package_digest_hit,
        mod_id_hit,
        issuer_hit,
        hit_channels,
        matched_reason,
    }
}

fn project_entry(
    entry: &ModSandboxAttestationEntryInput,
    revocation_list: &ModSandboxRevocationListInput,
    current_epoch: u64,
    warn_threshold_bps: u32,
    committed_disposition: Option<AttestationDispositionTarget>,
) -> ModSandboxAttestationItemView {
    let epoch_status =
        evaluate_epoch_window(entry.issued_epoch, entry.valid_until_epoch, current_epoch);
    let revocation = evaluate_revocation(entry, revocation_list);

    let mut warning_count = 0u32;
    let mut blocker_count = 0u32;
    for v in &entry.violations {
        match v.severity {
            AttestationViolationSeverity::Warning => warning_count += 1,
            AttestationViolationSeverity::Blocker => blocker_count += 1,
        }
    }

    let mut approval_block_reasons = Vec::new();
    if !entry.integrity_status.is_verified() {
        approval_block_reasons.push(format!("integrity:{}", entry.integrity_status.as_str()));
    }
    for ch in &revocation.hit_channels {
        approval_block_reasons.push(format!("revoked:{}", ch.as_str()));
    }
    if epoch_status != AttestationEpochWindowStatus::Active {
        approval_block_reasons.push(format!("epoch:{}", epoch_status.as_str()));
    }
    if entry.verdict == AttestationAuditVerdict::Block {
        approval_block_reasons.push("verdict:block".to_string());
    }
    if blocker_count > 0 {
        approval_block_reasons.push(format!("blockers:{blocker_count}"));
    }

    let approval_allowed = approval_block_reasons.is_empty();
    let compliance_status = if !approval_allowed {
        AttestationComplianceStatus::NonCompliant
    } else if entry.verdict == AttestationAuditVerdict::Warn
        || warning_count > 0
        || entry.utilization.peak_utilization_bps >= warn_threshold_bps
    {
        AttestationComplianceStatus::CompliantWithWarnings
    } else {
        AttestationComplianceStatus::Compliant
    };

    let risk_level = if revocation.any_hit() || !entry.integrity_status.is_verified() {
        AttestationRiskLevel::Critical
    } else if entry.verdict == AttestationAuditVerdict::Block
        || blocker_count > 0
        || epoch_status != AttestationEpochWindowStatus::Active
    {
        AttestationRiskLevel::High
    } else if compliance_status == AttestationComplianceStatus::CompliantWithWarnings {
        AttestationRiskLevel::Medium
    } else {
        AttestationRiskLevel::Low
    };

    let mut item = ModSandboxAttestationItemView {
        attestation_id: entry.attestation_id.clone(),
        mod_id: entry.mod_id.clone(),
        mod_version: entry.mod_version.clone(),
        package_kind: entry.package_kind,
        issuer_id: entry.issuer_id.clone(),
        issued_epoch: entry.issued_epoch,
        valid_until_epoch: entry.valid_until_epoch,
        epoch_status,
        policy_preset: entry.policy_preset,
        policy_digest_blake3: entry.policy_digest_blake3.clone(),
        package_digest_blake3: entry.package_digest_blake3.clone(),
        audit_report_digest_blake3: entry.audit_report_digest_blake3.clone(),
        attestation_digest_blake3: entry.attestation_digest_blake3.clone(),
        integrity_status: entry.integrity_status,
        verdict: entry.verdict,
        revocation,
        compliance_status,
        risk_level,
        utilization: entry.utilization.clone(),
        warning_count,
        blocker_count,
        violations: entry.violations.clone(),
        tags: entry.tags.clone(),
        approval_allowed,
        approval_block_reasons,
        committed_disposition,
        item_digest_blake3: String::new(),
    };
    item.item_digest_blake3 = compute_item_digest(&item);
    item
}

fn matches_filter(
    item: &ModSandboxAttestationItemView,
    filter: &ModSandboxAttestationFilter,
) -> bool {
    if let Some(expected) = filter.compliance_status
        && item.compliance_status != expected
    {
        return false;
    }
    if let Some(min_risk) = filter.min_risk_level
        && item.risk_level.severity_rank() < min_risk.severity_rank()
    {
        return false;
    }
    if filter.revocation_hit_only && !item.revocation.any_hit() {
        return false;
    }
    if let Some(ch) = filter.revocation_channel
        && !item.revocation.hit_channels.contains(&ch)
    {
        return false;
    }
    if filter.integrity_issue_only && item.integrity_status.is_verified() {
        return false;
    }
    if let Some(ref issuer) = filter.issuer_id
        && item.issuer_id != *issuer
    {
        return false;
    }
    if !filter.keyword.is_empty() {
        let needle = filter.keyword.to_ascii_lowercase();
        let hay_hit = item.attestation_id.to_ascii_lowercase().contains(&needle)
            || item.mod_id.to_ascii_lowercase().contains(&needle)
            || item.mod_version.to_ascii_lowercase().contains(&needle)
            || item.issuer_id.to_ascii_lowercase().contains(&needle)
            || item
                .tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(&needle))
            || item.violations.iter().any(|v| {
                v.code.to_ascii_lowercase().contains(&needle)
                    || v.path.to_ascii_lowercase().contains(&needle)
                    || v.detail.to_ascii_lowercase().contains(&needle)
            });
        if !hay_hit {
            return false;
        }
    }
    true
}

fn sort_items(items: &mut [ModSandboxAttestationItemView], order: ModSandboxAttestationSortOrder) {
    items.sort_by(|a, b| match order {
        ModSandboxAttestationSortOrder::RiskDescThenIdAsc => b
            .risk_level
            .severity_rank()
            .cmp(&a.risk_level.severity_rank())
            .then_with(|| a.attestation_id.cmp(&b.attestation_id)),
        ModSandboxAttestationSortOrder::IdAsc => a.attestation_id.cmp(&b.attestation_id),
        ModSandboxAttestationSortOrder::IssuedEpochDescThenIdAsc => b
            .issued_epoch
            .cmp(&a.issued_epoch)
            .then_with(|| a.attestation_id.cmp(&b.attestation_id)),
        ModSandboxAttestationSortOrder::ValidUntilAscThenIdAsc => a
            .valid_until_epoch
            .cmp(&b.valid_until_epoch)
            .then_with(|| a.attestation_id.cmp(&b.attestation_id)),
        ModSandboxAttestationSortOrder::PeakQuotaDescThenIdAsc => b
            .utilization
            .peak_utilization_bps
            .cmp(&a.utilization.peak_utilization_bps)
            .then_with(|| a.attestation_id.cmp(&b.attestation_id)),
        ModSandboxAttestationSortOrder::ViolationCountDescThenIdAsc => {
            let a_total = a.blocker_count.saturating_add(a.warning_count);
            let b_total = b.blocker_count.saturating_add(b.warning_count);
            b_total
                .cmp(&a_total)
                .then_with(|| b.blocker_count.cmp(&a.blocker_count))
                .then_with(|| a.attestation_id.cmp(&b.attestation_id))
        }
    });
}

fn build_version_diff(
    baseline: &ModSandboxAttestationItemView,
    target: &ModSandboxAttestationItemView,
) -> ModSandboxAttestationDiffView {
    let base_codes: BTreeSet<&str> = baseline
        .violations
        .iter()
        .map(|v| v.code.as_str())
        .collect();
    let target_codes: BTreeSet<&str> = target.violations.iter().map(|v| v.code.as_str()).collect();
    let added_violation_codes: Vec<String> = target_codes
        .difference(&base_codes)
        .map(|s| (*s).to_string())
        .collect();
    let removed_violation_codes: Vec<String> = base_codes
        .difference(&target_codes)
        .map(|s| (*s).to_string())
        .collect();

    let base_tags: BTreeSet<&str> = baseline.tags.iter().map(String::as_str).collect();
    let target_tags: BTreeSet<&str> = target.tags.iter().map(String::as_str).collect();
    let added_tags: Vec<String> = target_tags
        .difference(&base_tags)
        .map(|s| (*s).to_string())
        .collect();
    let removed_tags: Vec<String> = base_tags
        .difference(&target_tags)
        .map(|s| (*s).to_string())
        .collect();

    let base_rev: BTreeSet<AttestationRevocationChannel> =
        baseline.revocation.hit_channels.iter().copied().collect();
    let target_rev: BTreeSet<AttestationRevocationChannel> =
        target.revocation.hit_channels.iter().copied().collect();
    let newly_revoked_channels: Vec<AttestationRevocationChannel> =
        target_rev.difference(&base_rev).copied().collect();
    let cleared_revoked_channels: Vec<AttestationRevocationChannel> =
        base_rev.difference(&target_rev).copied().collect();

    let mut diff = ModSandboxAttestationDiffView {
        baseline_attestation_id: baseline.attestation_id.clone(),
        target_attestation_id: target.attestation_id.clone(),
        mod_id_changed: baseline.mod_id != target.mod_id,
        version_changed: baseline.mod_version != target.mod_version,
        issuer_changed: baseline.issuer_id != target.issuer_id,
        policy_preset_changed: baseline.policy_preset != target.policy_preset,
        policy_digest_changed: baseline.policy_digest_blake3 != target.policy_digest_blake3,
        package_digest_changed: baseline.package_digest_blake3 != target.package_digest_blake3,
        audit_report_digest_changed: baseline.audit_report_digest_blake3
            != target.audit_report_digest_blake3,
        issued_epoch_delta: saturating_diff_u64(target.issued_epoch, baseline.issued_epoch),
        valid_until_epoch_delta: saturating_diff_u64(
            target.valid_until_epoch,
            baseline.valid_until_epoch,
        ),
        peak_quota_bps_delta: saturating_diff_u32(
            target.utilization.peak_utilization_bps,
            baseline.utilization.peak_utilization_bps,
        ),
        warning_count_delta: saturating_diff_u32(target.warning_count, baseline.warning_count),
        blocker_count_delta: saturating_diff_u32(target.blocker_count, baseline.blocker_count),
        added_violation_codes,
        removed_violation_codes,
        added_tags,
        removed_tags,
        newly_revoked_channels,
        cleared_revoked_channels,
        diff_digest_blake3: String::new(),
    };
    diff.diff_digest_blake3 = compute_diff_digest(&diff);
    diff
}

fn saturating_diff_u64(target: u64, baseline: u64) -> i64 {
    match target.cmp(&baseline) {
        Ordering::Greater => i64::try_from(target - baseline).unwrap_or(i64::MAX),
        Ordering::Less => {
            let mag = baseline - target;
            i64::try_from(mag).map(|v| -v).unwrap_or(i64::MIN)
        }
        Ordering::Equal => 0,
    }
}

fn saturating_diff_u32(target: u32, baseline: u32) -> i32 {
    let diff = i64::from(target) - i64::from(baseline);
    i32::try_from(diff).unwrap_or(if diff < 0 { i32::MIN } else { i32::MAX })
}

// ============================================================================
// 域隔离 BLAKE3 摘要计算
// ============================================================================

fn hash_u16(hasher: &mut Blake3Hasher, v: u16) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_u32(hasher: &mut Blake3Hasher, v: u32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_i32(hasher: &mut Blake3Hasher, v: i32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut Blake3Hasher, v: u64) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_i64(hasher: &mut Blake3Hasher, v: i64) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_bool(hasher: &mut Blake3Hasher, v: bool) {
    hasher.write_bytes(&[u8::from(v)]);
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hash_u64(hasher, s.len() as u64);
    hasher.write_bytes(s.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(val) => {
            hash_bool(hasher, true);
            hash_str(hasher, val);
        }
        None => hash_bool(hasher, false),
    }
}

fn hash_utilization(hasher: &mut Blake3Hasher, u: &AttestationQuotaUtilizationView) {
    hash_u32(hasher, u.file_count);
    hash_u32(hasher, u.max_file_count);
    hash_u32(hasher, u.file_count_bps);
    hash_u64(hasher, u.total_bytes);
    hash_u64(hasher, u.max_total_bytes);
    hash_u32(hasher, u.total_bytes_bps);
    hash_u64(hasher, u.largest_file_bytes);
    hash_u64(hasher, u.max_single_file_bytes);
    hash_u32(hasher, u.largest_file_bps);
    hash_u16(hasher, u.max_observed_path_depth);
    hash_u16(hasher, u.max_allowed_path_depth);
    hash_u32(hasher, u.override_entry_count);
    hash_u32(hasher, u.override_ratio_bps);
    hash_u32(hasher, u.max_override_ratio_bps);
    hash_u32(hasher, u.peak_utilization_bps);
}

fn compute_state_digest(vm: &ModSandboxAttestationViewModel) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_STATE_DIGEST_DOMAIN);
    hash_u32(&mut hasher, MOD_SANDBOX_ATTESTATION_VIEW_SCHEMA_VERSION);
    hash_u64(&mut hasher, vm.current_epoch);
    hash_u32(&mut hasher, vm.warn_threshold_bps);
    hash_u64(&mut hasher, vm.revocation_list.list_version);
    hash_u64(
        &mut hasher,
        vm.revocation_list.revoked_attestation_digests.len() as u64,
    );
    for d in &vm.revocation_list.revoked_attestation_digests {
        hash_str(&mut hasher, d);
    }
    hash_u64(
        &mut hasher,
        vm.revocation_list.revoked_package_digests.len() as u64,
    );
    for d in &vm.revocation_list.revoked_package_digests {
        hash_str(&mut hasher, d);
    }
    hash_u64(&mut hasher, vm.revocation_list.revoked_mod_ids.len() as u64);
    for m in &vm.revocation_list.revoked_mod_ids {
        hash_str(&mut hasher, m);
    }
    hash_u64(&mut hasher, vm.revocation_list.revoked_issuers.len() as u64);
    for i in &vm.revocation_list.revoked_issuers {
        hash_str(&mut hasher, i);
    }
    hash_u64(
        &mut hasher,
        vm.revocation_list.revocation_reasons.len() as u64,
    );
    for (k, v) in &vm.revocation_list.revocation_reasons {
        hash_str(&mut hasher, k);
        hash_str(&mut hasher, v);
    }

    hash_u64(&mut hasher, vm.entries.len() as u64);
    for entry in vm.entries.values() {
        hash_str(&mut hasher, &entry.attestation_id);
        hash_str(&mut hasher, &entry.mod_id);
        hash_str(&mut hasher, &entry.mod_version);
        hash_str(&mut hasher, entry.package_kind.as_str());
        hash_str(&mut hasher, &entry.issuer_id);
        hash_u64(&mut hasher, entry.issued_epoch);
        hash_u64(&mut hasher, entry.valid_until_epoch);
        hash_str(&mut hasher, entry.policy_preset.as_str());
        hash_str(&mut hasher, &entry.policy_digest_blake3);
        hash_str(&mut hasher, &entry.package_digest_blake3);
        hash_str(&mut hasher, &entry.audit_report_digest_blake3);
        hash_str(&mut hasher, &entry.attestation_digest_blake3);
        hash_str(&mut hasher, entry.integrity_status.as_str());
        hash_str(&mut hasher, entry.verdict.as_str());
        hash_utilization(&mut hasher, &entry.utilization);
        hash_u64(&mut hasher, entry.violations.len() as u64);
        for v in &entry.violations {
            hash_str(&mut hasher, &v.code);
            hash_str(&mut hasher, v.severity.as_str());
            hash_str(&mut hasher, &v.path);
            hash_str(&mut hasher, &v.detail);
        }
        hash_u64(&mut hasher, entry.tags.len() as u64);
        for t in &entry.tags {
            hash_str(&mut hasher, t);
        }
    }

    hash_u64(&mut hasher, vm.committed_dispositions.len() as u64);
    for (k, disp) in &vm.committed_dispositions {
        hash_str(&mut hasher, k);
        hash_str(&mut hasher, disp.as_str());
    }

    hash_to_hex(&hasher.finalize())
}

fn compute_item_digest(item: &ModSandboxAttestationItemView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_ITEM_DIGEST_DOMAIN);
    hash_str(&mut hasher, &item.attestation_id);
    hash_str(&mut hasher, &item.mod_id);
    hash_str(&mut hasher, &item.mod_version);
    hash_str(&mut hasher, item.package_kind.as_str());
    hash_str(&mut hasher, &item.issuer_id);
    hash_u64(&mut hasher, item.issued_epoch);
    hash_u64(&mut hasher, item.valid_until_epoch);
    hash_str(&mut hasher, item.epoch_status.as_str());
    hash_str(&mut hasher, item.policy_preset.as_str());
    hash_str(&mut hasher, &item.policy_digest_blake3);
    hash_str(&mut hasher, &item.package_digest_blake3);
    hash_str(&mut hasher, &item.audit_report_digest_blake3);
    hash_str(&mut hasher, &item.attestation_digest_blake3);
    hash_str(&mut hasher, item.integrity_status.as_str());
    hash_str(&mut hasher, item.verdict.as_str());
    hash_bool(&mut hasher, item.revocation.attestation_digest_hit);
    hash_bool(&mut hasher, item.revocation.package_digest_hit);
    hash_bool(&mut hasher, item.revocation.mod_id_hit);
    hash_bool(&mut hasher, item.revocation.issuer_hit);
    hash_u64(&mut hasher, item.revocation.hit_channels.len() as u64);
    for ch in &item.revocation.hit_channels {
        hash_str(&mut hasher, ch.as_str());
    }
    hash_opt_str(&mut hasher, item.revocation.matched_reason.as_deref());
    hash_str(&mut hasher, item.compliance_status.as_str());
    hash_str(&mut hasher, item.risk_level.as_str());
    hash_utilization(&mut hasher, &item.utilization);
    hash_u32(&mut hasher, item.warning_count);
    hash_u32(&mut hasher, item.blocker_count);
    hash_u64(&mut hasher, item.violations.len() as u64);
    for v in &item.violations {
        hash_str(&mut hasher, &v.code);
        hash_str(&mut hasher, v.severity.as_str());
        hash_str(&mut hasher, &v.path);
        hash_str(&mut hasher, &v.detail);
    }
    hash_u64(&mut hasher, item.tags.len() as u64);
    for t in &item.tags {
        hash_str(&mut hasher, t);
    }
    hash_bool(&mut hasher, item.approval_allowed);
    hash_u64(&mut hasher, item.approval_block_reasons.len() as u64);
    for r in &item.approval_block_reasons {
        hash_str(&mut hasher, r);
    }
    hash_opt_str(
        &mut hasher,
        item.committed_disposition
            .map(AttestationDispositionTarget::as_str),
    );
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_digest(diff: &ModSandboxAttestationDiffView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, &diff.baseline_attestation_id);
    hash_str(&mut hasher, &diff.target_attestation_id);
    hash_bool(&mut hasher, diff.mod_id_changed);
    hash_bool(&mut hasher, diff.version_changed);
    hash_bool(&mut hasher, diff.issuer_changed);
    hash_bool(&mut hasher, diff.policy_preset_changed);
    hash_bool(&mut hasher, diff.policy_digest_changed);
    hash_bool(&mut hasher, diff.package_digest_changed);
    hash_bool(&mut hasher, diff.audit_report_digest_changed);
    hash_i64(&mut hasher, diff.issued_epoch_delta);
    hash_i64(&mut hasher, diff.valid_until_epoch_delta);
    hash_i32(&mut hasher, diff.peak_quota_bps_delta);
    hash_i32(&mut hasher, diff.warning_count_delta);
    hash_i32(&mut hasher, diff.blocker_count_delta);
    hash_u64(&mut hasher, diff.added_violation_codes.len() as u64);
    for c in &diff.added_violation_codes {
        hash_str(&mut hasher, c);
    }
    hash_u64(&mut hasher, diff.removed_violation_codes.len() as u64);
    for c in &diff.removed_violation_codes {
        hash_str(&mut hasher, c);
    }
    hash_u64(&mut hasher, diff.added_tags.len() as u64);
    for t in &diff.added_tags {
        hash_str(&mut hasher, t);
    }
    hash_u64(&mut hasher, diff.removed_tags.len() as u64);
    for t in &diff.removed_tags {
        hash_str(&mut hasher, t);
    }
    hash_u64(&mut hasher, diff.newly_revoked_channels.len() as u64);
    for ch in &diff.newly_revoked_channels {
        hash_str(&mut hasher, ch.as_str());
    }
    hash_u64(&mut hasher, diff.cleared_revoked_channels.len() as u64);
    for ch in &diff.cleared_revoked_channels {
        hash_str(&mut hasher, ch.as_str());
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_view_digest(view: &ModSandboxAttestationView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_VIEW_DIGEST_DOMAIN);
    hash_u32(&mut hasher, view.schema_version);
    hash_u64(&mut hasher, view.view_revision);
    hash_u64(&mut hasher, view.current_epoch);
    hash_u64(&mut hasher, view.revocation_list_version);
    hash_opt_str(
        &mut hasher,
        view.filter
            .compliance_status
            .map(AttestationComplianceStatus::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter.min_risk_level.map(AttestationRiskLevel::as_str),
    );
    hash_bool(&mut hasher, view.filter.revocation_hit_only);
    hash_opt_str(
        &mut hasher,
        view.filter
            .revocation_channel
            .map(AttestationRevocationChannel::as_str),
    );
    hash_bool(&mut hasher, view.filter.integrity_issue_only);
    hash_opt_str(&mut hasher, view.filter.issuer_id.as_deref());
    hash_str(&mut hasher, &view.filter.keyword);
    hash_str(&mut hasher, view.sort_order.as_str());
    hash_opt_str(&mut hasher, view.selected_attestation_id.as_deref());
    hash_opt_str(&mut hasher, view.baseline_attestation_id.as_deref());
    hash_u32(&mut hasher, view.summary.total_count);
    hash_u32(&mut hasher, view.summary.visible_count);
    hash_u32(&mut hasher, view.summary.compliant_count);
    hash_u32(&mut hasher, view.summary.compliant_with_warnings_count);
    hash_u32(&mut hasher, view.summary.non_compliant_count);
    hash_u32(&mut hasher, view.summary.revoked_count);
    hash_u32(&mut hasher, view.summary.integrity_issue_count);
    hash_u32(&mut hasher, view.summary.invalid_epoch_count);
    hash_u32(&mut hasher, view.summary.critical_risk_count);
    hash_u32(&mut hasher, view.summary.high_risk_count);
    hash_u32(&mut hasher, view.summary.approved_count);
    hash_u32(&mut hasher, view.summary.quarantined_count);
    hash_u32(&mut hasher, view.summary.rejected_count);
    hash_u64(&mut hasher, view.items.len() as u64);
    for item in &view.items {
        hash_str(&mut hasher, &item.item_digest_blake3);
    }
    hash_opt_str(
        &mut hasher,
        view.selected_detail
            .as_ref()
            .map(|d| d.item_digest_blake3.as_str()),
    );
    hash_opt_str(
        &mut hasher,
        view.version_diff
            .as_ref()
            .map(|d| d.diff_digest_blake3.as_str()),
    );
    hash_str(&mut hasher, view.disposition_state.phase.as_str());
    hash_opt_str(
        &mut hasher,
        view.disposition_state.target_attestation_id.as_deref(),
    );
    hash_opt_str(
        &mut hasher,
        view.disposition_state
            .target_disposition
            .map(AttestationDispositionTarget::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.disposition_state.confirmation_token.as_deref(),
    );
    hash_opt_str(&mut hasher, view.disposition_state.reason.as_deref());
    hash_bool(&mut hasher, view.disposition_state.approval_blocked);
    hash_u64(
        &mut hasher,
        view.disposition_state.block_reasons.len() as u64,
    );
    for r in &view.disposition_state.block_reasons {
        hash_str(&mut hasher, r);
    }
    hash_str(&mut hasher, &view.state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

// ============================================================================
// 规范化只读导出（摘要文本、JSON、RON，均提供 *_into 缓冲复用）
// ============================================================================

/// 将视图快照格式化为紧凑只读审阅摘要文本。
#[must_use]
pub fn format_mod_sandbox_attestation_summary(view: &ModSandboxAttestationView) -> String {
    let mut out = String::with_capacity(512);
    format_mod_sandbox_attestation_summary_into(view, &mut out);
    out
}

/// 将视图快照格式化为紧凑只读审阅摘要文本并复用目标缓冲区。
pub fn format_mod_sandbox_attestation_summary_into(
    view: &ModSandboxAttestationView,
    out: &mut String,
) {
    out.clear();
    let _ = writeln!(
        out,
        "ModSandboxAttestationView v{} (rev={}, epoch={}, revlist=v{})",
        view.schema_version, view.view_revision, view.current_epoch, view.revocation_list_version
    );
    let _ = writeln!(
        out,
        "Total={} Visible={} Compliant={} Warn={} NonCompliant={} Revoked={} IntegrityIssue={}",
        view.summary.total_count,
        view.summary.visible_count,
        view.summary.compliant_count,
        view.summary.compliant_with_warnings_count,
        view.summary.non_compliant_count,
        view.summary.revoked_count,
        view.summary.integrity_issue_count
    );
    let _ = writeln!(
        out,
        "DispositionPhase={} ViewDigest={}",
        view.disposition_state.phase.as_str(),
        view.view_digest_blake3
    );
}

/// 将视图快照格式化为规范化 LF 结尾 JSON 字符串。
#[must_use]
pub fn format_mod_sandbox_attestation_view_json(view: &ModSandboxAttestationView) -> String {
    let mut out = String::with_capacity(4096);
    format_mod_sandbox_attestation_view_json_into(view, &mut out);
    out
}

/// 将视图快照格式化为规范化 LF 结尾 JSON 字符串并复用目标缓冲区。
pub fn format_mod_sandbox_attestation_view_json_into(
    view: &ModSandboxAttestationView,
    out: &mut String,
) {
    out.clear();
    let mut w = JsonWriter::new(out);
    w.write_view(view);
    out.push('\n');
}

/// 将视图快照格式化为规范化 LF 结尾 RON 字符串。
#[must_use]
pub fn format_mod_sandbox_attestation_view_ron(view: &ModSandboxAttestationView) -> String {
    let mut out = String::with_capacity(4096);
    format_mod_sandbox_attestation_view_ron_into(view, &mut out);
    out
}

/// 将视图快照格式化为规范化 LF 结尾 RON 字符串并复用目标缓冲区。
pub fn format_mod_sandbox_attestation_view_ron_into(
    view: &ModSandboxAttestationView,
    out: &mut String,
) {
    out.clear();
    let mut w = RonWriter::new(out);
    w.write_view(view);
    out.push('\n');
}

fn push_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonWriter<'a> {
    out: &'a mut String,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
    }

    fn key(&mut self, name: &str, first: bool) {
        if !first {
            self.out.push(',');
        }
        push_escaped_str(self.out, name);
        self.out.push(':');
    }

    fn str_val(&mut self, s: &str) {
        push_escaped_str(self.out, s);
    }

    fn opt_str_val(&mut self, s: Option<&str>) {
        match s {
            Some(v) => push_escaped_str(self.out, v),
            None => self.out.push_str("null"),
        }
    }

    fn bool_val(&mut self, b: bool) {
        self.out.push_str(if b { "true" } else { "false" });
    }

    fn str_list(&mut self, list: &[String]) {
        self.out.push('[');
        for (i, s) in list.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s);
        }
        self.out.push(']');
    }

    fn channel_list(&mut self, list: &[AttestationRevocationChannel]) {
        self.out.push('[');
        for (i, ch) in list.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, ch.as_str());
        }
        self.out.push(']');
    }

    fn write_view(&mut self, view: &ModSandboxAttestationView) {
        self.out.push('{');
        self.key("schema_version", true);
        let _ = write!(self.out, "{}", view.schema_version);
        self.key("view_revision", false);
        let _ = write!(self.out, "{}", view.view_revision);
        self.key("current_epoch", false);
        let _ = write!(self.out, "{}", view.current_epoch);
        self.key("revocation_list_version", false);
        let _ = write!(self.out, "{}", view.revocation_list_version);
        self.key("filter", false);
        self.write_filter(&view.filter);
        self.key("sort_order", false);
        self.str_val(view.sort_order.as_str());
        self.key("selected_attestation_id", false);
        self.opt_str_val(view.selected_attestation_id.as_deref());
        self.key("baseline_attestation_id", false);
        self.opt_str_val(view.baseline_attestation_id.as_deref());
        self.key("summary", false);
        self.write_summary(&view.summary);
        self.key("items", false);
        self.out.push('[');
        for (i, item) in view.items.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_item(item);
        }
        self.out.push(']');
        self.key("selected_detail", false);
        match &view.selected_detail {
            Some(item) => self.write_item(item),
            None => self.out.push_str("null"),
        }
        self.key("version_diff", false);
        match &view.version_diff {
            Some(diff) => self.write_diff(diff),
            None => self.out.push_str("null"),
        }
        self.key("disposition_state", false);
        self.write_disposition_state(&view.disposition_state);
        self.key("state_digest_blake3", false);
        self.str_val(&view.state_digest_blake3);
        self.key("view_digest_blake3", false);
        self.str_val(&view.view_digest_blake3);
        self.out.push('}');
    }

    fn write_filter(&mut self, filter: &ModSandboxAttestationFilter) {
        self.out.push('{');
        self.key("compliance_status", true);
        self.opt_str_val(
            filter
                .compliance_status
                .map(AttestationComplianceStatus::as_str),
        );
        self.key("min_risk_level", false);
        self.opt_str_val(filter.min_risk_level.map(AttestationRiskLevel::as_str));
        self.key("revocation_hit_only", false);
        self.bool_val(filter.revocation_hit_only);
        self.key("revocation_channel", false);
        self.opt_str_val(
            filter
                .revocation_channel
                .map(AttestationRevocationChannel::as_str),
        );
        self.key("integrity_issue_only", false);
        self.bool_val(filter.integrity_issue_only);
        self.key("issuer_id", false);
        self.opt_str_val(filter.issuer_id.as_deref());
        self.key("keyword", false);
        self.str_val(&filter.keyword);
        self.out.push('}');
    }

    fn write_summary(&mut self, s: &ModSandboxAttestationSummary) {
        self.out.push('{');
        self.key("total_count", true);
        let _ = write!(self.out, "{}", s.total_count);
        self.key("visible_count", false);
        let _ = write!(self.out, "{}", s.visible_count);
        self.key("compliant_count", false);
        let _ = write!(self.out, "{}", s.compliant_count);
        self.key("compliant_with_warnings_count", false);
        let _ = write!(self.out, "{}", s.compliant_with_warnings_count);
        self.key("non_compliant_count", false);
        let _ = write!(self.out, "{}", s.non_compliant_count);
        self.key("revoked_count", false);
        let _ = write!(self.out, "{}", s.revoked_count);
        self.key("integrity_issue_count", false);
        let _ = write!(self.out, "{}", s.integrity_issue_count);
        self.key("invalid_epoch_count", false);
        let _ = write!(self.out, "{}", s.invalid_epoch_count);
        self.key("critical_risk_count", false);
        let _ = write!(self.out, "{}", s.critical_risk_count);
        self.key("high_risk_count", false);
        let _ = write!(self.out, "{}", s.high_risk_count);
        self.key("approved_count", false);
        let _ = write!(self.out, "{}", s.approved_count);
        self.key("quarantined_count", false);
        let _ = write!(self.out, "{}", s.quarantined_count);
        self.key("rejected_count", false);
        let _ = write!(self.out, "{}", s.rejected_count);
        self.out.push('}');
    }

    fn write_item(&mut self, item: &ModSandboxAttestationItemView) {
        self.out.push('{');
        self.key("attestation_id", true);
        self.str_val(&item.attestation_id);
        self.key("mod_id", false);
        self.str_val(&item.mod_id);
        self.key("mod_version", false);
        self.str_val(&item.mod_version);
        self.key("package_kind", false);
        self.str_val(item.package_kind.as_str());
        self.key("issuer_id", false);
        self.str_val(&item.issuer_id);
        self.key("issued_epoch", false);
        let _ = write!(self.out, "{}", item.issued_epoch);
        self.key("valid_until_epoch", false);
        let _ = write!(self.out, "{}", item.valid_until_epoch);
        self.key("epoch_status", false);
        self.str_val(item.epoch_status.as_str());
        self.key("policy_preset", false);
        self.str_val(item.policy_preset.as_str());
        self.key("policy_digest_blake3", false);
        self.str_val(&item.policy_digest_blake3);
        self.key("package_digest_blake3", false);
        self.str_val(&item.package_digest_blake3);
        self.key("audit_report_digest_blake3", false);
        self.str_val(&item.audit_report_digest_blake3);
        self.key("attestation_digest_blake3", false);
        self.str_val(&item.attestation_digest_blake3);
        self.key("integrity_status", false);
        self.str_val(item.integrity_status.as_str());
        self.key("verdict", false);
        self.str_val(item.verdict.as_str());
        self.key("revocation", false);
        self.write_revocation(&item.revocation);
        self.key("compliance_status", false);
        self.str_val(item.compliance_status.as_str());
        self.key("risk_level", false);
        self.str_val(item.risk_level.as_str());
        self.key("utilization", false);
        self.write_utilization(&item.utilization);
        self.key("warning_count", false);
        let _ = write!(self.out, "{}", item.warning_count);
        self.key("blocker_count", false);
        let _ = write!(self.out, "{}", item.blocker_count);
        self.key("violations", false);
        self.out.push('[');
        for (i, v) in item.violations.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_violation(v);
        }
        self.out.push(']');
        self.key("tags", false);
        self.str_list(&item.tags);
        self.key("approval_allowed", false);
        self.bool_val(item.approval_allowed);
        self.key("approval_block_reasons", false);
        self.str_list(&item.approval_block_reasons);
        self.key("committed_disposition", false);
        self.opt_str_val(
            item.committed_disposition
                .map(AttestationDispositionTarget::as_str),
        );
        self.key("item_digest_blake3", false);
        self.str_val(&item.item_digest_blake3);
        self.out.push('}');
    }

    fn write_revocation(&mut self, r: &AttestationRevocationHitView) {
        self.out.push('{');
        self.key("attestation_digest_hit", true);
        self.bool_val(r.attestation_digest_hit);
        self.key("package_digest_hit", false);
        self.bool_val(r.package_digest_hit);
        self.key("mod_id_hit", false);
        self.bool_val(r.mod_id_hit);
        self.key("issuer_hit", false);
        self.bool_val(r.issuer_hit);
        self.key("hit_channels", false);
        self.channel_list(&r.hit_channels);
        self.key("matched_reason", false);
        self.opt_str_val(r.matched_reason.as_deref());
        self.out.push('}');
    }

    fn write_utilization(&mut self, u: &AttestationQuotaUtilizationView) {
        self.out.push('{');
        self.key("file_count", true);
        let _ = write!(self.out, "{}", u.file_count);
        self.key("max_file_count", false);
        let _ = write!(self.out, "{}", u.max_file_count);
        self.key("file_count_bps", false);
        let _ = write!(self.out, "{}", u.file_count_bps);
        self.key("total_bytes", false);
        let _ = write!(self.out, "{}", u.total_bytes);
        self.key("max_total_bytes", false);
        let _ = write!(self.out, "{}", u.max_total_bytes);
        self.key("total_bytes_bps", false);
        let _ = write!(self.out, "{}", u.total_bytes_bps);
        self.key("largest_file_bytes", false);
        let _ = write!(self.out, "{}", u.largest_file_bytes);
        self.key("max_single_file_bytes", false);
        let _ = write!(self.out, "{}", u.max_single_file_bytes);
        self.key("largest_file_bps", false);
        let _ = write!(self.out, "{}", u.largest_file_bps);
        self.key("max_observed_path_depth", false);
        let _ = write!(self.out, "{}", u.max_observed_path_depth);
        self.key("max_allowed_path_depth", false);
        let _ = write!(self.out, "{}", u.max_allowed_path_depth);
        self.key("override_entry_count", false);
        let _ = write!(self.out, "{}", u.override_entry_count);
        self.key("override_ratio_bps", false);
        let _ = write!(self.out, "{}", u.override_ratio_bps);
        self.key("max_override_ratio_bps", false);
        let _ = write!(self.out, "{}", u.max_override_ratio_bps);
        self.key("peak_utilization_bps", false);
        let _ = write!(self.out, "{}", u.peak_utilization_bps);
        self.out.push('}');
    }

    fn write_violation(&mut self, v: &AttestationViolationView) {
        self.out.push('{');
        self.key("code", true);
        self.str_val(&v.code);
        self.key("severity", false);
        self.str_val(v.severity.as_str());
        self.key("path", false);
        self.str_val(&v.path);
        self.key("detail", false);
        self.str_val(&v.detail);
        self.out.push('}');
    }

    fn write_diff(&mut self, d: &ModSandboxAttestationDiffView) {
        self.out.push('{');
        self.key("baseline_attestation_id", true);
        self.str_val(&d.baseline_attestation_id);
        self.key("target_attestation_id", false);
        self.str_val(&d.target_attestation_id);
        self.key("mod_id_changed", false);
        self.bool_val(d.mod_id_changed);
        self.key("version_changed", false);
        self.bool_val(d.version_changed);
        self.key("issuer_changed", false);
        self.bool_val(d.issuer_changed);
        self.key("policy_preset_changed", false);
        self.bool_val(d.policy_preset_changed);
        self.key("policy_digest_changed", false);
        self.bool_val(d.policy_digest_changed);
        self.key("package_digest_changed", false);
        self.bool_val(d.package_digest_changed);
        self.key("audit_report_digest_changed", false);
        self.bool_val(d.audit_report_digest_changed);
        self.key("issued_epoch_delta", false);
        let _ = write!(self.out, "{}", d.issued_epoch_delta);
        self.key("valid_until_epoch_delta", false);
        let _ = write!(self.out, "{}", d.valid_until_epoch_delta);
        self.key("peak_quota_bps_delta", false);
        let _ = write!(self.out, "{}", d.peak_quota_bps_delta);
        self.key("warning_count_delta", false);
        let _ = write!(self.out, "{}", d.warning_count_delta);
        self.key("blocker_count_delta", false);
        let _ = write!(self.out, "{}", d.blocker_count_delta);
        self.key("added_violation_codes", false);
        self.str_list(&d.added_violation_codes);
        self.key("removed_violation_codes", false);
        self.str_list(&d.removed_violation_codes);
        self.key("added_tags", false);
        self.str_list(&d.added_tags);
        self.key("removed_tags", false);
        self.str_list(&d.removed_tags);
        self.key("newly_revoked_channels", false);
        self.channel_list(&d.newly_revoked_channels);
        self.key("cleared_revoked_channels", false);
        self.channel_list(&d.cleared_revoked_channels);
        self.key("diff_digest_blake3", false);
        self.str_val(&d.diff_digest_blake3);
        self.out.push('}');
    }

    fn write_disposition_state(&mut self, s: &AttestationDispositionStateView) {
        self.out.push('{');
        self.key("phase", true);
        self.str_val(s.phase.as_str());
        self.key("target_attestation_id", false);
        self.opt_str_val(s.target_attestation_id.as_deref());
        self.key("target_disposition", false);
        self.opt_str_val(
            s.target_disposition
                .map(AttestationDispositionTarget::as_str),
        );
        self.key("confirmation_token", false);
        self.opt_str_val(s.confirmation_token.as_deref());
        self.key("reason", false);
        self.opt_str_val(s.reason.as_deref());
        self.key("approval_blocked", false);
        self.bool_val(s.approval_blocked);
        self.key("block_reasons", false);
        self.str_list(&s.block_reasons);
        self.out.push('}');
    }
}

struct RonWriter<'a> {
    out: &'a mut String,
}

impl<'a> RonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
    }

    fn key(&mut self, name: &str, first: bool) {
        if !first {
            self.out.push(',');
        }
        self.out.push_str(name);
        self.out.push(':');
    }

    fn str_val(&mut self, s: &str) {
        push_escaped_str(self.out, s);
    }

    fn opt_str_val(&mut self, s: Option<&str>) {
        match s {
            Some(v) => {
                self.out.push_str("Some(");
                push_escaped_str(self.out, v);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn bool_val(&mut self, b: bool) {
        self.out.push_str(if b { "true" } else { "false" });
    }

    fn str_list(&mut self, list: &[String]) {
        self.out.push('[');
        for (i, s) in list.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s);
        }
        self.out.push(']');
    }

    fn channel_list(&mut self, list: &[AttestationRevocationChannel]) {
        self.out.push('[');
        for (i, ch) in list.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, ch.as_str());
        }
        self.out.push(']');
    }

    fn write_view(&mut self, view: &ModSandboxAttestationView) {
        self.out.push('(');
        self.key("schema_version", true);
        let _ = write!(self.out, "{}", view.schema_version);
        self.key("view_revision", false);
        let _ = write!(self.out, "{}", view.view_revision);
        self.key("current_epoch", false);
        let _ = write!(self.out, "{}", view.current_epoch);
        self.key("revocation_list_version", false);
        let _ = write!(self.out, "{}", view.revocation_list_version);
        self.key("filter", false);
        self.write_filter(&view.filter);
        self.key("sort_order", false);
        self.str_val(view.sort_order.as_str());
        self.key("selected_attestation_id", false);
        self.opt_str_val(view.selected_attestation_id.as_deref());
        self.key("baseline_attestation_id", false);
        self.opt_str_val(view.baseline_attestation_id.as_deref());
        self.key("summary", false);
        self.write_summary(&view.summary);
        self.key("items", false);
        self.out.push('[');
        for (i, item) in view.items.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_item(item);
        }
        self.out.push(']');
        self.key("selected_detail", false);
        match &view.selected_detail {
            Some(item) => {
                self.out.push_str("Some(");
                self.write_item(item);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
        self.key("version_diff", false);
        match &view.version_diff {
            Some(diff) => {
                self.out.push_str("Some(");
                self.write_diff(diff);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
        self.key("disposition_state", false);
        self.write_disposition_state(&view.disposition_state);
        self.key("state_digest_blake3", false);
        self.str_val(&view.state_digest_blake3);
        self.key("view_digest_blake3", false);
        self.str_val(&view.view_digest_blake3);
        self.out.push(')');
    }

    fn write_filter(&mut self, filter: &ModSandboxAttestationFilter) {
        self.out.push('(');
        self.key("compliance_status", true);
        self.opt_str_val(
            filter
                .compliance_status
                .map(AttestationComplianceStatus::as_str),
        );
        self.key("min_risk_level", false);
        self.opt_str_val(filter.min_risk_level.map(AttestationRiskLevel::as_str));
        self.key("revocation_hit_only", false);
        self.bool_val(filter.revocation_hit_only);
        self.key("revocation_channel", false);
        self.opt_str_val(
            filter
                .revocation_channel
                .map(AttestationRevocationChannel::as_str),
        );
        self.key("integrity_issue_only", false);
        self.bool_val(filter.integrity_issue_only);
        self.key("issuer_id", false);
        self.opt_str_val(filter.issuer_id.as_deref());
        self.key("keyword", false);
        self.str_val(&filter.keyword);
        self.out.push(')');
    }

    fn write_summary(&mut self, s: &ModSandboxAttestationSummary) {
        self.out.push('(');
        self.key("total_count", true);
        let _ = write!(self.out, "{}", s.total_count);
        self.key("visible_count", false);
        let _ = write!(self.out, "{}", s.visible_count);
        self.key("compliant_count", false);
        let _ = write!(self.out, "{}", s.compliant_count);
        self.key("compliant_with_warnings_count", false);
        let _ = write!(self.out, "{}", s.compliant_with_warnings_count);
        self.key("non_compliant_count", false);
        let _ = write!(self.out, "{}", s.non_compliant_count);
        self.key("revoked_count", false);
        let _ = write!(self.out, "{}", s.revoked_count);
        self.key("integrity_issue_count", false);
        let _ = write!(self.out, "{}", s.integrity_issue_count);
        self.key("invalid_epoch_count", false);
        let _ = write!(self.out, "{}", s.invalid_epoch_count);
        self.key("critical_risk_count", false);
        let _ = write!(self.out, "{}", s.critical_risk_count);
        self.key("high_risk_count", false);
        let _ = write!(self.out, "{}", s.high_risk_count);
        self.key("approved_count", false);
        let _ = write!(self.out, "{}", s.approved_count);
        self.key("quarantined_count", false);
        let _ = write!(self.out, "{}", s.quarantined_count);
        self.key("rejected_count", false);
        let _ = write!(self.out, "{}", s.rejected_count);
        self.out.push(')');
    }

    fn write_item(&mut self, item: &ModSandboxAttestationItemView) {
        self.out.push('(');
        self.key("attestation_id", true);
        self.str_val(&item.attestation_id);
        self.key("mod_id", false);
        self.str_val(&item.mod_id);
        self.key("mod_version", false);
        self.str_val(&item.mod_version);
        self.key("package_kind", false);
        self.str_val(item.package_kind.as_str());
        self.key("issuer_id", false);
        self.str_val(&item.issuer_id);
        self.key("issued_epoch", false);
        let _ = write!(self.out, "{}", item.issued_epoch);
        self.key("valid_until_epoch", false);
        let _ = write!(self.out, "{}", item.valid_until_epoch);
        self.key("epoch_status", false);
        self.str_val(item.epoch_status.as_str());
        self.key("policy_preset", false);
        self.str_val(item.policy_preset.as_str());
        self.key("policy_digest_blake3", false);
        self.str_val(&item.policy_digest_blake3);
        self.key("package_digest_blake3", false);
        self.str_val(&item.package_digest_blake3);
        self.key("audit_report_digest_blake3", false);
        self.str_val(&item.audit_report_digest_blake3);
        self.key("attestation_digest_blake3", false);
        self.str_val(&item.attestation_digest_blake3);
        self.key("integrity_status", false);
        self.str_val(item.integrity_status.as_str());
        self.key("verdict", false);
        self.str_val(item.verdict.as_str());
        self.key("revocation", false);
        self.write_revocation(&item.revocation);
        self.key("compliance_status", false);
        self.str_val(item.compliance_status.as_str());
        self.key("risk_level", false);
        self.str_val(item.risk_level.as_str());
        self.key("utilization", false);
        self.write_utilization(&item.utilization);
        self.key("warning_count", false);
        let _ = write!(self.out, "{}", item.warning_count);
        self.key("blocker_count", false);
        let _ = write!(self.out, "{}", item.blocker_count);
        self.key("violations", false);
        self.out.push('[');
        for (i, v) in item.violations.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_violation(v);
        }
        self.out.push(']');
        self.key("tags", false);
        self.str_list(&item.tags);
        self.key("approval_allowed", false);
        self.bool_val(item.approval_allowed);
        self.key("approval_block_reasons", false);
        self.str_list(&item.approval_block_reasons);
        self.key("committed_disposition", false);
        self.opt_str_val(
            item.committed_disposition
                .map(AttestationDispositionTarget::as_str),
        );
        self.key("item_digest_blake3", false);
        self.str_val(&item.item_digest_blake3);
        self.out.push(')');
    }

    fn write_revocation(&mut self, r: &AttestationRevocationHitView) {
        self.out.push('(');
        self.key("attestation_digest_hit", true);
        self.bool_val(r.attestation_digest_hit);
        self.key("package_digest_hit", false);
        self.bool_val(r.package_digest_hit);
        self.key("mod_id_hit", false);
        self.bool_val(r.mod_id_hit);
        self.key("issuer_hit", false);
        self.bool_val(r.issuer_hit);
        self.key("hit_channels", false);
        self.channel_list(&r.hit_channels);
        self.key("matched_reason", false);
        self.opt_str_val(r.matched_reason.as_deref());
        self.out.push(')');
    }

    fn write_utilization(&mut self, u: &AttestationQuotaUtilizationView) {
        self.out.push('(');
        self.key("file_count", true);
        let _ = write!(self.out, "{}", u.file_count);
        self.key("max_file_count", false);
        let _ = write!(self.out, "{}", u.max_file_count);
        self.key("file_count_bps", false);
        let _ = write!(self.out, "{}", u.file_count_bps);
        self.key("total_bytes", false);
        let _ = write!(self.out, "{}", u.total_bytes);
        self.key("max_total_bytes", false);
        let _ = write!(self.out, "{}", u.max_total_bytes);
        self.key("total_bytes_bps", false);
        let _ = write!(self.out, "{}", u.total_bytes_bps);
        self.key("largest_file_bytes", false);
        let _ = write!(self.out, "{}", u.largest_file_bytes);
        self.key("max_single_file_bytes", false);
        let _ = write!(self.out, "{}", u.max_single_file_bytes);
        self.key("largest_file_bps", false);
        let _ = write!(self.out, "{}", u.largest_file_bps);
        self.key("max_observed_path_depth", false);
        let _ = write!(self.out, "{}", u.max_observed_path_depth);
        self.key("max_allowed_path_depth", false);
        let _ = write!(self.out, "{}", u.max_allowed_path_depth);
        self.key("override_entry_count", false);
        let _ = write!(self.out, "{}", u.override_entry_count);
        self.key("override_ratio_bps", false);
        let _ = write!(self.out, "{}", u.override_ratio_bps);
        self.key("max_override_ratio_bps", false);
        let _ = write!(self.out, "{}", u.max_override_ratio_bps);
        self.key("peak_utilization_bps", false);
        let _ = write!(self.out, "{}", u.peak_utilization_bps);
        self.out.push(')');
    }

    fn write_violation(&mut self, v: &AttestationViolationView) {
        self.out.push('(');
        self.key("code", true);
        self.str_val(&v.code);
        self.key("severity", false);
        self.str_val(v.severity.as_str());
        self.key("path", false);
        self.str_val(&v.path);
        self.key("detail", false);
        self.str_val(&v.detail);
        self.out.push(')');
    }

    fn write_diff(&mut self, d: &ModSandboxAttestationDiffView) {
        self.out.push('(');
        self.key("baseline_attestation_id", true);
        self.str_val(&d.baseline_attestation_id);
        self.key("target_attestation_id", false);
        self.str_val(&d.target_attestation_id);
        self.key("mod_id_changed", false);
        self.bool_val(d.mod_id_changed);
        self.key("version_changed", false);
        self.bool_val(d.version_changed);
        self.key("issuer_changed", false);
        self.bool_val(d.issuer_changed);
        self.key("policy_preset_changed", false);
        self.bool_val(d.policy_preset_changed);
        self.key("policy_digest_changed", false);
        self.bool_val(d.policy_digest_changed);
        self.key("package_digest_changed", false);
        self.bool_val(d.package_digest_changed);
        self.key("audit_report_digest_changed", false);
        self.bool_val(d.audit_report_digest_changed);
        self.key("issued_epoch_delta", false);
        let _ = write!(self.out, "{}", d.issued_epoch_delta);
        self.key("valid_until_epoch_delta", false);
        let _ = write!(self.out, "{}", d.valid_until_epoch_delta);
        self.key("peak_quota_bps_delta", false);
        let _ = write!(self.out, "{}", d.peak_quota_bps_delta);
        self.key("warning_count_delta", false);
        let _ = write!(self.out, "{}", d.warning_count_delta);
        self.key("blocker_count_delta", false);
        let _ = write!(self.out, "{}", d.blocker_count_delta);
        self.key("added_violation_codes", false);
        self.str_list(&d.added_violation_codes);
        self.key("removed_violation_codes", false);
        self.str_list(&d.removed_violation_codes);
        self.key("added_tags", false);
        self.str_list(&d.added_tags);
        self.key("removed_tags", false);
        self.str_list(&d.removed_tags);
        self.key("newly_revoked_channels", false);
        self.channel_list(&d.newly_revoked_channels);
        self.key("cleared_revoked_channels", false);
        self.channel_list(&d.cleared_revoked_channels);
        self.key("diff_digest_blake3", false);
        self.str_val(&d.diff_digest_blake3);
        self.out.push(')');
    }

    fn write_disposition_state(&mut self, s: &AttestationDispositionStateView) {
        self.out.push('(');
        self.key("phase", true);
        self.str_val(s.phase.as_str());
        self.key("target_attestation_id", false);
        self.opt_str_val(s.target_attestation_id.as_deref());
        self.key("target_disposition", false);
        self.opt_str_val(
            s.target_disposition
                .map(AttestationDispositionTarget::as_str),
        );
        self.key("confirmation_token", false);
        self.opt_str_val(s.confirmation_token.as_deref());
        self.key("reason", false);
        self.opt_str_val(s.reason.as_deref());
        self.key("approval_blocked", false);
        self.bool_val(s.approval_blocked);
        self.key("block_reasons", false);
        self.str_list(&s.block_reasons);
        self.out.push(')');
    }
}

// ============================================================================
// 零依赖严格 JSON / RON 解析与往返核验
// ============================================================================

/// 严格解析 JSON 格式的审阅视图快照，拒绝未知字段、重复字段、缺省字段、不支持的版本以及篡改摘要。
pub fn parse_mod_sandbox_attestation_view_json_strict(
    input: &str,
) -> Result<ModSandboxAttestationView, ModSandboxAttestationCodecError> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(ModSandboxAttestationCodecError::Syntax {
            offset: parser.pos,
            message: "JSON 末尾存在多余字符".to_string(),
        });
    }
    decode_and_verify_view(val)
}

/// 严格解析 RON 格式的审阅视图快照，拒绝未知字段、重复字段、缺省字段、不支持的版本以及篡改摘要。
pub fn parse_mod_sandbox_attestation_view_ron_strict(
    input: &str,
) -> Result<ModSandboxAttestationView, ModSandboxAttestationCodecError> {
    let mut parser = RonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(ModSandboxAttestationCodecError::Syntax {
            offset: parser.pos,
            message: "RON 末尾存在多余字符".to_string(),
        });
    }
    decode_and_verify_view(val)
}

#[derive(Debug, Clone)]
enum WireValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<WireValue>),
    Object(BTreeMap<String, WireValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModSandboxAttestationCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(ModSandboxAttestationCodecError::Syntax {
                offset: self.pos,
                message: format!("期望字符 '{}'", expected as char),
            }),
        }
    }

    fn parse_value(&mut self) -> Result<WireValue, ModSandboxAttestationCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(ModSandboxAttestationCodecError::Syntax {
                offset: self.pos,
                message: "意外遇到输入结束".to_string(),
            });
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(WireValue::Str),
            b't' => self.parse_literal(b"true", WireValue::Bool(true)),
            b'f' => self.parse_literal(b"false", WireValue::Bool(false)),
            b'n' => self.parse_literal(b"null", WireValue::Null),
            b'-' | b'0'..=b'9' => self.parse_int(),
            _ => Err(ModSandboxAttestationCodecError::Syntax {
                offset: self.pos,
                message: format!("非法起始字符 '{}'", b as char),
            }),
        }
    }

    fn parse_literal(
        &mut self,
        lit: &[u8],
        val: WireValue,
    ) -> Result<WireValue, ModSandboxAttestationCodecError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(ModSandboxAttestationCodecError::Syntax {
                offset: self.pos,
                message: "非法字面量".to_string(),
            })
        }
    }

    fn parse_int(&mut self) -> Result<WireValue, ModSandboxAttestationCodecError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(ModSandboxAttestationCodecError::Syntax {
                offset: start,
                message: "无效整数".to_string(),
            });
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModSandboxAttestationCodecError::Syntax {
                offset: start,
                message: "非 UTF-8 数字".to_string(),
            }
        })?;
        let parsed =
            slice
                .parse::<i128>()
                .map_err(|_| ModSandboxAttestationCodecError::Syntax {
                    offset: start,
                    message: format!("整数溢出或非法：{slice}"),
                })?;
        Ok(WireValue::Int(parsed))
    }

    fn parse_string(&mut self) -> Result<String, ModSandboxAttestationCodecError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.peek() else {
                        return Err(ModSandboxAttestationCodecError::Syntax {
                            offset: self.pos,
                            message: "字符串转义未闭合".to_string(),
                        });
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err(ModSandboxAttestationCodecError::Syntax {
                                    offset: self.pos,
                                    message: "Unicode 转义不足 4 位".to_string(),
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| ModSandboxAttestationCodecError::Syntax {
                                    offset: self.pos,
                                    message: "非法 Unicode 转义".to_string(),
                                })?;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                ModSandboxAttestationCodecError::Syntax {
                                    offset: self.pos,
                                    message: "非法十六进制转义".to_string(),
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                ModSandboxAttestationCodecError::Syntax {
                                    offset: self.pos,
                                    message: "无效 Unicode 码点".to_string(),
                                }
                            })?;
                            self.pos += 4;
                            out.push(ch);
                        }
                        _ => {
                            return Err(ModSandboxAttestationCodecError::Syntax {
                                offset: self.pos,
                                message: format!("不支持的转义字符 '{}'", esc as char),
                            });
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        ModSandboxAttestationCodecError::Syntax {
                            offset: start,
                            message: "非法 UTF-8 字符".to_string(),
                        }
                    })?;
                    let ch = remaining.chars().next().ok_or_else(|| {
                        ModSandboxAttestationCodecError::Syntax {
                            offset: start,
                            message: "空字符读取失败".to_string(),
                        }
                    })?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err(ModSandboxAttestationCodecError::Syntax {
            offset: self.pos,
            message: "字符串未闭合".to_string(),
        })
    }

    fn parse_array(&mut self) -> Result<WireValue, ModSandboxAttestationCodecError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(WireValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::Array(items));
                }
                _ => {
                    return Err(ModSandboxAttestationCodecError::Syntax {
                        offset: self.pos,
                        message: "数组缺少 ',' 或 ']'".to_string(),
                    });
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<WireValue, ModSandboxAttestationCodecError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(WireValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(ModSandboxAttestationCodecError::DuplicateField { field: key });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Object(map));
                }
                _ => {
                    return Err(ModSandboxAttestationCodecError::Syntax {
                        offset: self.pos,
                        message: "对象缺少 ',' 或 '}'".to_string(),
                    });
                }
            }
        }
    }
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModSandboxAttestationCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(ModSandboxAttestationCodecError::Syntax {
                offset: self.pos,
                message: format!("RON 期望字符 '{}'", expected as char),
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, ModSandboxAttestationCodecError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModSandboxAttestationCodecError::Syntax {
                offset: start,
                message: "期望 RON 标识符".to_string(),
            });
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModSandboxAttestationCodecError::Syntax {
                offset: start,
                message: "非 UTF-8 标识符".to_string(),
            }
        })?;
        Ok(s.to_string())
    }

    fn parse_value(&mut self) -> Result<WireValue, ModSandboxAttestationCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(ModSandboxAttestationCodecError::Syntax {
                offset: self.pos,
                message: "RON 意外结束".to_string(),
            });
        };
        match b {
            b'(' => self.parse_struct(),
            b'[' => self.parse_array(),
            b'"' => {
                let mut jp = JsonParser {
                    bytes: self.bytes,
                    pos: self.pos,
                };
                let s = jp.parse_string()?;
                self.pos = jp.pos;
                Ok(WireValue::Str(s))
            }
            b'-' | b'0'..=b'9' => {
                let mut jp = JsonParser {
                    bytes: self.bytes,
                    pos: self.pos,
                };
                let v = jp.parse_int()?;
                self.pos = jp.pos;
                Ok(v)
            }
            _ => {
                let ident = self.parse_ident()?;
                match ident.as_str() {
                    "true" => Ok(WireValue::Bool(true)),
                    "false" => Ok(WireValue::Bool(false)),
                    "None" => Ok(WireValue::Null),
                    "Some" => {
                        self.expect_byte(b'(')?;
                        let inner = self.parse_value()?;
                        self.expect_byte(b')')?;
                        Ok(inner)
                    }
                    _ => Err(ModSandboxAttestationCodecError::Syntax {
                        offset: self.pos,
                        message: format!("未知 RON 标识符：{ident}"),
                    }),
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<WireValue, ModSandboxAttestationCodecError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(WireValue::Array(items));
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
                        return Ok(WireValue::Array(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::Array(items));
                }
                _ => {
                    return Err(ModSandboxAttestationCodecError::Syntax {
                        offset: self.pos,
                        message: "RON 数组缺少 ',' 或 ']'".to_string(),
                    });
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<WireValue, ModSandboxAttestationCodecError> {
        self.expect_byte(b'(')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b')') {
            self.pos += 1;
            return Ok(WireValue::Object(map));
        }
        loop {
            let key = self.parse_ident()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(ModSandboxAttestationCodecError::DuplicateField { field: key });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b')') {
                        self.pos += 1;
                        return Ok(WireValue::Object(map));
                    }
                }
                Some(b')') => {
                    self.pos += 1;
                    return Ok(WireValue::Object(map));
                }
                _ => {
                    return Err(ModSandboxAttestationCodecError::Syntax {
                        offset: self.pos,
                        message: "RON 结构体缺少 ',' 或 ')'".to_string(),
                    });
                }
            }
        }
    }
}

fn expect_obj(
    val: WireValue,
    field: &str,
) -> Result<BTreeMap<String, WireValue>, ModSandboxAttestationCodecError> {
    match val {
        WireValue::Object(map) => Ok(map),
        _ => Err(ModSandboxAttestationCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望对象/结构体".to_string(),
        }),
    }
}

fn ensure_no_unknown_fields(
    map: &BTreeMap<String, WireValue>,
) -> Result<(), ModSandboxAttestationCodecError> {
    if let Some(key) = map.keys().next() {
        return Err(ModSandboxAttestationCodecError::UnknownField { field: key.clone() });
    }
    Ok(())
}

fn take_field(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<WireValue, ModSandboxAttestationCodecError> {
    map.remove(field)
        .ok_or_else(|| ModSandboxAttestationCodecError::MissingField {
            field: field.to_string(),
        })
}

fn take_str(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<String, ModSandboxAttestationCodecError> {
    match take_field(map, field)? {
        WireValue::Str(s) => Ok(s),
        _ => Err(ModSandboxAttestationCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串".to_string(),
        }),
    }
}

fn take_opt_str(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Option<String>, ModSandboxAttestationCodecError> {
    match take_field(map, field)? {
        WireValue::Null => Ok(None),
        WireValue::Str(s) => Ok(Some(s)),
        _ => Err(ModSandboxAttestationCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串或 null/None".to_string(),
        }),
    }
}

fn take_bool(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<bool, ModSandboxAttestationCodecError> {
    match take_field(map, field)? {
        WireValue::Bool(b) => Ok(b),
        _ => Err(ModSandboxAttestationCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望布尔值".to_string(),
        }),
    }
}

fn take_u16(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u16, ModSandboxAttestationCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u16::try_from(v).map_err(|_| ModSandboxAttestationCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u16 范围：{v}"),
            })
        }
        _ => Err(ModSandboxAttestationCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u16 整数".to_string(),
        }),
    }
}

fn take_u32(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u32, ModSandboxAttestationCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u32::try_from(v).map_err(|_| ModSandboxAttestationCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u32 范围：{v}"),
            })
        }
        _ => Err(ModSandboxAttestationCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u32 整数".to_string(),
        }),
    }
}

fn take_i32(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<i32, ModSandboxAttestationCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            i32::try_from(v).map_err(|_| ModSandboxAttestationCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 i32 范围：{v}"),
            })
        }
        _ => Err(ModSandboxAttestationCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 i32 整数".to_string(),
        }),
    }
}

fn take_u64(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u64, ModSandboxAttestationCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u64::try_from(v).map_err(|_| ModSandboxAttestationCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u64 范围：{v}"),
            })
        }
        _ => Err(ModSandboxAttestationCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u64 整数".to_string(),
        }),
    }
}

fn take_i64(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<i64, ModSandboxAttestationCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            i64::try_from(v).map_err(|_| ModSandboxAttestationCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 i64 范围：{v}"),
            })
        }
        _ => Err(ModSandboxAttestationCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 i64 整数".to_string(),
        }),
    }
}

fn take_str_list(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Vec<String>, ModSandboxAttestationCodecError> {
    let WireValue::Array(arr) = take_field(map, field)? else {
        return Err(ModSandboxAttestationCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串数组".to_string(),
        });
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let WireValue::Str(s) = item else {
            return Err(ModSandboxAttestationCodecError::InvalidValue {
                field: field.to_string(),
                message: "数组元素必须为字符串".to_string(),
            });
        };
        out.push(s);
    }
    Ok(out)
}

fn take_channel_list(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Vec<AttestationRevocationChannel>, ModSandboxAttestationCodecError> {
    let raw = take_str_list(map, field)?;
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let ch = AttestationRevocationChannel::from_str_strict(&s).ok_or_else(|| {
            ModSandboxAttestationCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("未知吊销通道：{s}"),
            }
        })?;
        out.push(ch);
    }
    Ok(out)
}

fn validate_blake3_hex(value: &str, field: &str) -> Result<(), ModSandboxAttestationCodecError> {
    if hex_to_hash(value).is_none() || value.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(ModSandboxAttestationCodecError::InvalidValue {
            field: field.to_string(),
            message: format!("无效的 64 位小写 BLAKE3 十六进制摘要：{value}"),
        });
    }
    Ok(())
}

fn decode_and_verify_view(
    val: WireValue,
) -> Result<ModSandboxAttestationView, ModSandboxAttestationCodecError> {
    let mut obj = expect_obj(val, "root")?;
    let schema_version = take_u32(&mut obj, "schema_version")?;
    if schema_version != MOD_SANDBOX_ATTESTATION_VIEW_SCHEMA_VERSION {
        return Err(ModSandboxAttestationCodecError::UnsupportedSchemaVersion {
            found: schema_version,
            expected: MOD_SANDBOX_ATTESTATION_VIEW_SCHEMA_VERSION,
        });
    }
    let view_revision = take_u64(&mut obj, "view_revision")?;
    let current_epoch = take_u64(&mut obj, "current_epoch")?;
    let revocation_list_version = take_u64(&mut obj, "revocation_list_version")?;
    let filter = decode_filter(take_field(&mut obj, "filter")?)?;
    let sort_raw = take_str(&mut obj, "sort_order")?;
    let sort_order =
        ModSandboxAttestationSortOrder::from_str_strict(&sort_raw).ok_or_else(|| {
            ModSandboxAttestationCodecError::InvalidValue {
                field: "sort_order".to_string(),
                message: format!("未知排序策略：{sort_raw}"),
            }
        })?;
    let selected_attestation_id = take_opt_str(&mut obj, "selected_attestation_id")?;
    let baseline_attestation_id = take_opt_str(&mut obj, "baseline_attestation_id")?;
    let summary = decode_summary(take_field(&mut obj, "summary")?)?;

    let WireValue::Array(raw_items) = take_field(&mut obj, "items")? else {
        return Err(ModSandboxAttestationCodecError::InvalidValue {
            field: "items".to_string(),
            message: "期望条目数组".to_string(),
        });
    };
    let mut items = Vec::with_capacity(raw_items.len());
    for raw in raw_items {
        items.push(decode_and_verify_item(raw)?);
    }

    let selected_detail = match take_field(&mut obj, "selected_detail")? {
        WireValue::Null => None,
        other => Some(decode_and_verify_item(other)?),
    };
    let version_diff = match take_field(&mut obj, "version_diff")? {
        WireValue::Null => None,
        other => Some(decode_and_verify_diff(other)?),
    };
    let disposition_state = decode_disposition_state(take_field(&mut obj, "disposition_state")?)?;
    let state_digest_blake3 = take_str(&mut obj, "state_digest_blake3")?;
    validate_blake3_hex(&state_digest_blake3, "state_digest_blake3")?;
    let view_digest_blake3 = take_str(&mut obj, "view_digest_blake3")?;
    validate_blake3_hex(&view_digest_blake3, "view_digest_blake3")?;
    ensure_no_unknown_fields(&obj)?;

    let view = ModSandboxAttestationView {
        schema_version,
        view_revision,
        current_epoch,
        revocation_list_version,
        filter,
        sort_order,
        selected_attestation_id,
        baseline_attestation_id,
        summary,
        items,
        selected_detail,
        version_diff,
        disposition_state,
        state_digest_blake3,
        view_digest_blake3: view_digest_blake3.clone(),
    };

    let expected_digest = compute_view_digest(&view);
    if expected_digest != view_digest_blake3 {
        return Err(ModSandboxAttestationCodecError::DigestMismatch {
            field: "view_digest_blake3".to_string(),
            expected: expected_digest,
            found: view_digest_blake3,
        });
    }
    Ok(view)
}

fn decode_filter(
    val: WireValue,
) -> Result<ModSandboxAttestationFilter, ModSandboxAttestationCodecError> {
    let mut obj = expect_obj(val, "filter")?;
    let compliance_status = match take_opt_str(&mut obj, "compliance_status")? {
        Some(raw) => Some(
            AttestationComplianceStatus::from_str_strict(&raw).ok_or_else(|| {
                ModSandboxAttestationCodecError::InvalidValue {
                    field: "filter.compliance_status".to_string(),
                    message: format!("未知合规状态：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let min_risk_level = match take_opt_str(&mut obj, "min_risk_level")? {
        Some(raw) => Some(AttestationRiskLevel::from_str_strict(&raw).ok_or_else(|| {
            ModSandboxAttestationCodecError::InvalidValue {
                field: "filter.min_risk_level".to_string(),
                message: format!("未知风险级别：{raw}"),
            }
        })?),
        None => None,
    };
    let revocation_hit_only = take_bool(&mut obj, "revocation_hit_only")?;
    let revocation_channel = match take_opt_str(&mut obj, "revocation_channel")? {
        Some(raw) => Some(
            AttestationRevocationChannel::from_str_strict(&raw).ok_or_else(|| {
                ModSandboxAttestationCodecError::InvalidValue {
                    field: "filter.revocation_channel".to_string(),
                    message: format!("未知吊销通道：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let integrity_issue_only = take_bool(&mut obj, "integrity_issue_only")?;
    let issuer_id = take_opt_str(&mut obj, "issuer_id")?;
    let keyword = take_str(&mut obj, "keyword")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(ModSandboxAttestationFilter {
        compliance_status,
        min_risk_level,
        revocation_hit_only,
        revocation_channel,
        integrity_issue_only,
        issuer_id,
        keyword,
    })
}

fn decode_summary(
    val: WireValue,
) -> Result<ModSandboxAttestationSummary, ModSandboxAttestationCodecError> {
    let mut obj = expect_obj(val, "summary")?;
    let out = ModSandboxAttestationSummary {
        total_count: take_u32(&mut obj, "total_count")?,
        visible_count: take_u32(&mut obj, "visible_count")?,
        compliant_count: take_u32(&mut obj, "compliant_count")?,
        compliant_with_warnings_count: take_u32(&mut obj, "compliant_with_warnings_count")?,
        non_compliant_count: take_u32(&mut obj, "non_compliant_count")?,
        revoked_count: take_u32(&mut obj, "revoked_count")?,
        integrity_issue_count: take_u32(&mut obj, "integrity_issue_count")?,
        invalid_epoch_count: take_u32(&mut obj, "invalid_epoch_count")?,
        critical_risk_count: take_u32(&mut obj, "critical_risk_count")?,
        high_risk_count: take_u32(&mut obj, "high_risk_count")?,
        approved_count: take_u32(&mut obj, "approved_count")?,
        quarantined_count: take_u32(&mut obj, "quarantined_count")?,
        rejected_count: take_u32(&mut obj, "rejected_count")?,
    };
    ensure_no_unknown_fields(&obj)?;
    Ok(out)
}

fn decode_and_verify_item(
    val: WireValue,
) -> Result<ModSandboxAttestationItemView, ModSandboxAttestationCodecError> {
    let mut obj = expect_obj(val, "item")?;
    let attestation_id = take_str(&mut obj, "attestation_id")?;
    let mod_id = take_str(&mut obj, "mod_id")?;
    let mod_version = take_str(&mut obj, "mod_version")?;
    let kind_raw = take_str(&mut obj, "package_kind")?;
    let package_kind = AttestationPackageKind::from_str_strict(&kind_raw).ok_or_else(|| {
        ModSandboxAttestationCodecError::InvalidValue {
            field: "package_kind".to_string(),
            message: format!("未知资源包形态：{kind_raw}"),
        }
    })?;
    let issuer_id = take_str(&mut obj, "issuer_id")?;
    let issued_epoch = take_u64(&mut obj, "issued_epoch")?;
    let valid_until_epoch = take_u64(&mut obj, "valid_until_epoch")?;
    let epoch_raw = take_str(&mut obj, "epoch_status")?;
    let epoch_status =
        AttestationEpochWindowStatus::from_str_strict(&epoch_raw).ok_or_else(|| {
            ModSandboxAttestationCodecError::InvalidValue {
                field: "epoch_status".to_string(),
                message: format!("未知纪元窗口状态：{epoch_raw}"),
            }
        })?;
    let preset_raw = take_str(&mut obj, "policy_preset")?;
    let policy_preset = AttestationPolicyPreset::from_str_strict(&preset_raw).ok_or_else(|| {
        ModSandboxAttestationCodecError::InvalidValue {
            field: "policy_preset".to_string(),
            message: format!("未知策略预设：{preset_raw}"),
        }
    })?;
    let policy_digest_blake3 = take_str(&mut obj, "policy_digest_blake3")?;
    let package_digest_blake3 = take_str(&mut obj, "package_digest_blake3")?;
    let audit_report_digest_blake3 = take_str(&mut obj, "audit_report_digest_blake3")?;
    let attestation_digest_blake3 = take_str(&mut obj, "attestation_digest_blake3")?;
    let integrity_raw = take_str(&mut obj, "integrity_status")?;
    let integrity_status =
        AttestationIntegrityStatus::from_str_strict(&integrity_raw).ok_or_else(|| {
            ModSandboxAttestationCodecError::InvalidValue {
                field: "integrity_status".to_string(),
                message: format!("未知完整性状态：{integrity_raw}"),
            }
        })?;
    let verdict_raw = take_str(&mut obj, "verdict")?;
    let verdict = AttestationAuditVerdict::from_str_strict(&verdict_raw).ok_or_else(|| {
        ModSandboxAttestationCodecError::InvalidValue {
            field: "verdict".to_string(),
            message: format!("未知审计裁决：{verdict_raw}"),
        }
    })?;
    let revocation = decode_revocation(take_field(&mut obj, "revocation")?)?;
    let compliance_raw = take_str(&mut obj, "compliance_status")?;
    let compliance_status = AttestationComplianceStatus::from_str_strict(&compliance_raw)
        .ok_or_else(|| ModSandboxAttestationCodecError::InvalidValue {
            field: "compliance_status".to_string(),
            message: format!("未知合规状态：{compliance_raw}"),
        })?;
    let risk_raw = take_str(&mut obj, "risk_level")?;
    let risk_level = AttestationRiskLevel::from_str_strict(&risk_raw).ok_or_else(|| {
        ModSandboxAttestationCodecError::InvalidValue {
            field: "risk_level".to_string(),
            message: format!("未知风险级别：{risk_raw}"),
        }
    })?;
    let utilization = decode_utilization(take_field(&mut obj, "utilization")?)?;
    let warning_count = take_u32(&mut obj, "warning_count")?;
    let blocker_count = take_u32(&mut obj, "blocker_count")?;
    let WireValue::Array(raw_violations) = take_field(&mut obj, "violations")? else {
        return Err(ModSandboxAttestationCodecError::InvalidValue {
            field: "violations".to_string(),
            message: "期望违规项数组".to_string(),
        });
    };
    let mut violations = Vec::with_capacity(raw_violations.len());
    for raw in raw_violations {
        violations.push(decode_violation(raw)?);
    }
    let tags = take_str_list(&mut obj, "tags")?;
    let approval_allowed = take_bool(&mut obj, "approval_allowed")?;
    let approval_block_reasons = take_str_list(&mut obj, "approval_block_reasons")?;
    let committed_disposition = match take_opt_str(&mut obj, "committed_disposition")? {
        Some(raw) => Some(
            AttestationDispositionTarget::from_str_strict(&raw).ok_or_else(|| {
                ModSandboxAttestationCodecError::InvalidValue {
                    field: "committed_disposition".to_string(),
                    message: format!("未知处置动作：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let item_digest_blake3 = take_str(&mut obj, "item_digest_blake3")?;
    validate_blake3_hex(&item_digest_blake3, "item_digest_blake3")?;
    ensure_no_unknown_fields(&obj)?;

    let item = ModSandboxAttestationItemView {
        attestation_id,
        mod_id,
        mod_version,
        package_kind,
        issuer_id,
        issued_epoch,
        valid_until_epoch,
        epoch_status,
        policy_preset,
        policy_digest_blake3,
        package_digest_blake3,
        audit_report_digest_blake3,
        attestation_digest_blake3,
        integrity_status,
        verdict,
        revocation,
        compliance_status,
        risk_level,
        utilization,
        warning_count,
        blocker_count,
        violations,
        tags,
        approval_allowed,
        approval_block_reasons,
        committed_disposition,
        item_digest_blake3: item_digest_blake3.clone(),
    };

    let expected_digest = compute_item_digest(&item);
    if expected_digest != item_digest_blake3 {
        return Err(ModSandboxAttestationCodecError::DigestMismatch {
            field: "item_digest_blake3".to_string(),
            expected: expected_digest,
            found: item_digest_blake3,
        });
    }
    Ok(item)
}

fn decode_revocation(
    val: WireValue,
) -> Result<AttestationRevocationHitView, ModSandboxAttestationCodecError> {
    let mut obj = expect_obj(val, "revocation")?;
    let out = AttestationRevocationHitView {
        attestation_digest_hit: take_bool(&mut obj, "attestation_digest_hit")?,
        package_digest_hit: take_bool(&mut obj, "package_digest_hit")?,
        mod_id_hit: take_bool(&mut obj, "mod_id_hit")?,
        issuer_hit: take_bool(&mut obj, "issuer_hit")?,
        hit_channels: take_channel_list(&mut obj, "hit_channels")?,
        matched_reason: take_opt_str(&mut obj, "matched_reason")?,
    };
    ensure_no_unknown_fields(&obj)?;
    Ok(out)
}

fn decode_utilization(
    val: WireValue,
) -> Result<AttestationQuotaUtilizationView, ModSandboxAttestationCodecError> {
    let mut obj = expect_obj(val, "utilization")?;
    let out = AttestationQuotaUtilizationView {
        file_count: take_u32(&mut obj, "file_count")?,
        max_file_count: take_u32(&mut obj, "max_file_count")?,
        file_count_bps: take_u32(&mut obj, "file_count_bps")?,
        total_bytes: take_u64(&mut obj, "total_bytes")?,
        max_total_bytes: take_u64(&mut obj, "max_total_bytes")?,
        total_bytes_bps: take_u32(&mut obj, "total_bytes_bps")?,
        largest_file_bytes: take_u64(&mut obj, "largest_file_bytes")?,
        max_single_file_bytes: take_u64(&mut obj, "max_single_file_bytes")?,
        largest_file_bps: take_u32(&mut obj, "largest_file_bps")?,
        max_observed_path_depth: take_u16(&mut obj, "max_observed_path_depth")?,
        max_allowed_path_depth: take_u16(&mut obj, "max_allowed_path_depth")?,
        override_entry_count: take_u32(&mut obj, "override_entry_count")?,
        override_ratio_bps: take_u32(&mut obj, "override_ratio_bps")?,
        max_override_ratio_bps: take_u32(&mut obj, "max_override_ratio_bps")?,
        peak_utilization_bps: take_u32(&mut obj, "peak_utilization_bps")?,
    };
    ensure_no_unknown_fields(&obj)?;
    Ok(out)
}

fn decode_violation(
    val: WireValue,
) -> Result<AttestationViolationView, ModSandboxAttestationCodecError> {
    let mut obj = expect_obj(val, "violation")?;
    let code = take_str(&mut obj, "code")?;
    let sev_raw = take_str(&mut obj, "severity")?;
    let severity = AttestationViolationSeverity::from_str_strict(&sev_raw).ok_or_else(|| {
        ModSandboxAttestationCodecError::InvalidValue {
            field: "violation.severity".to_string(),
            message: format!("未知违规严重度：{sev_raw}"),
        }
    })?;
    let path = take_str(&mut obj, "path")?;
    let detail = take_str(&mut obj, "detail")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(AttestationViolationView {
        code,
        severity,
        path,
        detail,
    })
}

fn decode_and_verify_diff(
    val: WireValue,
) -> Result<ModSandboxAttestationDiffView, ModSandboxAttestationCodecError> {
    let mut obj = expect_obj(val, "version_diff")?;
    let diff_digest_blake3 = take_str(&mut obj, "diff_digest_blake3")?;
    validate_blake3_hex(&diff_digest_blake3, "diff_digest_blake3")?;
    let diff = ModSandboxAttestationDiffView {
        baseline_attestation_id: take_str(&mut obj, "baseline_attestation_id")?,
        target_attestation_id: take_str(&mut obj, "target_attestation_id")?,
        mod_id_changed: take_bool(&mut obj, "mod_id_changed")?,
        version_changed: take_bool(&mut obj, "version_changed")?,
        issuer_changed: take_bool(&mut obj, "issuer_changed")?,
        policy_preset_changed: take_bool(&mut obj, "policy_preset_changed")?,
        policy_digest_changed: take_bool(&mut obj, "policy_digest_changed")?,
        package_digest_changed: take_bool(&mut obj, "package_digest_changed")?,
        audit_report_digest_changed: take_bool(&mut obj, "audit_report_digest_changed")?,
        issued_epoch_delta: take_i64(&mut obj, "issued_epoch_delta")?,
        valid_until_epoch_delta: take_i64(&mut obj, "valid_until_epoch_delta")?,
        peak_quota_bps_delta: take_i32(&mut obj, "peak_quota_bps_delta")?,
        warning_count_delta: take_i32(&mut obj, "warning_count_delta")?,
        blocker_count_delta: take_i32(&mut obj, "blocker_count_delta")?,
        added_violation_codes: take_str_list(&mut obj, "added_violation_codes")?,
        removed_violation_codes: take_str_list(&mut obj, "removed_violation_codes")?,
        added_tags: take_str_list(&mut obj, "added_tags")?,
        removed_tags: take_str_list(&mut obj, "removed_tags")?,
        newly_revoked_channels: take_channel_list(&mut obj, "newly_revoked_channels")?,
        cleared_revoked_channels: take_channel_list(&mut obj, "cleared_revoked_channels")?,
        diff_digest_blake3: diff_digest_blake3.clone(),
    };
    ensure_no_unknown_fields(&obj)?;

    let expected_digest = compute_diff_digest(&diff);
    if expected_digest != diff_digest_blake3 {
        return Err(ModSandboxAttestationCodecError::DigestMismatch {
            field: "diff_digest_blake3".to_string(),
            expected: expected_digest,
            found: diff_digest_blake3,
        });
    }
    Ok(diff)
}

fn decode_disposition_state(
    val: WireValue,
) -> Result<AttestationDispositionStateView, ModSandboxAttestationCodecError> {
    let mut obj = expect_obj(val, "disposition_state")?;
    let phase_raw = take_str(&mut obj, "phase")?;
    let phase = AttestationReviewPhase::from_str_strict(&phase_raw).ok_or_else(|| {
        ModSandboxAttestationCodecError::InvalidValue {
            field: "disposition_state.phase".to_string(),
            message: format!("未知审阅阶段：{phase_raw}"),
        }
    })?;
    let target_attestation_id = take_opt_str(&mut obj, "target_attestation_id")?;
    let target_disposition = match take_opt_str(&mut obj, "target_disposition")? {
        Some(raw) => Some(
            AttestationDispositionTarget::from_str_strict(&raw).ok_or_else(|| {
                ModSandboxAttestationCodecError::InvalidValue {
                    field: "disposition_state.target_disposition".to_string(),
                    message: format!("未知处置目标：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let confirmation_token = take_opt_str(&mut obj, "confirmation_token")?;
    let reason = take_opt_str(&mut obj, "reason")?;
    let approval_blocked = take_bool(&mut obj, "approval_blocked")?;
    let block_reasons = take_str_list(&mut obj, "block_reasons")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(AttestationDispositionStateView {
        phase,
        target_attestation_id,
        target_disposition,
        confirmation_token,
        reason,
        approval_blocked,
        block_reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hex(byte: u8) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(&[byte]);
        hash_to_hex(&h.finalize())
    }

    fn make_entry(id: &str, mod_id: &str) -> ModSandboxAttestationEntryInput {
        ModSandboxAttestationEntryInput {
            attestation_id: id.to_string(),
            mod_id: mod_id.to_string(),
            mod_version: "1.0.0".to_string(),
            package_kind: AttestationPackageKind::FullBundle,
            issuer_id: "issuer.official".to_string(),
            issued_epoch: 100,
            valid_until_epoch: 200,
            policy_preset: AttestationPolicyPreset::Standard,
            policy_digest_blake3: sample_hex(1),
            package_digest_blake3: sample_hex(2),
            audit_report_digest_blake3: sample_hex(3),
            attestation_digest_blake3: sample_hex(4),
            integrity_status: AttestationIntegrityStatus::Verified,
            verdict: AttestationAuditVerdict::Pass,
            utilization: AttestationQuotaUtilizationView::from_raw(
                10, 100, 1024, 10_240, 256, 2048, 2, 8, 1, 100, 2000,
            ),
            violations: Vec::new(),
            tags: vec!["verified".to_string()],
        }
    }

    #[test]
    fn quota_bps_zero_limit_and_normal_ratios_are_deterministic() {
        assert_eq!(compute_attestation_quota_bps(0, 0), 0);
        assert_eq!(
            compute_attestation_quota_bps(1, 0),
            MOD_SANDBOX_ATTESTATION_QUOTA_FULL_BPS
        );
        assert_eq!(compute_attestation_quota_bps(25, 100), 2_500);
        assert_eq!(compute_attestation_quota_bps(120, 100), 12_000);
    }

    #[test]
    fn epoch_window_classifies_all_four_states() {
        assert_eq!(
            evaluate_epoch_window(100, 200, 150),
            AttestationEpochWindowStatus::Active
        );
        assert_eq!(
            evaluate_epoch_window(100, 200, 99),
            AttestationEpochWindowStatus::NotYetValid
        );
        assert_eq!(
            evaluate_epoch_window(100, 200, 201),
            AttestationEpochWindowStatus::Expired
        );
        assert_eq!(
            evaluate_epoch_window(250, 200, 220),
            AttestationEpochWindowStatus::Inverted
        );
    }

    #[test]
    fn json_and_ron_roundtrip_preserve_view_and_digests() {
        let vm = ModSandboxAttestationViewModel::new(
            vec![make_entry("att-01", "mod.alpha")],
            ModSandboxRevocationListInput::default(),
            150,
        );
        let snap = vm.snapshot();
        let json = format_mod_sandbox_attestation_view_json(&snap);
        let ron = format_mod_sandbox_attestation_view_ron(&snap);
        assert!(json.ends_with('\n'));
        assert!(ron.ends_with('\n'));
        assert_eq!(
            parse_mod_sandbox_attestation_view_json_strict(&json).expect("json roundtrip"),
            snap
        );
        assert_eq!(
            parse_mod_sandbox_attestation_view_ron_strict(&ron).expect("ron roundtrip"),
            snap
        );
    }
}

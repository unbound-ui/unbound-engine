//! 确定性 UI 层 Mod 资产包沙箱配额与安全边界审阅视图模型。
//!
//! 面向 Spec #293（Mod 生态与沙箱安全边界）的非渲染视图状态层，与
//! `unbound-engine-assets` 保持零额外依赖的松耦合契约，提供纯无头、零墙钟、零浮点、
//! 跨平台确定性的 Mod 普通资产包与增量补丁包沙箱审计投影、受控交互意图与规范化编解码：
//! - 沙箱配额与违规投影（[`ModSandboxReviewView`]）：投影 Mod 普通资产包与增量补丁包的
//!   预设档位、各项资源配额整数占用与万分比占比（零浮点，`10_000` 表示 100.00%）、
//!   告警/阻断分级徽章、违规条目归类（路径穿越、保留路径、超额体积/条目数/单文件/路径深度/
//!   补丁操作数、摘要篡改与配额预警）以及汇总审阅结论；
//! - 受控交互意图与确定性状态迁移（[`ModSandboxReviewAction`] / [`ModSandboxReviewIntent`]）：
//!   同时提供可变 `dispatch` 与纯值 `with_action` 两种状态迁移入口，支持切换选中包或违规条目、
//!   按严重级别/违规类别/包类型/徽章与关键词多维过滤、切换稳定排序方式、切换预设档位对比预览、
//!   确认仅告警放行与阻断项强制拦截、以及触发隔离或回滚意图；
//! - 域隔离 BLAKE3 指纹与规范化 LF 结尾 RON / JSON 往返编解码（含 `*_into(&mut String)`
//!   逐字节一致缓冲复用版本），严格拒绝未知字段、重复字段、缺失字段、schema 版本不匹配与指纹篡改。

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

/// Mod 沙箱配额与安全边界审阅视图快照的模式版本号。
pub const MOD_SANDBOX_REVIEW_VIEW_SCHEMA_VERSION: u32 = 1;

/// [`ModSandboxReviewViewModel`] 内部状态哈希的 BLAKE3 域隔离前缀。
pub const MOD_SANDBOX_REVIEW_STATE_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.mod-sandbox-review-state.v1";

/// [`ModSandboxReviewView`] 视图快照指纹的 BLAKE3 域隔离前缀。
pub const MOD_SANDBOX_REVIEW_VIEW_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.mod-sandbox-review-view.v1";

/// [`ModSandboxPackReviewView`] 单包审阅指纹的 BLAKE3 域隔离前缀。
pub const MOD_SANDBOX_REVIEW_PACK_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.mod-sandbox-review-pack.v1";

/// 整数万分比满额基准（`10_000` 表示 100.00%，零浮点）。
pub const MOD_SANDBOX_REVIEW_QUOTA_FULL_BPS: u32 = 10_000;

/// 默认配额预警阈值（整数万分比，`8_000` 表示 80.00%）。
pub const MOD_SANDBOX_REVIEW_DEFAULT_WARN_THRESHOLD_BPS: u32 = 8_000;

/// Mod 资产包类型（区分普通资产包与增量补丁包）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModPackKind {
    /// 普通完整 Mod 资产包。
    AssetPack,
    /// 基于基线包的增量补丁包。
    DeltaPatch,
}

impl ModPackKind {
    /// 按规范顺序排列的全部资产包类型。
    pub const ALL: [Self; 2] = [Self::AssetPack, Self::DeltaPatch];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AssetPack => "asset_pack",
            Self::DeltaPatch => "delta_patch",
        }
    }

    /// 严格从规范小写蛇形标识符解析资产包类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "asset_pack" => Some(Self::AssetPack),
            "delta_patch" => Some(Self::DeltaPatch),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希与排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::AssetPack => 1,
            Self::DeltaPatch => 2,
        }
    }
}

/// Mod 沙箱配额预设档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SandboxQuotaPreset {
    /// 严格档位（高安全小体积沙箱）。
    Strict,
    /// 标准档位（默认沙箱配额）。
    #[default]
    Standard,
    /// 扩展档位（大型内容 Mod 沙箱）。
    Expanded,
}

impl SandboxQuotaPreset {
    /// 按规范顺序排列的全部预设档位。
    pub const ALL: [Self; 3] = [Self::Strict, Self::Standard, Self::Expanded];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Standard => "standard",
            Self::Expanded => "expanded",
        }
    }

    /// 严格从规范小写蛇形标识符解析预设档位。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "strict" => Some(Self::Strict),
            "standard" => Some(Self::Standard),
            "expanded" => Some(Self::Expanded),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Strict => 1,
            Self::Standard => 2,
            Self::Expanded => 3,
        }
    }

    /// 返回该预设档位对应的确定性纯整数资源配额上限。
    #[must_use]
    pub const fn quota_limits(self) -> SandboxQuotaLimits {
        match self {
            Self::Strict => SandboxQuotaLimits {
                max_total_bytes: 32 * 1024 * 1024,
                max_entry_count: 512,
                max_single_file_bytes: 4 * 1024 * 1024,
                max_path_depth: 6,
                max_patch_ops: 256,
                warn_threshold_bps: MOD_SANDBOX_REVIEW_DEFAULT_WARN_THRESHOLD_BPS,
            },
            Self::Standard => SandboxQuotaLimits {
                max_total_bytes: 256 * 1024 * 1024,
                max_entry_count: 4_096,
                max_single_file_bytes: 32 * 1024 * 1024,
                max_path_depth: 12,
                max_patch_ops: 2_048,
                warn_threshold_bps: MOD_SANDBOX_REVIEW_DEFAULT_WARN_THRESHOLD_BPS,
            },
            Self::Expanded => SandboxQuotaLimits {
                max_total_bytes: 1_024 * 1024 * 1024,
                max_entry_count: 16_384,
                max_single_file_bytes: 128 * 1024 * 1024,
                max_path_depth: 20,
                max_patch_ops: 8_192,
                warn_threshold_bps: MOD_SANDBOX_REVIEW_DEFAULT_WARN_THRESHOLD_BPS,
            },
        }
    }
}

/// 预设档位对应的纯整数沙箱资源配额上限配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxQuotaLimits {
    /// 资产包总字节数上限。
    pub max_total_bytes: u64,
    /// 资产包内文件条目数上限。
    pub max_entry_count: u32,
    /// 单个资产文件字节数上限。
    pub max_single_file_bytes: u64,
    /// 逻辑路径最大目录深度上限。
    pub max_path_depth: u32,
    /// 增量补丁操作条数上限。
    pub max_patch_ops: u32,
    /// 触发预警的占用占比阈值（整数万分比，`8_000` 表示 80.00%）。
    pub warn_threshold_bps: u32,
}

/// 沙箱配额资源指标类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SandboxQuotaMetricKind {
    /// 总字节占用。
    TotalBytes,
    /// 文件条目总数。
    EntryCount,
    /// 单文件最大字节数。
    MaxSingleFileBytes,
    /// 逻辑路径最大深度。
    MaxPathDepth,
    /// 增量补丁操作条数。
    PatchOpCount,
}

impl SandboxQuotaMetricKind {
    /// 按规范顺序排列的全部配额指标类型。
    pub const ALL: [Self; 5] = [
        Self::TotalBytes,
        Self::EntryCount,
        Self::MaxSingleFileBytes,
        Self::MaxPathDepth,
        Self::PatchOpCount,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TotalBytes => "total_bytes",
            Self::EntryCount => "entry_count",
            Self::MaxSingleFileBytes => "max_single_file_bytes",
            Self::MaxPathDepth => "max_path_depth",
            Self::PatchOpCount => "patch_op_count",
        }
    }

    /// 严格从规范小写蛇形标识符解析配额指标类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "total_bytes" => Some(Self::TotalBytes),
            "entry_count" => Some(Self::EntryCount),
            "max_single_file_bytes" => Some(Self::MaxSingleFileBytes),
            "max_path_depth" => Some(Self::MaxPathDepth),
            "patch_op_count" => Some(Self::PatchOpCount),
            _ => None,
        }
    }

    /// 返回该指标超额时对应的违规类别。
    #[must_use]
    pub const fn exceeded_category(self) -> SandboxViolationCategory {
        match self {
            Self::TotalBytes => SandboxViolationCategory::QuotaTotalBytesExceeded,
            Self::EntryCount => SandboxViolationCategory::QuotaEntryCountExceeded,
            Self::MaxSingleFileBytes => SandboxViolationCategory::QuotaSingleFileExceeded,
            Self::MaxPathDepth => SandboxViolationCategory::QuotaPathDepthExceeded,
            Self::PatchOpCount => SandboxViolationCategory::QuotaPatchOpsExceeded,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::TotalBytes => 1,
            Self::EntryCount => 2,
            Self::MaxSingleFileBytes => 3,
            Self::MaxPathDepth => 4,
            Self::PatchOpCount => 5,
        }
    }
}

/// 沙箱审计条目的严重级别（按 `Info < Warning < Blocking` 递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SandboxFindingSeverity {
    /// 提示级信息。
    Info,
    /// 告警级（可经审阅确认后放行）。
    Warning,
    /// 阻断级（强制拦截，不可放行）。
    Blocking,
}

impl SandboxFindingSeverity {
    /// 按规范顺序排列的全部严重级别。
    pub const ALL: [Self; 3] = [Self::Info, Self::Warning, Self::Blocking];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Blocking => "blocking",
        }
    }

    /// 严格从规范小写蛇形标识符解析严重级别。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "blocking" => Some(Self::Blocking),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希与排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Blocking => 3,
        }
    }
}

/// Mod 沙箱安全边界与配额违规归类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SandboxViolationCategory {
    /// 路径穿越（如 `..`、绝对路径或非法根逃逸）。
    PathTraversal,
    /// 触碰引擎或系统保留路径。
    ReservedPath,
    /// 资产包总字节数超出沙箱配额上限。
    QuotaTotalBytesExceeded,
    /// 资产包条目数超出沙箱配额上限。
    QuotaEntryCountExceeded,
    /// 单文件体积超出沙箱配额上限。
    QuotaSingleFileExceeded,
    /// 逻辑路径目录深度超出沙箱配额上限。
    QuotaPathDepthExceeded,
    /// 增量补丁操作数超出沙箱配额上限。
    QuotaPatchOpsExceeded,
    /// 资产包或清单摘要校验失败（疑似篡改）。
    DigestTampered,
    /// 资源占用达到或超过配额预警阈值（未超上限）。
    NearQuotaThreshold,
}

impl SandboxViolationCategory {
    /// 按规范顺序排列的全部违规归类。
    pub const ALL: [Self; 9] = [
        Self::PathTraversal,
        Self::ReservedPath,
        Self::QuotaTotalBytesExceeded,
        Self::QuotaEntryCountExceeded,
        Self::QuotaSingleFileExceeded,
        Self::QuotaPathDepthExceeded,
        Self::QuotaPatchOpsExceeded,
        Self::DigestTampered,
        Self::NearQuotaThreshold,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PathTraversal => "path_traversal",
            Self::ReservedPath => "reserved_path",
            Self::QuotaTotalBytesExceeded => "quota_total_bytes_exceeded",
            Self::QuotaEntryCountExceeded => "quota_entry_count_exceeded",
            Self::QuotaSingleFileExceeded => "quota_single_file_exceeded",
            Self::QuotaPathDepthExceeded => "quota_path_depth_exceeded",
            Self::QuotaPatchOpsExceeded => "quota_patch_ops_exceeded",
            Self::DigestTampered => "digest_tampered",
            Self::NearQuotaThreshold => "near_quota_threshold",
        }
    }

    /// 严格从规范小写蛇形标识符解析违规归类。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "path_traversal" => Some(Self::PathTraversal),
            "reserved_path" => Some(Self::ReservedPath),
            "quota_total_bytes_exceeded" => Some(Self::QuotaTotalBytesExceeded),
            "quota_entry_count_exceeded" => Some(Self::QuotaEntryCountExceeded),
            "quota_single_file_exceeded" => Some(Self::QuotaSingleFileExceeded),
            "quota_path_depth_exceeded" => Some(Self::QuotaPathDepthExceeded),
            "quota_patch_ops_exceeded" => Some(Self::QuotaPatchOpsExceeded),
            "digest_tampered" => Some(Self::DigestTampered),
            "near_quota_threshold" => Some(Self::NearQuotaThreshold),
            _ => None,
        }
    }

    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::PathTraversal => "E_UI_SANDBOX_PATH_TRAVERSAL",
            Self::ReservedPath => "E_UI_SANDBOX_RESERVED_PATH",
            Self::QuotaTotalBytesExceeded => "E_UI_SANDBOX_QUOTA_TOTAL_BYTES",
            Self::QuotaEntryCountExceeded => "E_UI_SANDBOX_QUOTA_ENTRY_COUNT",
            Self::QuotaSingleFileExceeded => "E_UI_SANDBOX_QUOTA_SINGLE_FILE",
            Self::QuotaPathDepthExceeded => "E_UI_SANDBOX_QUOTA_PATH_DEPTH",
            Self::QuotaPatchOpsExceeded => "E_UI_SANDBOX_QUOTA_PATCH_OPS",
            Self::DigestTampered => "E_UI_SANDBOX_DIGEST_TAMPERED",
            Self::NearQuotaThreshold => "W_UI_SANDBOX_NEAR_QUOTA_THRESHOLD",
        }
    }

    /// 返回该违规类别的默认严重级别。
    #[must_use]
    pub const fn default_severity(self) -> SandboxFindingSeverity {
        match self {
            Self::NearQuotaThreshold => SandboxFindingSeverity::Warning,
            Self::PathTraversal
            | Self::ReservedPath
            | Self::QuotaTotalBytesExceeded
            | Self::QuotaEntryCountExceeded
            | Self::QuotaSingleFileExceeded
            | Self::QuotaPathDepthExceeded
            | Self::QuotaPatchOpsExceeded
            | Self::DigestTampered => SandboxFindingSeverity::Blocking,
        }
    }

    /// 返回用于 BLAKE3 哈希与排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::PathTraversal => 1,
            Self::ReservedPath => 2,
            Self::QuotaTotalBytesExceeded => 3,
            Self::QuotaEntryCountExceeded => 4,
            Self::QuotaSingleFileExceeded => 5,
            Self::QuotaPathDepthExceeded => 6,
            Self::QuotaPatchOpsExceeded => 7,
            Self::DigestTampered => 8,
            Self::NearQuotaThreshold => 9,
        }
    }
}

/// 沙箱配额与资产包分级状态徽章（按 `Passed < Warning < Blocked` 递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SandboxReviewBadge {
    /// 全绿通过。
    #[default]
    Passed,
    /// 仅存在告警项（可审阅确认放行）。
    Warning,
    /// 存在阻断级违规（强制拦截）。
    Blocked,
}

impl SandboxReviewBadge {
    /// 按规范顺序排列的全部状态徽章。
    pub const ALL: [Self; 3] = [Self::Passed, Self::Warning, Self::Blocked];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Warning => "warning",
            Self::Blocked => "blocked",
        }
    }

    /// 严格从规范小写蛇形标识符解析状态徽章。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "passed" => Some(Self::Passed),
            "warning" => Some(Self::Warning),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希与排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Passed => 1,
            Self::Warning => 2,
            Self::Blocked => 3,
        }
    }
}

/// 单包或汇总审阅结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SandboxReviewVerdict {
    /// 全绿通过，无告警无阻断。
    #[default]
    ApprovedClean,
    /// 仅告警项且已通过人工确认放行。
    ApprovedWithWarnings,
    /// 存在待确认的告警项，尚未放行。
    PendingWarningConfirmation,
    /// 存在阻断级违规，强制拦截。
    BlockedByViolations,
}

impl SandboxReviewVerdict {
    /// 按规范顺序排列的全部审阅结论。
    pub const ALL: [Self; 4] = [
        Self::ApprovedClean,
        Self::ApprovedWithWarnings,
        Self::PendingWarningConfirmation,
        Self::BlockedByViolations,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApprovedClean => "approved_clean",
            Self::ApprovedWithWarnings => "approved_with_warnings",
            Self::PendingWarningConfirmation => "pending_warning_confirmation",
            Self::BlockedByViolations => "blocked_by_violations",
        }
    }

    /// 严格从规范小写蛇形标识符解析审阅结论。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "approved_clean" => Some(Self::ApprovedClean),
            "approved_with_warnings" => Some(Self::ApprovedWithWarnings),
            "pending_warning_confirmation" => Some(Self::PendingWarningConfirmation),
            "blocked_by_violations" => Some(Self::BlockedByViolations),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::ApprovedClean => 1,
            Self::ApprovedWithWarnings => 2,
            Self::PendingWarningConfirmation => 3,
            Self::BlockedByViolations => 4,
        }
    }
}

/// 单个资产包在审阅会话中的处置状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SandboxPackDisposition {
    /// 尚未执行放行/隔离/回滚处置。
    #[default]
    Unreviewed,
    /// 已确认仅告警放行。
    WarningApproved,
    /// 已触发隔离处置意图。
    Quarantined,
    /// 已触发回滚处置意图。
    RollbackRequested,
}

impl SandboxPackDisposition {
    /// 按规范顺序排列的全部处置状态。
    pub const ALL: [Self; 4] = [
        Self::Unreviewed,
        Self::WarningApproved,
        Self::Quarantined,
        Self::RollbackRequested,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unreviewed => "unreviewed",
            Self::WarningApproved => "warning_approved",
            Self::Quarantined => "quarantined",
            Self::RollbackRequested => "rollback_requested",
        }
    }

    /// 严格从规范小写蛇形标识符解析处置状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "unreviewed" => Some(Self::Unreviewed),
            "warning_approved" => Some(Self::WarningApproved),
            "quarantined" => Some(Self::Quarantined),
            "rollback_requested" => Some(Self::RollbackRequested),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Unreviewed => 1,
            Self::WarningApproved => 2,
            Self::Quarantined => 3,
            Self::RollbackRequested => 4,
        }
    }
}

/// 资产包审阅列表的确定性稳定排序规则。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SandboxReviewSortOrder {
    /// 默认：徽章严重度降序 -> 最高配额占比降序 -> 包 ID 升序。
    #[default]
    SeverityDescThenPackIdAsc,
    /// 按包 ID 字典序升序。
    PackIdAsc,
    /// 按最高配额占用万分比降序 -> 包 ID 升序。
    QuotaUsageDescThenPackIdAsc,
    /// 按违规条目总数降序 -> 阻断条目数降序 -> 包 ID 升序。
    ViolationCountDescThenPackIdAsc,
}

impl SandboxReviewSortOrder {
    /// 按规范顺序排列的全部排序规则。
    pub const ALL: [Self; 4] = [
        Self::SeverityDescThenPackIdAsc,
        Self::PackIdAsc,
        Self::QuotaUsageDescThenPackIdAsc,
        Self::ViolationCountDescThenPackIdAsc,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SeverityDescThenPackIdAsc => "severity_desc_then_pack_id_asc",
            Self::PackIdAsc => "pack_id_asc",
            Self::QuotaUsageDescThenPackIdAsc => "quota_usage_desc_then_pack_id_asc",
            Self::ViolationCountDescThenPackIdAsc => "violation_count_desc_then_pack_id_asc",
        }
    }

    /// 严格从规范小写蛇形标识符解析排序规则。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "severity_desc_then_pack_id_asc" => Some(Self::SeverityDescThenPackIdAsc),
            "pack_id_asc" => Some(Self::PackIdAsc),
            "quota_usage_desc_then_pack_id_asc" => Some(Self::QuotaUsageDescThenPackIdAsc),
            "violation_count_desc_then_pack_id_asc" => Some(Self::ViolationCountDescThenPackIdAsc),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::SeverityDescThenPackIdAsc => 1,
            Self::PackIdAsc => 2,
            Self::QuotaUsageDescThenPackIdAsc => 3,
            Self::ViolationCountDescThenPackIdAsc => 4,
        }
    }
}

/// 资产包各项资源配额的原始整数占用输入。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SandboxQuotaUsageInput {
    /// 资产包总字节数。
    pub total_bytes: u64,
    /// 资产包内文件条目总数。
    pub entry_count: u32,
    /// 单个最大资产文件字节数。
    pub max_single_file_bytes: u64,
    /// 逻辑路径最大目录深度。
    pub max_path_depth: u32,
    /// 增量补丁操作条数（普通资产包通常为 0）。
    pub patch_op_count: u32,
}

impl SandboxQuotaUsageInput {
    /// 创建全零资源占用输入。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            total_bytes: 0,
            entry_count: 0,
            max_single_file_bytes: 0,
            max_path_depth: 0,
            patch_op_count: 0,
        }
    }

    /// 设置总字节数。
    #[must_use]
    pub const fn with_total_bytes(mut self, total_bytes: u64) -> Self {
        self.total_bytes = total_bytes;
        self
    }

    /// 设置条目数。
    #[must_use]
    pub const fn with_entry_count(mut self, entry_count: u32) -> Self {
        self.entry_count = entry_count;
        self
    }

    /// 设置单文件最大字节数。
    #[must_use]
    pub const fn with_max_single_file_bytes(mut self, max_single_file_bytes: u64) -> Self {
        self.max_single_file_bytes = max_single_file_bytes;
        self
    }

    /// 设置逻辑路径最大深度。
    #[must_use]
    pub const fn with_max_path_depth(mut self, max_path_depth: u32) -> Self {
        self.max_path_depth = max_path_depth;
        self
    }

    /// 设置增量补丁操作条数。
    #[must_use]
    pub const fn with_patch_op_count(mut self, patch_op_count: u32) -> Self {
        self.patch_op_count = patch_op_count;
        self
    }
}

/// 单条显式上报的沙箱安全违规输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxViolationInput {
    /// 违规条目在包内的唯一 ID。
    pub violation_id: String,
    /// 违规归类。
    pub category: SandboxViolationCategory,
    /// 严重级别（默认为对应类别的 `default_severity()`）。
    pub severity: SandboxFindingSeverity,
    /// 机器可读诊断码。
    pub diagnostic_code: String,
    /// 触发违规的逻辑目标路径。
    pub target_path: String,
    /// 结构化诊断明细。
    pub detail: String,
}

impl SandboxViolationInput {
    /// 使用默认严重级别与诊断码创建一条沙箱违规输入。
    #[must_use]
    pub fn new(
        violation_id: impl Into<String>,
        category: SandboxViolationCategory,
        target_path: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            violation_id: violation_id.into(),
            category,
            severity: category.default_severity(),
            diagnostic_code: category.code().to_owned(),
            target_path: target_path.into(),
            detail: detail.into(),
        }
    }

    /// 覆写严重级别。
    #[must_use]
    pub const fn with_severity(mut self, severity: SandboxFindingSeverity) -> Self {
        self.severity = severity;
        self
    }

    /// 覆写机器可读诊断码。
    #[must_use]
    pub fn with_diagnostic_code(mut self, diagnostic_code: impl Into<String>) -> Self {
        self.diagnostic_code = diagnostic_code.into();
        self
    }
}

/// 单个 Mod 资产包或增量补丁包的沙箱审计输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxPackAuditInput {
    /// 资产包全局唯一 ID。
    pub pack_id: String,
    /// 所属 Mod ID。
    pub mod_id: String,
    /// 资产包版本号。
    pub pack_version: String,
    /// 资产包类型（普通资产包或增量补丁包）。
    pub pack_kind: ModPackKind,
    /// 增量补丁所依赖的基线资产包 ID（可选）。
    pub base_pack_id: Option<String>,
    /// 审计生成时所采用的预设档位。
    pub audited_preset: SandboxQuotaPreset,
    /// 审计产生的确定性逻辑刻（零墙钟）。
    pub audit_tick: u64,
    /// 资源配额整数占用。
    pub usage: SandboxQuotaUsageInput,
    /// 显式检测到的沙箱违规条目列表。
    pub violations: Vec<SandboxViolationInput>,
}

impl ModSandboxPackAuditInput {
    /// 创建一条 Mod 资产包沙箱审计输入描述。
    #[must_use]
    pub fn new(
        pack_id: impl Into<String>,
        mod_id: impl Into<String>,
        pack_version: impl Into<String>,
        pack_kind: ModPackKind,
    ) -> Self {
        Self {
            pack_id: pack_id.into(),
            mod_id: mod_id.into(),
            pack_version: pack_version.into(),
            pack_kind,
            base_pack_id: None,
            audited_preset: SandboxQuotaPreset::Standard,
            audit_tick: 0,
            usage: SandboxQuotaUsageInput::new(),
            violations: Vec::new(),
        }
    }

    /// 设置增量补丁包的基线包 ID。
    #[must_use]
    pub fn with_base_pack_id(mut self, base_pack_id: impl Into<String>) -> Self {
        self.base_pack_id = Some(base_pack_id.into());
        self
    }

    /// 设置原始审计预设档位。
    #[must_use]
    pub const fn with_audited_preset(mut self, preset: SandboxQuotaPreset) -> Self {
        self.audited_preset = preset;
        self
    }

    /// 设置审计逻辑刻。
    #[must_use]
    pub const fn with_audit_tick(mut self, audit_tick: u64) -> Self {
        self.audit_tick = audit_tick;
        self
    }

    /// 设置资源配额整数占用。
    #[must_use]
    pub const fn with_usage(mut self, usage: SandboxQuotaUsageInput) -> Self {
        self.usage = usage;
        self
    }

    /// 追加一条违规记录。
    #[must_use]
    pub fn with_violation(mut self, violation: SandboxViolationInput) -> Self {
        self.violations.push(violation);
        self
    }

    /// 批量追加违规记录。
    #[must_use]
    pub fn with_violations(
        mut self,
        violations: impl IntoIterator<Item = SandboxViolationInput>,
    ) -> Self {
        self.violations.extend(violations);
        self
    }
}

/// 单项资源配额占用与阈值占比投影视图（纯整数万分比，零浮点）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxQuotaMetricView {
    /// 配额指标类型。
    pub metric: SandboxQuotaMetricKind,
    /// 当前实际整数占用值。
    pub used: u64,
    /// 当前评估预设档位的整数上限值。
    pub limit: u64,
    /// 占用占比（整数万分比，`10_000` 表示 100.00%，超过 `10_000` 表示超额）。
    pub usage_bps: u32,
    /// 预警阈值（整数万分比）。
    pub warn_threshold_bps: u32,
    /// 该项指标的分级状态徽章。
    pub badge: SandboxReviewBadge,
}

/// 单条沙箱违规条目的只读视图投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxViolationView {
    /// 违规条目唯一 ID。
    pub violation_id: String,
    /// 所属资产包 ID。
    pub pack_id: String,
    /// 所属资产包类型。
    pub pack_kind: ModPackKind,
    /// 违规归类。
    pub category: SandboxViolationCategory,
    /// 严重级别。
    pub severity: SandboxFindingSeverity,
    /// 机器可读诊断码。
    pub diagnostic_code: String,
    /// 触发违规的逻辑目标路径。
    pub target_path: String,
    /// 结构化明细说明。
    pub detail: String,
    /// 是否为当前选中违规条目。
    pub is_selected: bool,
}

/// 单个 Mod 资产包或增量补丁包的沙箱审阅视图投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxPackReviewView {
    /// 资产包唯一 ID。
    pub pack_id: String,
    /// 所属 Mod ID。
    pub mod_id: String,
    /// 资产包版本号。
    pub pack_version: String,
    /// 资产包类型。
    pub pack_kind: ModPackKind,
    /// 增量补丁基线包 ID（如有）。
    pub base_pack_id: Option<String>,
    /// 原始审计预设档位。
    pub audited_preset: SandboxQuotaPreset,
    /// 当前实际评估所用的预设档位（含对比预览档位）。
    pub evaluated_preset: SandboxQuotaPreset,
    /// 审计逻辑刻（零墙钟）。
    pub audit_tick: u64,
    /// 当前分级状态徽章。
    pub badge: SandboxReviewBadge,
    /// 当前单包审阅结论。
    pub verdict: SandboxReviewVerdict,
    /// 当前处置状态。
    pub disposition: SandboxPackDisposition,
    /// 是否为当前选中资产包。
    pub is_selected: bool,
    /// 各项资源配额中的最高占用占比（整数万分比）。
    pub peak_quota_bps: u32,
    /// 告警级条目总数。
    pub warning_count: u32,
    /// 阻断级条目总数。
    pub blocking_count: u32,
    /// 按规范顺序排列的 5 项资源配额指标投影。
    pub quota_metrics: Vec<SandboxQuotaMetricView>,
    /// 规范有序的违规条目列表。
    pub violations: Vec<SandboxViolationView>,
    /// 单包视图的域隔离 BLAKE3 指纹。
    pub pack_digest_blake3: [u8; 32],
}

impl ModSandboxPackReviewView {
    /// 返回单包指纹的小写 64 字符十六进制表示。
    #[must_use]
    pub fn pack_digest_hex(&self) -> String {
        hash_to_hex(&self.pack_digest_blake3)
    }

    /// 重新计算单包视图的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn compute_pack_digest_blake3(&self) -> [u8; 32] {
        compute_pack_view_digest(self)
    }
}

/// 沙箱审阅视图的多维确定性过滤条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxReviewFilter {
    /// 按违规严重级别过滤（`None` 表示不限）。
    pub severity: Option<SandboxFindingSeverity>,
    /// 按违规归类过滤（`None` 表示不限）。
    pub category: Option<SandboxViolationCategory>,
    /// 按资产包类型过滤（`None` 表示不限）。
    pub pack_kind: Option<ModPackKind>,
    /// 按资产包状态徽章过滤（`None` 表示不限）。
    pub badge: Option<SandboxReviewBadge>,
    /// 关键词检索（ASCII 大小写不敏感匹配包 ID、Mod ID、诊断码、路径与明细）。
    pub keyword: String,
}

impl ModSandboxReviewFilter {
    /// 创建默认空过滤器（不过滤任何条目）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 按违规严重级别过滤。
    #[must_use]
    pub const fn with_severity(mut self, severity: SandboxFindingSeverity) -> Self {
        self.severity = Some(severity);
        self
    }

    /// 按违规归类过滤。
    #[must_use]
    pub const fn with_category(mut self, category: SandboxViolationCategory) -> Self {
        self.category = Some(category);
        self
    }

    /// 按资产包类型过滤。
    #[must_use]
    pub const fn with_pack_kind(mut self, pack_kind: ModPackKind) -> Self {
        self.pack_kind = Some(pack_kind);
        self
    }

    /// 按状态徽章过滤。
    #[must_use]
    pub const fn with_badge(mut self, badge: SandboxReviewBadge) -> Self {
        self.badge = Some(badge);
        self
    }

    /// 设置关键词过滤。
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.keyword = keyword.into();
        self
    }
}

/// 沙箱审阅视图的确定性汇总统计摘要。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxReviewSummary {
    /// 资产包总数（过滤前）。
    pub total_packs: u32,
    /// 当前筛选后可见资产包数。
    pub visible_packs: u32,
    /// 全绿通过的资产包数（全量口径）。
    pub passed_pack_count: u32,
    /// 仅告警的资产包数（全量口径）。
    pub warning_pack_count: u32,
    /// 阻断拦截的资产包数（全量口径）。
    pub blocked_pack_count: u32,
    /// 已确认仅告警放行的资产包数（全量口径）。
    pub approved_warning_pack_count: u32,
    /// 已请求隔离的资产包数（全量口径）。
    pub quarantined_pack_count: u32,
    /// 已请求回滚的资产包数（全量口径）。
    pub rollback_requested_pack_count: u32,
    /// 全部违规条目总数（过滤前）。
    pub total_violations: u32,
    /// 当前筛选后可见违规条目数。
    pub visible_violations: u32,
    /// 按严重级别分组的违规计数（全量口径，有序 `BTreeMap`）。
    pub counts_by_severity: BTreeMap<SandboxFindingSeverity, u32>,
    /// 按违规类别分组的违规计数（全量口径，有序 `BTreeMap`）。
    pub counts_by_category: BTreeMap<SandboxViolationCategory, u32>,
    /// 全局汇总审阅结论。
    pub overall_verdict: SandboxReviewVerdict,
}

/// Mod 资产包沙箱配额与安全边界审阅的不可变确定性视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxReviewView {
    /// 视图导出模式版本号。
    pub schema_version: u32,
    /// 视图修订号（每次状态迁移单调递增）。
    pub view_revision: u64,
    /// 当前激活的基础预设档位。
    pub active_preset: SandboxQuotaPreset,
    /// 可选的对比预览预设档位（`Some` 时所有配额与结论按该档位即时重算）。
    pub comparison_preset: Option<SandboxQuotaPreset>,
    /// 当前选中的资产包 ID（如有）。
    pub selected_pack_id: Option<String>,
    /// 当前选中的违规条目 ID（如有）。
    pub selected_violation_id: Option<String>,
    /// 当前激活的多维过滤条件。
    pub filter: ModSandboxReviewFilter,
    /// 当前激活的稳定排序规则。
    pub sort_order: SandboxReviewSortOrder,
    /// 汇总统计与审阅结论。
    pub summary: ModSandboxReviewSummary,
    /// 过滤并排序后的资产包审阅视图列表。
    pub packs: Vec<ModSandboxPackReviewView>,
    /// 过滤并排序后的违规条目视图列表。
    pub visible_violations: Vec<SandboxViolationView>,
    /// 视图级域隔离 BLAKE3 指纹。
    pub digest_blake3: [u8; 32],
}

impl ModSandboxReviewView {
    /// 返回 64 位小写十六进制视图指纹。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        hash_to_hex(&self.digest_blake3)
    }

    /// 复用缓冲区 `out` 写入 64 位小写十六进制视图指纹。
    pub fn digest_hex_into(&self, out: &mut String) {
        write_hex_32_into(out, &self.digest_blake3);
    }

    /// 重新计算当前视图的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn compute_digest_blake3(&self) -> [u8; 32] {
        compute_view_digest(self)
    }

    /// 校验内嵌 BLAKE3 指纹是否与视图内容一致。
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.digest_blake3 == self.compute_digest_blake3()
    }

    /// 导出确定性 LF 换行规范 JSON 字符串。
    #[must_use]
    pub fn to_json(&self) -> String {
        format_mod_sandbox_review_view_json(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行规范 JSON。
    pub fn to_json_into(&self, out: &mut String) {
        format_mod_sandbox_review_view_json_into(self, out);
    }

    /// 导出确定性 LF 换行规范 RON 字符串。
    #[must_use]
    pub fn to_ron(&self) -> String {
        format_mod_sandbox_review_view_ron(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行规范 RON。
    pub fn to_ron_into(&self, out: &mut String) {
        format_mod_sandbox_review_view_ron_into(self, out);
    }
}

/// 面向 UI 与编辑器的沙箱审阅受控交互动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxReviewAction {
    /// 选中指定资产包。
    SelectPack {
        /// 目标资产包 ID。
        pack_id: String,
    },
    /// 清空当前选中的资产包与违规条目。
    ClearPackSelection,
    /// 选中指定资产包内的某条违规条目（同时同步选中所属资产包）。
    SelectViolation {
        /// 目标资产包 ID。
        pack_id: String,
        /// 目标违规条目 ID。
        violation_id: String,
    },
    /// 清空当前选中的违规条目。
    ClearViolationSelection,
    /// 更新多维过滤条件。
    SetFilter {
        /// 新过滤条件。
        filter: ModSandboxReviewFilter,
    },
    /// 切换稳定排序规则。
    SetSortOrder {
        /// 新排序规则。
        sort_order: SandboxReviewSortOrder,
    },
    /// 切换或关闭预设档位对比预览（`None` 恢复基础激活档位）。
    SetComparisonPreset {
        /// 对比预览预设档位。
        preset: Option<SandboxQuotaPreset>,
    },
    /// 确认仅告警资产包放行（存在阻断级违规时强制拦截报错）。
    ConfirmWarningAllowance {
        /// 目标资产包 ID。
        pack_id: String,
    },
    /// 触发隔离指定资产包的受控意图。
    RequestQuarantinePack {
        /// 目标资产包 ID。
        pack_id: String,
        /// 结构化隔离原因码（非空）。
        reason_code: String,
    },
    /// 触发回滚指定资产包的受控意图。
    RequestRollbackPack {
        /// 目标资产包 ID。
        pack_id: String,
        /// 可选目标回滚版本号。
        target_version: Option<String>,
    },
}

/// 受控交互执行后输出的显式意图（供宿主/Mod 运行时消费）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxReviewIntent {
    /// 选中资产包已更新。
    PackSelected {
        /// 切换前资产包 ID。
        previous_pack_id: Option<String>,
        /// 切换后资产包 ID。
        current_pack_id: Option<String>,
    },
    /// 选中违规条目已更新。
    ViolationSelected {
        /// 关联资产包 ID。
        pack_id: Option<String>,
        /// 选中违规条目 ID。
        violation_id: Option<String>,
    },
    /// 多维过滤条件已更新。
    FilterUpdated,
    /// 排序规则已更新。
    SortOrderUpdated {
        /// 最新排序规则。
        sort_order: SandboxReviewSortOrder,
    },
    /// 预设档位对比预览已更新。
    ComparisonPresetUpdated {
        /// 最新对比预览预设档位。
        comparison_preset: Option<SandboxQuotaPreset>,
    },
    /// 已通过门禁校验的仅告警资产包放行意图。
    AllowPackWithWarnings {
        /// 目标资产包 ID。
        pack_id: String,
        /// 所属 Mod ID。
        mod_id: String,
        /// 校验时的单包 BLAKE3 指纹。
        pack_digest_blake3: [u8; 32],
        /// 放行评估时的预设档位。
        evaluated_preset: SandboxQuotaPreset,
        /// 放行时的告警条目数。
        warning_count: u32,
    },
    /// 触发隔离指定资产包的受控意图。
    QuarantinePack {
        /// 目标资产包 ID。
        pack_id: String,
        /// 所属 Mod ID。
        mod_id: String,
        /// 校验时的单包 BLAKE3 指纹。
        pack_digest_blake3: [u8; 32],
        /// 结构化隔离原因码。
        reason_code: String,
    },
    /// 触发回滚指定资产包的受控意图。
    RollbackPack {
        /// 目标资产包 ID。
        pack_id: String,
        /// 所属 Mod ID。
        mod_id: String,
        /// 校验时的单包 BLAKE3 指纹。
        pack_digest_blake3: [u8; 32],
        /// 可选目标回滚版本号。
        target_version: Option<String>,
    },
}

/// 交互动作执行后的确定性回报（携带显式意图与最新视图快照）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxReviewActionOutcome {
    /// 产出的显式交互意图。
    pub intent: ModSandboxReviewIntent,
    /// 操作完成后的最新确定性视图快照。
    pub view: ModSandboxReviewView,
}

/// 沙箱审阅视图构建与受控交互过程中的结构化错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxReviewError {
    /// 资产包 ID 为空。
    EmptyPackId,
    /// Mod ID 为空。
    EmptyModId {
        /// 关联资产包 ID。
        pack_id: String,
    },
    /// 资产包版本号为空。
    EmptyPackVersion {
        /// 关联资产包 ID。
        pack_id: String,
    },
    /// 存在重复的资产包 ID。
    DuplicatePackId {
        /// 重复资产包 ID。
        pack_id: String,
    },
    /// 违规条目 ID 为空。
    EmptyViolationId {
        /// 所属资产包 ID。
        pack_id: String,
    },
    /// 同一资产包内存在重复违规条目 ID。
    DuplicateViolationId {
        /// 所属资产包 ID。
        pack_id: String,
        /// 重复违规条目 ID。
        violation_id: String,
    },
    /// 动作引用的资产包不存在。
    PackNotFound {
        /// 目标资产包 ID。
        pack_id: String,
    },
    /// 动作引用的违规条目在目标资产包中不存在。
    ViolationNotFound {
        /// 目标资产包 ID。
        pack_id: String,
        /// 目标违规条目 ID。
        violation_id: String,
    },
    /// 存在阻断级违规，强制拦截放行请求。
    BlockingViolationsPreventAllowance {
        /// 目标资产包 ID。
        pack_id: String,
        /// 当前阻断级违规条数。
        blocking_count: u32,
        /// 当前评估预设档位。
        evaluated_preset: SandboxQuotaPreset,
    },
    /// 目标资产包无告警项，无需执行仅告警放行确认。
    NoWarningsToConfirm {
        /// 目标资产包 ID。
        pack_id: String,
    },
    /// 隔离原因码为空。
    EmptyReasonCode {
        /// 目标资产包 ID。
        pack_id: String,
    },
}

impl ModSandboxReviewError {
    /// 返回稳定的机器可读错误诊断码。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptyPackId => "E_UI_SANDBOX_EMPTY_PACK_ID",
            Self::EmptyModId { .. } => "E_UI_SANDBOX_EMPTY_MOD_ID",
            Self::EmptyPackVersion { .. } => "E_UI_SANDBOX_EMPTY_PACK_VERSION",
            Self::DuplicatePackId { .. } => "E_UI_SANDBOX_DUPLICATE_PACK_ID",
            Self::EmptyViolationId { .. } => "E_UI_SANDBOX_EMPTY_VIOLATION_ID",
            Self::DuplicateViolationId { .. } => "E_UI_SANDBOX_DUPLICATE_VIOLATION_ID",
            Self::PackNotFound { .. } => "E_UI_SANDBOX_PACK_NOT_FOUND",
            Self::ViolationNotFound { .. } => "E_UI_SANDBOX_VIOLATION_NOT_FOUND",
            Self::BlockingViolationsPreventAllowance { .. } => {
                "E_UI_SANDBOX_BLOCKING_VIOLATIONS_PREVENT_ALLOWANCE"
            }
            Self::NoWarningsToConfirm { .. } => "E_UI_SANDBOX_NO_WARNINGS_TO_CONFIRM",
            Self::EmptyReasonCode { .. } => "E_UI_SANDBOX_EMPTY_REASON_CODE",
        }
    }
}

impl fmt::Display for ModSandboxReviewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPackId => f.write_str("E_UI_SANDBOX_EMPTY_PACK_ID"),
            Self::EmptyModId { pack_id } => {
                write!(f, "E_UI_SANDBOX_EMPTY_MOD_ID(pack_id={pack_id})")
            }
            Self::EmptyPackVersion { pack_id } => {
                write!(f, "E_UI_SANDBOX_EMPTY_PACK_VERSION(pack_id={pack_id})")
            }
            Self::DuplicatePackId { pack_id } => {
                write!(f, "E_UI_SANDBOX_DUPLICATE_PACK_ID(pack_id={pack_id})")
            }
            Self::EmptyViolationId { pack_id } => {
                write!(f, "E_UI_SANDBOX_EMPTY_VIOLATION_ID(pack_id={pack_id})")
            }
            Self::DuplicateViolationId {
                pack_id,
                violation_id,
            } => write!(
                f,
                "E_UI_SANDBOX_DUPLICATE_VIOLATION_ID(pack_id={pack_id}, violation_id={violation_id})"
            ),
            Self::PackNotFound { pack_id } => {
                write!(f, "E_UI_SANDBOX_PACK_NOT_FOUND(pack_id={pack_id})")
            }
            Self::ViolationNotFound {
                pack_id,
                violation_id,
            } => write!(
                f,
                "E_UI_SANDBOX_VIOLATION_NOT_FOUND(pack_id={pack_id}, violation_id={violation_id})"
            ),
            Self::BlockingViolationsPreventAllowance {
                pack_id,
                blocking_count,
                evaluated_preset,
            } => write!(
                f,
                "E_UI_SANDBOX_BLOCKING_VIOLATIONS_PREVENT_ALLOWANCE(pack_id={pack_id}, blocking_count={blocking_count}, preset={})",
                evaluated_preset.as_str()
            ),
            Self::NoWarningsToConfirm { pack_id } => {
                write!(f, "E_UI_SANDBOX_NO_WARNINGS_TO_CONFIRM(pack_id={pack_id})")
            }
            Self::EmptyReasonCode { pack_id } => {
                write!(f, "E_UI_SANDBOX_EMPTY_REASON_CODE(pack_id={pack_id})")
            }
        }
    }
}

impl Error for ModSandboxReviewError {}

/// 规范化 JSON / RON 严格编解码与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxReviewCodecError {
    /// 语法或词法解析失败。
    SyntaxError {
        /// 格式名称（`"json"` 或 `"ron"`）。
        format: &'static str,
        /// 错误字节偏移。
        offset: usize,
        /// 诊断码。
        code: &'static str,
    },
    /// 检测到未知字段（等价于 `#[serde(deny_unknown_fields)]`）。
    UnknownField {
        /// 格式名称。
        format: &'static str,
        /// 结构体上下文名。
        context: &'static str,
        /// 未知字段名。
        field: String,
    },
    /// 检测到重复字段或重复键。
    DuplicateField {
        /// 格式名称。
        format: &'static str,
        /// 结构体上下文名。
        context: &'static str,
        /// 重复字段名。
        field: String,
    },
    /// 缺少必选字段。
    MissingField {
        /// 格式名称。
        format: &'static str,
        /// 结构体上下文名。
        context: &'static str,
        /// 缺失字段名。
        field: &'static str,
    },
    /// 字段值或类型非法。
    InvalidValue {
        /// 格式名称。
        format: &'static str,
        /// 字段名。
        field: &'static str,
        /// 非法值表示。
        value: String,
    },
    /// `schema_version` 不受支持。
    UnsupportedSchemaVersion {
        /// 期望版本号。
        expected: u32,
        /// 实际版本号。
        actual: u32,
    },
    /// BLAKE3 指纹校验失败（单包或视图载荷疑似篡改）。
    DigestMismatch {
        /// 上下文标识。
        context: &'static str,
        /// 载荷中声明的十六进制摘要。
        declared_hex: String,
        /// 重新计算的十六进制摘要。
        computed_hex: String,
    },
}

impl fmt::Display for ModSandboxReviewCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SyntaxError {
                format,
                offset,
                code,
            } => write!(f, "{code}(format={format}, offset={offset})"),
            Self::UnknownField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_SANDBOX_CODEC_UNKNOWN_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::DuplicateField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_SANDBOX_CODEC_DUPLICATE_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::MissingField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_SANDBOX_CODEC_MISSING_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::InvalidValue {
                format,
                field,
                value,
            } => write!(
                f,
                "E_UI_SANDBOX_CODEC_INVALID_VALUE(format={format}, field={field}, value={value})"
            ),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "E_UI_SANDBOX_CODEC_SCHEMA_VERSION(expected={expected}, actual={actual})"
            ),
            Self::DigestMismatch {
                context,
                declared_hex,
                computed_hex,
            } => write!(
                f,
                "E_UI_SANDBOX_CODEC_DIGEST_MISMATCH(context={context}, declared={declared_hex}, computed={computed_hex})"
            ),
        }
    }
}

impl Error for ModSandboxReviewCodecError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedPack {
    pack_id: String,
    mod_id: String,
    pack_version: String,
    pack_kind: ModPackKind,
    base_pack_id: Option<String>,
    audited_preset: SandboxQuotaPreset,
    audit_tick: u64,
    usage: SandboxQuotaUsageInput,
    explicit_violations: Vec<SandboxViolationInput>,
    disposition: SandboxPackDisposition,
}

/// UI 层 Mod 资产包沙箱配额与安全边界审阅视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxReviewViewModel {
    active_preset: SandboxQuotaPreset,
    comparison_preset: Option<SandboxQuotaPreset>,
    selected_pack_id: Option<String>,
    selected_violation_id: Option<String>,
    filter: ModSandboxReviewFilter,
    sort_order: SandboxReviewSortOrder,
    packs: BTreeMap<String, NormalizedPack>,
    view_revision: u64,
    pending_intents: Vec<ModSandboxReviewIntent>,
}

impl ModSandboxReviewViewModel {
    /// 创建指定预设档位下的空沙箱审阅视图模型。
    #[must_use]
    pub fn new(active_preset: SandboxQuotaPreset) -> Self {
        Self {
            active_preset,
            comparison_preset: None,
            selected_pack_id: None,
            selected_violation_id: None,
            filter: ModSandboxReviewFilter::default(),
            sort_order: SandboxReviewSortOrder::default(),
            packs: BTreeMap::new(),
            view_revision: 0,
            pending_intents: Vec::new(),
        }
    }

    /// 从一组 Mod 资产包沙箱审计输入构建确定性视图模型（跨输入顺序逐字节一致）。
    pub fn from_packs(
        active_preset: SandboxQuotaPreset,
        inputs: &[ModSandboxPackAuditInput],
    ) -> Result<Self, ModSandboxReviewError> {
        let mut packs = BTreeMap::new();
        for raw in inputs {
            let pack_id = raw.pack_id.trim();
            if pack_id.is_empty() {
                return Err(ModSandboxReviewError::EmptyPackId);
            }
            let mod_id = raw.mod_id.trim();
            if mod_id.is_empty() {
                return Err(ModSandboxReviewError::EmptyModId {
                    pack_id: pack_id.to_owned(),
                });
            }
            let pack_version = raw.pack_version.trim();
            if pack_version.is_empty() {
                return Err(ModSandboxReviewError::EmptyPackVersion {
                    pack_id: pack_id.to_owned(),
                });
            }
            if packs.contains_key(pack_id) {
                return Err(ModSandboxReviewError::DuplicatePackId {
                    pack_id: pack_id.to_owned(),
                });
            }

            let mut seen_violations = BTreeSet::new();
            let mut explicit_violations = Vec::with_capacity(raw.violations.len());
            for raw_v in &raw.violations {
                let vid = raw_v.violation_id.trim();
                if vid.is_empty() {
                    return Err(ModSandboxReviewError::EmptyViolationId {
                        pack_id: pack_id.to_owned(),
                    });
                }
                if !seen_violations.insert(vid.to_owned()) {
                    return Err(ModSandboxReviewError::DuplicateViolationId {
                        pack_id: pack_id.to_owned(),
                        violation_id: vid.to_owned(),
                    });
                }
                explicit_violations.push(SandboxViolationInput {
                    violation_id: vid.to_owned(),
                    category: raw_v.category,
                    severity: raw_v.severity,
                    diagnostic_code: raw_v.diagnostic_code.trim().to_owned(),
                    target_path: raw_v.target_path.trim().to_owned(),
                    detail: raw_v.detail.trim().to_owned(),
                });
            }
            explicit_violations.sort_by(|a, b| {
                b.severity
                    .cmp(&a.severity)
                    .then_with(|| a.category.discriminant().cmp(&b.category.discriminant()))
                    .then_with(|| a.violation_id.cmp(&b.violation_id))
                    .then_with(|| a.target_path.cmp(&b.target_path))
                    .then_with(|| a.diagnostic_code.cmp(&b.diagnostic_code))
                    .then_with(|| a.detail.cmp(&b.detail))
            });

            packs.insert(
                pack_id.to_owned(),
                NormalizedPack {
                    pack_id: pack_id.to_owned(),
                    mod_id: mod_id.to_owned(),
                    pack_version: pack_version.to_owned(),
                    pack_kind: raw.pack_kind,
                    base_pack_id: raw
                        .base_pack_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    audited_preset: raw.audited_preset,
                    audit_tick: raw.audit_tick,
                    usage: raw.usage,
                    explicit_violations,
                    disposition: SandboxPackDisposition::Unreviewed,
                },
            );
        }

        Ok(Self {
            active_preset,
            comparison_preset: None,
            selected_pack_id: None,
            selected_violation_id: None,
            filter: ModSandboxReviewFilter::default(),
            sort_order: SandboxReviewSortOrder::default(),
            packs,
            view_revision: 0,
            pending_intents: Vec::new(),
        })
    }

    /// 返回资产包总数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.packs.len()
    }

    /// 若未加载任何资产包，返回 `true`。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packs.is_empty()
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回基础激活预设档位。
    #[must_use]
    pub const fn active_preset(&self) -> SandboxQuotaPreset {
        self.active_preset
    }

    /// 返回当前对比预览预设档位（如有）。
    #[must_use]
    pub const fn comparison_preset(&self) -> Option<SandboxQuotaPreset> {
        self.comparison_preset
    }

    /// 返回当前实际生效的评估预设档位（优先取 `comparison_preset`）。
    #[must_use]
    pub const fn effective_preset(&self) -> SandboxQuotaPreset {
        match self.comparison_preset {
            Some(preset) => preset,
            None => self.active_preset,
        }
    }

    /// 返回当前选中的资产包 ID。
    #[must_use]
    pub fn selected_pack_id(&self) -> Option<&str> {
        self.selected_pack_id.as_deref()
    }

    /// 返回当前选中的违规条目 ID。
    #[must_use]
    pub fn selected_violation_id(&self) -> Option<&str> {
        self.selected_violation_id.as_deref()
    }

    /// 返回当前激活的多维过滤条件。
    #[must_use]
    pub const fn filter(&self) -> &ModSandboxReviewFilter {
        &self.filter
    }

    /// 返回当前激活的稳定排序规则。
    #[must_use]
    pub const fn sort_order(&self) -> SandboxReviewSortOrder {
        self.sort_order
    }

    /// 返回待宿主消费的受控意图队列只读切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[ModSandboxReviewIntent] {
        &self.pending_intents
    }

    /// 取出并清空待宿主消费的受控意图队列。
    pub fn drain_pending_intents(&mut self) -> Vec<ModSandboxReviewIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 纯值不可变风格执行交互动作：返回迁移后的新状态实例与结果，不修改原实例。
    pub fn with_action(
        &self,
        action: ModSandboxReviewAction,
    ) -> Result<(Self, ModSandboxReviewActionOutcome), ModSandboxReviewError> {
        let mut next = self.clone();
        let outcome = next.dispatch(action)?;
        Ok((next, outcome))
    }

    /// 执行受控交互动作，更新确定性内存视图状态并返回显式意图与最新快照。
    pub fn dispatch(
        &mut self,
        action: ModSandboxReviewAction,
    ) -> Result<ModSandboxReviewActionOutcome, ModSandboxReviewError> {
        let intent = match action {
            ModSandboxReviewAction::SelectPack { pack_id } => {
                let trimmed = pack_id.trim();
                if !self.packs.contains_key(trimmed) {
                    return Err(ModSandboxReviewError::PackNotFound {
                        pack_id: trimmed.to_owned(),
                    });
                }
                let previous_pack_id = self.selected_pack_id.clone();
                if self.selected_pack_id.as_deref() != Some(trimmed) {
                    self.selected_pack_id = Some(trimmed.to_owned());
                    self.selected_violation_id = None;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModSandboxReviewIntent::PackSelected {
                    previous_pack_id,
                    current_pack_id: self.selected_pack_id.clone(),
                }
            }
            ModSandboxReviewAction::ClearPackSelection => {
                let previous_pack_id = self.selected_pack_id.clone();
                if self.selected_pack_id.is_some() || self.selected_violation_id.is_some() {
                    self.selected_pack_id = None;
                    self.selected_violation_id = None;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModSandboxReviewIntent::PackSelected {
                    previous_pack_id,
                    current_pack_id: None,
                }
            }
            ModSandboxReviewAction::SelectViolation {
                pack_id,
                violation_id,
            } => {
                let trimmed_pack = pack_id.trim();
                let trimmed_vid = violation_id.trim();
                let Some(pack) = self.packs.get(trimmed_pack) else {
                    return Err(ModSandboxReviewError::PackNotFound {
                        pack_id: trimmed_pack.to_owned(),
                    });
                };
                let evaluated = project_pack(
                    pack,
                    self.effective_preset(),
                    self.selected_pack_id.as_deref(),
                    self.selected_violation_id.as_deref(),
                );
                if !evaluated
                    .violations
                    .iter()
                    .any(|v| v.violation_id == trimmed_vid)
                {
                    return Err(ModSandboxReviewError::ViolationNotFound {
                        pack_id: trimmed_pack.to_owned(),
                        violation_id: trimmed_vid.to_owned(),
                    });
                }
                if self.selected_pack_id.as_deref() != Some(trimmed_pack)
                    || self.selected_violation_id.as_deref() != Some(trimmed_vid)
                {
                    self.selected_pack_id = Some(trimmed_pack.to_owned());
                    self.selected_violation_id = Some(trimmed_vid.to_owned());
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModSandboxReviewIntent::ViolationSelected {
                    pack_id: self.selected_pack_id.clone(),
                    violation_id: self.selected_violation_id.clone(),
                }
            }
            ModSandboxReviewAction::ClearViolationSelection => {
                if self.selected_violation_id.is_some() {
                    self.selected_violation_id = None;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModSandboxReviewIntent::ViolationSelected {
                    pack_id: self.selected_pack_id.clone(),
                    violation_id: None,
                }
            }
            ModSandboxReviewAction::SetFilter { filter } => {
                if self.filter != filter {
                    self.filter = filter;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModSandboxReviewIntent::FilterUpdated
            }
            ModSandboxReviewAction::SetSortOrder { sort_order } => {
                if self.sort_order != sort_order {
                    self.sort_order = sort_order;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModSandboxReviewIntent::SortOrderUpdated { sort_order }
            }
            ModSandboxReviewAction::SetComparisonPreset { preset } => {
                if self.comparison_preset != preset {
                    self.comparison_preset = preset;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModSandboxReviewIntent::ComparisonPresetUpdated {
                    comparison_preset: self.comparison_preset,
                }
            }
            ModSandboxReviewAction::ConfirmWarningAllowance { pack_id } => {
                let trimmed = pack_id.trim();
                let evaluated_preset = self.effective_preset();
                let projected = {
                    let Some(pack) = self.packs.get(trimmed) else {
                        return Err(ModSandboxReviewError::PackNotFound {
                            pack_id: trimmed.to_owned(),
                        });
                    };
                    project_pack(
                        pack,
                        evaluated_preset,
                        self.selected_pack_id.as_deref(),
                        self.selected_violation_id.as_deref(),
                    )
                };
                if projected.blocking_count > 0 {
                    return Err(ModSandboxReviewError::BlockingViolationsPreventAllowance {
                        pack_id: trimmed.to_owned(),
                        blocking_count: projected.blocking_count,
                        evaluated_preset,
                    });
                }
                if projected.warning_count == 0 {
                    return Err(ModSandboxReviewError::NoWarningsToConfirm {
                        pack_id: trimmed.to_owned(),
                    });
                }
                if let Some(pack) = self.packs.get_mut(trimmed) {
                    pack.disposition = SandboxPackDisposition::WarningApproved;
                }
                let updated_digest = self
                    .packs
                    .get(trimmed)
                    .map(|pack| {
                        project_pack(
                            pack,
                            evaluated_preset,
                            self.selected_pack_id.as_deref(),
                            self.selected_violation_id.as_deref(),
                        )
                        .pack_digest_blake3
                    })
                    .unwrap_or(projected.pack_digest_blake3);
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = ModSandboxReviewIntent::AllowPackWithWarnings {
                    pack_id: projected.pack_id,
                    mod_id: projected.mod_id,
                    pack_digest_blake3: updated_digest,
                    evaluated_preset,
                    warning_count: projected.warning_count,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            ModSandboxReviewAction::RequestQuarantinePack {
                pack_id,
                reason_code,
            } => {
                let trimmed = pack_id.trim();
                let trimmed_reason = reason_code.trim();
                if trimmed_reason.is_empty() {
                    return Err(ModSandboxReviewError::EmptyReasonCode {
                        pack_id: trimmed.to_owned(),
                    });
                }
                let evaluated_preset = self.effective_preset();
                let Some(pack) = self.packs.get_mut(trimmed) else {
                    return Err(ModSandboxReviewError::PackNotFound {
                        pack_id: trimmed.to_owned(),
                    });
                };
                pack.disposition = SandboxPackDisposition::Quarantined;
                let projected = project_pack(
                    pack,
                    evaluated_preset,
                    self.selected_pack_id.as_deref(),
                    self.selected_violation_id.as_deref(),
                );
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = ModSandboxReviewIntent::QuarantinePack {
                    pack_id: projected.pack_id,
                    mod_id: projected.mod_id,
                    pack_digest_blake3: projected.pack_digest_blake3,
                    reason_code: trimmed_reason.to_owned(),
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            ModSandboxReviewAction::RequestRollbackPack {
                pack_id,
                target_version,
            } => {
                let trimmed = pack_id.trim();
                let normalized_version = target_version
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let evaluated_preset = self.effective_preset();
                let Some(pack) = self.packs.get_mut(trimmed) else {
                    return Err(ModSandboxReviewError::PackNotFound {
                        pack_id: trimmed.to_owned(),
                    });
                };
                pack.disposition = SandboxPackDisposition::RollbackRequested;
                let projected = project_pack(
                    pack,
                    evaluated_preset,
                    self.selected_pack_id.as_deref(),
                    self.selected_violation_id.as_deref(),
                );
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = ModSandboxReviewIntent::RollbackPack {
                    pack_id: projected.pack_id,
                    mod_id: projected.mod_id,
                    pack_digest_blake3: projected.pack_digest_blake3,
                    target_version: normalized_version,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
        };

        let view = self.project_view();
        Ok(ModSandboxReviewActionOutcome { intent, view })
    }

    /// 投影当前 Mod 资产包沙箱审阅视图的不可变确定性快照。
    #[must_use]
    pub fn project_view(&self) -> ModSandboxReviewView {
        let evaluated_preset = self.effective_preset();
        let keyword_lower = self.filter.keyword.trim().to_ascii_lowercase();

        let mut summary = ModSandboxReviewSummary {
            total_packs: u32::try_from(self.packs.len()).unwrap_or(u32::MAX),
            ..ModSandboxReviewSummary::default()
        };

        let mut visible_packs = Vec::new();
        let mut all_visible_violations = Vec::new();

        for pack in self.packs.values() {
            let projected = project_pack(
                pack,
                evaluated_preset,
                self.selected_pack_id.as_deref(),
                self.selected_violation_id.as_deref(),
            );

            match projected.badge {
                SandboxReviewBadge::Passed => summary.passed_pack_count += 1,
                SandboxReviewBadge::Warning => summary.warning_pack_count += 1,
                SandboxReviewBadge::Blocked => summary.blocked_pack_count += 1,
            }
            match projected.disposition {
                SandboxPackDisposition::Unreviewed => {}
                SandboxPackDisposition::WarningApproved => {
                    if matches!(projected.badge, SandboxReviewBadge::Warning) {
                        summary.approved_warning_pack_count += 1;
                    }
                }
                SandboxPackDisposition::Quarantined => summary.quarantined_pack_count += 1,
                SandboxPackDisposition::RollbackRequested => {
                    summary.rollback_requested_pack_count += 1;
                }
            }

            summary.total_violations = summary
                .total_violations
                .saturating_add(u32::try_from(projected.violations.len()).unwrap_or(u32::MAX));
            for violation in &projected.violations {
                *summary
                    .counts_by_severity
                    .entry(violation.severity)
                    .or_insert(0) += 1;
                *summary
                    .counts_by_category
                    .entry(violation.category)
                    .or_insert(0) += 1;
                if violation_matches_filter(violation, &self.filter, &keyword_lower) {
                    all_visible_violations.push(violation.clone());
                }
            }

            if pack_matches_filter(&projected, &self.filter, &keyword_lower) {
                visible_packs.push(projected);
            }
        }

        sort_packs(&mut visible_packs, self.sort_order);
        all_visible_violations.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.category.discriminant().cmp(&b.category.discriminant()))
                .then_with(|| a.pack_id.cmp(&b.pack_id))
                .then_with(|| a.violation_id.cmp(&b.violation_id))
                .then_with(|| a.target_path.cmp(&b.target_path))
        });

        summary.visible_packs = u32::try_from(visible_packs.len()).unwrap_or(u32::MAX);
        summary.visible_violations =
            u32::try_from(all_visible_violations.len()).unwrap_or(u32::MAX);
        summary.overall_verdict = if summary.blocked_pack_count > 0 {
            SandboxReviewVerdict::BlockedByViolations
        } else if summary.warning_pack_count > summary.approved_warning_pack_count {
            SandboxReviewVerdict::PendingWarningConfirmation
        } else if summary.approved_warning_pack_count > 0 {
            SandboxReviewVerdict::ApprovedWithWarnings
        } else {
            SandboxReviewVerdict::ApprovedClean
        };

        let mut view = ModSandboxReviewView {
            schema_version: MOD_SANDBOX_REVIEW_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            active_preset: self.active_preset,
            comparison_preset: self.comparison_preset,
            selected_pack_id: self.selected_pack_id.clone(),
            selected_violation_id: self.selected_violation_id.clone(),
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            summary,
            packs: visible_packs,
            visible_violations: all_visible_violations,
            digest_blake3: [0u8; 32],
        };
        view.digest_blake3 = compute_view_digest(&view);
        view
    }

    /// 计算视图模型内部状态的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn state_digest_blake3(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.write_str(MOD_SANDBOX_REVIEW_STATE_DIGEST_DOMAIN);
        h.write_u32(MOD_SANDBOX_REVIEW_VIEW_SCHEMA_VERSION);
        h.write_u64(self.view_revision);
        h.write_u32(self.active_preset.discriminant());
        write_opt_u32_hash(
            &mut h,
            self.comparison_preset.map(SandboxQuotaPreset::discriminant),
        );
        write_opt_str_hash(&mut h, self.selected_pack_id.as_deref());
        write_opt_str_hash(&mut h, self.selected_violation_id.as_deref());
        write_filter_hash(&mut h, &self.filter);
        h.write_u32(self.sort_order.discriminant());
        h.write_u64(self.packs.len() as u64);
        for pack in self.packs.values() {
            h.write_str(&pack.pack_id);
            h.write_str(&pack.mod_id);
            h.write_str(&pack.pack_version);
            h.write_u32(pack.pack_kind.discriminant());
            write_opt_str_hash(&mut h, pack.base_pack_id.as_deref());
            h.write_u32(pack.audited_preset.discriminant());
            h.write_u64(pack.audit_tick);
            h.write_u64(pack.usage.total_bytes);
            h.write_u32(pack.usage.entry_count);
            h.write_u64(pack.usage.max_single_file_bytes);
            h.write_u32(pack.usage.max_path_depth);
            h.write_u32(pack.usage.patch_op_count);
            h.write_u32(pack.disposition.discriminant());
            h.write_u64(pack.explicit_violations.len() as u64);
            for v in &pack.explicit_violations {
                h.write_str(&v.violation_id);
                h.write_u32(v.category.discriminant());
                h.write_u32(v.severity.discriminant());
                h.write_str(&v.diagnostic_code);
                h.write_str(&v.target_path);
                h.write_str(&v.detail);
            }
        }
        h.write_u64(self.pending_intents.len() as u64);
        for intent in &self.pending_intents {
            write_intent_hash(&mut h, intent);
        }
        h.finalize()
    }

    /// 返回内部状态指纹的 64 位小写十六进制字符串。
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3())
    }

    /// 复用缓冲区 `out` 写入内部状态指纹的 64 位小写十六进制字符串。
    pub fn state_digest_hex_into(&self, out: &mut String) {
        let digest = self.state_digest_blake3();
        write_hex_32_into(out, &digest);
    }
}

/// 纯整数计算资源占用万分比（`10_000` 表示 100.00%，零浮点，防溢出）。
#[must_use]
pub fn compute_quota_usage_bps(used: u64, limit: u64) -> u32 {
    if limit == 0 {
        return if used == 0 { 0 } else { u32::MAX };
    }
    let scaled = u128::from(used) * u128::from(MOD_SANDBOX_REVIEW_QUOTA_FULL_BPS);
    let ratio = scaled / u128::from(limit);
    u32::try_from(ratio).unwrap_or(u32::MAX)
}

fn project_pack(
    pack: &NormalizedPack,
    evaluated_preset: SandboxQuotaPreset,
    selected_pack_id: Option<&str>,
    selected_violation_id: Option<&str>,
) -> ModSandboxPackReviewView {
    let limits = evaluated_preset.quota_limits();
    let is_selected = selected_pack_id == Some(pack.pack_id.as_str());

    let metric_pairs: [(SandboxQuotaMetricKind, u64, u64); 5] = [
        (
            SandboxQuotaMetricKind::TotalBytes,
            pack.usage.total_bytes,
            limits.max_total_bytes,
        ),
        (
            SandboxQuotaMetricKind::EntryCount,
            u64::from(pack.usage.entry_count),
            u64::from(limits.max_entry_count),
        ),
        (
            SandboxQuotaMetricKind::MaxSingleFileBytes,
            pack.usage.max_single_file_bytes,
            limits.max_single_file_bytes,
        ),
        (
            SandboxQuotaMetricKind::MaxPathDepth,
            u64::from(pack.usage.max_path_depth),
            u64::from(limits.max_path_depth),
        ),
        (
            SandboxQuotaMetricKind::PatchOpCount,
            u64::from(pack.usage.patch_op_count),
            u64::from(limits.max_patch_ops),
        ),
    ];

    let mut quota_metrics = Vec::with_capacity(5);
    let mut peak_quota_bps = 0u32;
    let mut explicit_categories = BTreeSet::new();
    let mut existing_ids = BTreeSet::new();
    let mut violations = Vec::with_capacity(pack.explicit_violations.len() + 5);

    for v in &pack.explicit_violations {
        explicit_categories.insert(v.category);
        existing_ids.insert(v.violation_id.clone());
        violations.push(SandboxViolationView {
            violation_id: v.violation_id.clone(),
            pack_id: pack.pack_id.clone(),
            pack_kind: pack.pack_kind,
            category: v.category,
            severity: v.severity,
            diagnostic_code: v.diagnostic_code.clone(),
            target_path: v.target_path.clone(),
            detail: v.detail.clone(),
            is_selected: is_selected && selected_violation_id == Some(v.violation_id.as_str()),
        });
    }

    for (metric, used, limit) in metric_pairs {
        let usage_bps = compute_quota_usage_bps(used, limit);
        if usage_bps > peak_quota_bps {
            peak_quota_bps = usage_bps;
        }
        let badge = if used > limit {
            SandboxReviewBadge::Blocked
        } else if usage_bps >= limits.warn_threshold_bps {
            SandboxReviewBadge::Warning
        } else {
            SandboxReviewBadge::Passed
        };
        quota_metrics.push(SandboxQuotaMetricView {
            metric,
            used,
            limit,
            usage_bps,
            warn_threshold_bps: limits.warn_threshold_bps,
            badge,
        });

        match badge {
            SandboxReviewBadge::Blocked => {
                let category = metric.exceeded_category();
                if !explicit_categories.contains(&category) {
                    let violation_id = format!("auto.quota.{}.{}", pack.pack_id, metric.as_str());
                    if existing_ids.insert(violation_id.clone()) {
                        let sel =
                            is_selected && selected_violation_id == Some(violation_id.as_str());
                        violations.push(SandboxViolationView {
                            violation_id,
                            pack_id: pack.pack_id.clone(),
                            pack_kind: pack.pack_kind,
                            category,
                            severity: SandboxFindingSeverity::Blocking,
                            diagnostic_code: category.code().to_owned(),
                            target_path: format!("quota/{}", metric.as_str()),
                            detail: format!("used={used},limit={limit},usage_bps={usage_bps}"),
                            is_selected: sel,
                        });
                    }
                }
            }
            SandboxReviewBadge::Warning => {
                let violation_id = format!("auto.warn.{}.{}", pack.pack_id, metric.as_str());
                if existing_ids.insert(violation_id.clone()) {
                    let sel = is_selected && selected_violation_id == Some(violation_id.as_str());
                    violations.push(SandboxViolationView {
                        violation_id,
                        pack_id: pack.pack_id.clone(),
                        pack_kind: pack.pack_kind,
                        category: SandboxViolationCategory::NearQuotaThreshold,
                        severity: SandboxFindingSeverity::Warning,
                        diagnostic_code: SandboxViolationCategory::NearQuotaThreshold
                            .code()
                            .to_owned(),
                        target_path: format!("quota/{}", metric.as_str()),
                        detail: format!(
                            "used={used},limit={limit},usage_bps={usage_bps},warn_threshold_bps={}",
                            limits.warn_threshold_bps
                        ),
                        is_selected: sel,
                    });
                }
            }
            SandboxReviewBadge::Passed => {}
        }
    }

    violations.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.category.discriminant().cmp(&b.category.discriminant()))
            .then_with(|| a.violation_id.cmp(&b.violation_id))
            .then_with(|| a.target_path.cmp(&b.target_path))
            .then_with(|| a.diagnostic_code.cmp(&b.diagnostic_code))
    });

    let mut warning_count = 0u32;
    let mut blocking_count = 0u32;
    for v in &violations {
        match v.severity {
            SandboxFindingSeverity::Info => {}
            SandboxFindingSeverity::Warning => warning_count += 1,
            SandboxFindingSeverity::Blocking => blocking_count += 1,
        }
    }

    let badge = if blocking_count > 0 {
        SandboxReviewBadge::Blocked
    } else if warning_count > 0 {
        SandboxReviewBadge::Warning
    } else {
        SandboxReviewBadge::Passed
    };

    let verdict = if blocking_count > 0 {
        SandboxReviewVerdict::BlockedByViolations
    } else if warning_count > 0 {
        if matches!(pack.disposition, SandboxPackDisposition::WarningApproved) {
            SandboxReviewVerdict::ApprovedWithWarnings
        } else {
            SandboxReviewVerdict::PendingWarningConfirmation
        }
    } else {
        SandboxReviewVerdict::ApprovedClean
    };

    let mut view = ModSandboxPackReviewView {
        pack_id: pack.pack_id.clone(),
        mod_id: pack.mod_id.clone(),
        pack_version: pack.pack_version.clone(),
        pack_kind: pack.pack_kind,
        base_pack_id: pack.base_pack_id.clone(),
        audited_preset: pack.audited_preset,
        evaluated_preset,
        audit_tick: pack.audit_tick,
        badge,
        verdict,
        disposition: pack.disposition,
        is_selected,
        peak_quota_bps,
        warning_count,
        blocking_count,
        quota_metrics,
        violations,
        pack_digest_blake3: [0u8; 32],
    };
    view.pack_digest_blake3 = compute_pack_view_digest(&view);
    view
}

fn violation_matches_filter(
    v: &SandboxViolationView,
    filter: &ModSandboxReviewFilter,
    keyword_lower: &str,
) -> bool {
    if let Some(sev) = filter.severity
        && v.severity != sev
    {
        return false;
    }
    if let Some(cat) = filter.category
        && v.category != cat
    {
        return false;
    }
    if let Some(kind) = filter.pack_kind
        && v.pack_kind != kind
    {
        return false;
    }
    if keyword_lower.is_empty() {
        return true;
    }
    v.pack_id.to_ascii_lowercase().contains(keyword_lower)
        || v.violation_id.to_ascii_lowercase().contains(keyword_lower)
        || v.diagnostic_code
            .to_ascii_lowercase()
            .contains(keyword_lower)
        || v.target_path.to_ascii_lowercase().contains(keyword_lower)
        || v.detail.to_ascii_lowercase().contains(keyword_lower)
}

fn pack_matches_filter(
    pack: &ModSandboxPackReviewView,
    filter: &ModSandboxReviewFilter,
    keyword_lower: &str,
) -> bool {
    if let Some(kind) = filter.pack_kind
        && pack.pack_kind != kind
    {
        return false;
    }
    if let Some(badge) = filter.badge
        && pack.badge != badge
    {
        return false;
    }
    if filter.severity.is_some() || filter.category.is_some() {
        let has_matching_violation = pack.violations.iter().any(|v| {
            let sev_ok = filter.severity.is_none_or(|sev| v.severity == sev);
            let cat_ok = filter.category.is_none_or(|cat| v.category == cat);
            sev_ok && cat_ok
        });
        if !has_matching_violation {
            return false;
        }
    }
    if keyword_lower.is_empty() {
        return true;
    }
    pack.pack_id.to_ascii_lowercase().contains(keyword_lower)
        || pack.mod_id.to_ascii_lowercase().contains(keyword_lower)
        || pack
            .pack_version
            .to_ascii_lowercase()
            .contains(keyword_lower)
        || pack
            .base_pack_id
            .as_deref()
            .is_some_and(|b| b.to_ascii_lowercase().contains(keyword_lower))
        || pack.violations.iter().any(|v| {
            v.violation_id.to_ascii_lowercase().contains(keyword_lower)
                || v.diagnostic_code
                    .to_ascii_lowercase()
                    .contains(keyword_lower)
                || v.target_path.to_ascii_lowercase().contains(keyword_lower)
                || v.detail.to_ascii_lowercase().contains(keyword_lower)
        })
}

fn sort_packs(packs: &mut [ModSandboxPackReviewView], sort_order: SandboxReviewSortOrder) {
    packs.sort_by(|a, b| match sort_order {
        SandboxReviewSortOrder::SeverityDescThenPackIdAsc => b
            .badge
            .cmp(&a.badge)
            .then_with(|| b.peak_quota_bps.cmp(&a.peak_quota_bps))
            .then_with(|| a.pack_id.cmp(&b.pack_id)),
        SandboxReviewSortOrder::PackIdAsc => a.pack_id.cmp(&b.pack_id),
        SandboxReviewSortOrder::QuotaUsageDescThenPackIdAsc => b
            .peak_quota_bps
            .cmp(&a.peak_quota_bps)
            .then_with(|| a.pack_id.cmp(&b.pack_id)),
        SandboxReviewSortOrder::ViolationCountDescThenPackIdAsc => b
            .violations
            .len()
            .cmp(&a.violations.len())
            .then_with(|| b.blocking_count.cmp(&a.blocking_count))
            .then_with(|| a.pack_id.cmp(&b.pack_id)),
    });
}

// ============================================================================
// 域隔离 BLAKE3 摘要计算
// ============================================================================

fn write_opt_str_hash(h: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(text) => {
            h.write_bool(true);
            h.write_str(text);
        }
        None => h.write_bool(false),
    }
}

fn write_opt_u32_hash(h: &mut Blake3Hasher, value: Option<u32>) {
    match value {
        Some(num) => {
            h.write_bool(true);
            h.write_u32(num);
        }
        None => h.write_bool(false),
    }
}

fn write_filter_hash(h: &mut Blake3Hasher, filter: &ModSandboxReviewFilter) {
    write_opt_u32_hash(h, filter.severity.map(SandboxFindingSeverity::discriminant));
    write_opt_u32_hash(
        h,
        filter.category.map(SandboxViolationCategory::discriminant),
    );
    write_opt_u32_hash(h, filter.pack_kind.map(ModPackKind::discriminant));
    write_opt_u32_hash(h, filter.badge.map(SandboxReviewBadge::discriminant));
    h.write_str(&filter.keyword);
}

fn write_violation_hash(h: &mut Blake3Hasher, v: &SandboxViolationView) {
    h.write_str(&v.violation_id);
    h.write_str(&v.pack_id);
    h.write_u32(v.pack_kind.discriminant());
    h.write_u32(v.category.discriminant());
    h.write_u32(v.severity.discriminant());
    h.write_str(&v.diagnostic_code);
    h.write_str(&v.target_path);
    h.write_str(&v.detail);
    h.write_bool(v.is_selected);
}

fn compute_pack_view_digest(pack: &ModSandboxPackReviewView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(MOD_SANDBOX_REVIEW_PACK_DIGEST_DOMAIN);
    h.write_u32(MOD_SANDBOX_REVIEW_VIEW_SCHEMA_VERSION);
    h.write_str(&pack.pack_id);
    h.write_str(&pack.mod_id);
    h.write_str(&pack.pack_version);
    h.write_u32(pack.pack_kind.discriminant());
    write_opt_str_hash(&mut h, pack.base_pack_id.as_deref());
    h.write_u32(pack.audited_preset.discriminant());
    h.write_u32(pack.evaluated_preset.discriminant());
    h.write_u64(pack.audit_tick);
    h.write_u32(pack.badge.discriminant());
    h.write_u32(pack.verdict.discriminant());
    h.write_u32(pack.disposition.discriminant());
    h.write_bool(pack.is_selected);
    h.write_u32(pack.peak_quota_bps);
    h.write_u32(pack.warning_count);
    h.write_u32(pack.blocking_count);
    h.write_u64(pack.quota_metrics.len() as u64);
    for m in &pack.quota_metrics {
        h.write_u32(m.metric.discriminant());
        h.write_u64(m.used);
        h.write_u64(m.limit);
        h.write_u32(m.usage_bps);
        h.write_u32(m.warn_threshold_bps);
        h.write_u32(m.badge.discriminant());
    }
    h.write_u64(pack.violations.len() as u64);
    for v in &pack.violations {
        write_violation_hash(&mut h, v);
    }
    h.finalize()
}

fn compute_view_digest(view: &ModSandboxReviewView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(MOD_SANDBOX_REVIEW_VIEW_DIGEST_DOMAIN);
    h.write_u32(view.schema_version);
    h.write_u64(view.view_revision);
    h.write_u32(view.active_preset.discriminant());
    write_opt_u32_hash(
        &mut h,
        view.comparison_preset.map(SandboxQuotaPreset::discriminant),
    );
    write_opt_str_hash(&mut h, view.selected_pack_id.as_deref());
    write_opt_str_hash(&mut h, view.selected_violation_id.as_deref());
    write_filter_hash(&mut h, &view.filter);
    h.write_u32(view.sort_order.discriminant());

    h.write_u32(view.summary.total_packs);
    h.write_u32(view.summary.visible_packs);
    h.write_u32(view.summary.passed_pack_count);
    h.write_u32(view.summary.warning_pack_count);
    h.write_u32(view.summary.blocked_pack_count);
    h.write_u32(view.summary.approved_warning_pack_count);
    h.write_u32(view.summary.quarantined_pack_count);
    h.write_u32(view.summary.rollback_requested_pack_count);
    h.write_u32(view.summary.total_violations);
    h.write_u32(view.summary.visible_violations);
    h.write_u64(view.summary.counts_by_severity.len() as u64);
    for (&sev, &count) in &view.summary.counts_by_severity {
        h.write_u32(sev.discriminant());
        h.write_u32(count);
    }
    h.write_u64(view.summary.counts_by_category.len() as u64);
    for (&cat, &count) in &view.summary.counts_by_category {
        h.write_u32(cat.discriminant());
        h.write_u32(count);
    }
    h.write_u32(view.summary.overall_verdict.discriminant());

    h.write_u64(view.packs.len() as u64);
    for pack in &view.packs {
        h.write_bytes(&pack.pack_digest_blake3);
    }

    h.write_u64(view.visible_violations.len() as u64);
    for v in &view.visible_violations {
        write_violation_hash(&mut h, v);
    }
    h.finalize()
}

fn write_intent_hash(h: &mut Blake3Hasher, intent: &ModSandboxReviewIntent) {
    match intent {
        ModSandboxReviewIntent::PackSelected {
            previous_pack_id,
            current_pack_id,
        } => {
            h.write_u32(1);
            write_opt_str_hash(h, previous_pack_id.as_deref());
            write_opt_str_hash(h, current_pack_id.as_deref());
        }
        ModSandboxReviewIntent::ViolationSelected {
            pack_id,
            violation_id,
        } => {
            h.write_u32(2);
            write_opt_str_hash(h, pack_id.as_deref());
            write_opt_str_hash(h, violation_id.as_deref());
        }
        ModSandboxReviewIntent::FilterUpdated => {
            h.write_u32(3);
        }
        ModSandboxReviewIntent::SortOrderUpdated { sort_order } => {
            h.write_u32(4);
            h.write_u32(sort_order.discriminant());
        }
        ModSandboxReviewIntent::ComparisonPresetUpdated { comparison_preset } => {
            h.write_u32(5);
            write_opt_u32_hash(h, comparison_preset.map(SandboxQuotaPreset::discriminant));
        }
        ModSandboxReviewIntent::AllowPackWithWarnings {
            pack_id,
            mod_id,
            pack_digest_blake3,
            evaluated_preset,
            warning_count,
        } => {
            h.write_u32(6);
            h.write_str(pack_id);
            h.write_str(mod_id);
            h.write_bytes(pack_digest_blake3);
            h.write_u32(evaluated_preset.discriminant());
            h.write_u32(*warning_count);
        }
        ModSandboxReviewIntent::QuarantinePack {
            pack_id,
            mod_id,
            pack_digest_blake3,
            reason_code,
        } => {
            h.write_u32(7);
            h.write_str(pack_id);
            h.write_str(mod_id);
            h.write_bytes(pack_digest_blake3);
            h.write_str(reason_code);
        }
        ModSandboxReviewIntent::RollbackPack {
            pack_id,
            mod_id,
            pack_digest_blake3,
            target_version,
        } => {
            h.write_u32(8);
            h.write_str(pack_id);
            h.write_str(mod_id);
            h.write_bytes(pack_digest_blake3);
            write_opt_str_hash(h, target_version.as_deref());
        }
    }
}

// ============================================================================
// 规范化 JSON 导出（含 *_into 缓冲复用版本）
// ============================================================================

/// 将 [`ModSandboxReviewView`] 格式化为确定性 LF 换行规范 JSON 字符串。
#[must_use]
pub fn format_mod_sandbox_review_view_json(view: &ModSandboxReviewView) -> String {
    let mut out = String::new();
    format_mod_sandbox_review_view_json_into(view, &mut out);
    out
}

/// 将 [`ModSandboxReviewView`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_mod_sandbox_review_view_json_into(view: &ModSandboxReviewView, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_u32_into(out, view.schema_version);
    out.push_str(",\n");

    out.push_str("  \"view_revision\": ");
    push_u64_into(out, view.view_revision);
    out.push_str(",\n");

    out.push_str("  \"active_preset\": ");
    push_json_str(out, view.active_preset.as_str());
    out.push_str(",\n");

    out.push_str("  \"comparison_preset\": ");
    push_json_opt_str(out, view.comparison_preset.map(SandboxQuotaPreset::as_str));
    out.push_str(",\n");

    out.push_str("  \"selected_pack_id\": ");
    push_json_opt_str(out, view.selected_pack_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"selected_violation_id\": ");
    push_json_opt_str(out, view.selected_violation_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"sort_order\": ");
    push_json_str(out, view.sort_order.as_str());
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_str(out, &view.digest_hex());
    out.push_str(",\n");

    out.push_str("  \"filter\": {\n");
    out.push_str("    \"severity\": ");
    push_json_opt_str(
        out,
        view.filter.severity.map(SandboxFindingSeverity::as_str),
    );
    out.push_str(",\n");
    out.push_str("    \"category\": ");
    push_json_opt_str(
        out,
        view.filter.category.map(SandboxViolationCategory::as_str),
    );
    out.push_str(",\n");
    out.push_str("    \"pack_kind\": ");
    push_json_opt_str(out, view.filter.pack_kind.map(ModPackKind::as_str));
    out.push_str(",\n");
    out.push_str("    \"badge\": ");
    push_json_opt_str(out, view.filter.badge.map(SandboxReviewBadge::as_str));
    out.push_str(",\n");
    out.push_str("    \"keyword\": ");
    push_json_str(out, &view.filter.keyword);
    out.push_str("\n  },\n");

    out.push_str("  \"summary\": {\n");
    out.push_str("    \"total_packs\": ");
    push_u32_into(out, view.summary.total_packs);
    out.push_str(",\n");
    out.push_str("    \"visible_packs\": ");
    push_u32_into(out, view.summary.visible_packs);
    out.push_str(",\n");
    out.push_str("    \"passed_pack_count\": ");
    push_u32_into(out, view.summary.passed_pack_count);
    out.push_str(",\n");
    out.push_str("    \"warning_pack_count\": ");
    push_u32_into(out, view.summary.warning_pack_count);
    out.push_str(",\n");
    out.push_str("    \"blocked_pack_count\": ");
    push_u32_into(out, view.summary.blocked_pack_count);
    out.push_str(",\n");
    out.push_str("    \"approved_warning_pack_count\": ");
    push_u32_into(out, view.summary.approved_warning_pack_count);
    out.push_str(",\n");
    out.push_str("    \"quarantined_pack_count\": ");
    push_u32_into(out, view.summary.quarantined_pack_count);
    out.push_str(",\n");
    out.push_str("    \"rollback_requested_pack_count\": ");
    push_u32_into(out, view.summary.rollback_requested_pack_count);
    out.push_str(",\n");
    out.push_str("    \"total_violations\": ");
    push_u32_into(out, view.summary.total_violations);
    out.push_str(",\n");
    out.push_str("    \"visible_violations\": ");
    push_u32_into(out, view.summary.visible_violations);
    out.push_str(",\n");
    out.push_str("    \"counts_by_severity\": ");
    push_severity_counts_json(out, &view.summary.counts_by_severity);
    out.push_str(",\n");
    out.push_str("    \"counts_by_category\": ");
    push_category_counts_json(out, &view.summary.counts_by_category);
    out.push_str(",\n");
    out.push_str("    \"overall_verdict\": ");
    push_json_str(out, view.summary.overall_verdict.as_str());
    out.push_str("\n  },\n");

    out.push_str("  \"packs\": [");
    if !view.packs.is_empty() {
        out.push('\n');
        for (idx, pack) in view.packs.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"pack_id\": ");
            push_json_str(out, &pack.pack_id);
            out.push_str(",\n");
            out.push_str("      \"mod_id\": ");
            push_json_str(out, &pack.mod_id);
            out.push_str(",\n");
            out.push_str("      \"pack_version\": ");
            push_json_str(out, &pack.pack_version);
            out.push_str(",\n");
            out.push_str("      \"pack_kind\": ");
            push_json_str(out, pack.pack_kind.as_str());
            out.push_str(",\n");
            out.push_str("      \"base_pack_id\": ");
            push_json_opt_str(out, pack.base_pack_id.as_deref());
            out.push_str(",\n");
            out.push_str("      \"audited_preset\": ");
            push_json_str(out, pack.audited_preset.as_str());
            out.push_str(",\n");
            out.push_str("      \"evaluated_preset\": ");
            push_json_str(out, pack.evaluated_preset.as_str());
            out.push_str(",\n");
            out.push_str("      \"audit_tick\": ");
            push_u64_into(out, pack.audit_tick);
            out.push_str(",\n");
            out.push_str("      \"badge\": ");
            push_json_str(out, pack.badge.as_str());
            out.push_str(",\n");
            out.push_str("      \"verdict\": ");
            push_json_str(out, pack.verdict.as_str());
            out.push_str(",\n");
            out.push_str("      \"disposition\": ");
            push_json_str(out, pack.disposition.as_str());
            out.push_str(",\n");
            out.push_str("      \"is_selected\": ");
            push_bool_into(out, pack.is_selected);
            out.push_str(",\n");
            out.push_str("      \"peak_quota_bps\": ");
            push_u32_into(out, pack.peak_quota_bps);
            out.push_str(",\n");
            out.push_str("      \"warning_count\": ");
            push_u32_into(out, pack.warning_count);
            out.push_str(",\n");
            out.push_str("      \"blocking_count\": ");
            push_u32_into(out, pack.blocking_count);
            out.push_str(",\n");
            out.push_str("      \"pack_digest_blake3\": ");
            push_json_str(out, &pack.pack_digest_hex());
            out.push_str(",\n");

            out.push_str("      \"quota_metrics\": [");
            if !pack.quota_metrics.is_empty() {
                out.push('\n');
                for (m_idx, metric) in pack.quota_metrics.iter().enumerate() {
                    out.push_str("        {\n");
                    out.push_str("          \"metric\": ");
                    push_json_str(out, metric.metric.as_str());
                    out.push_str(",\n");
                    out.push_str("          \"used\": ");
                    push_u64_into(out, metric.used);
                    out.push_str(",\n");
                    out.push_str("          \"limit\": ");
                    push_u64_into(out, metric.limit);
                    out.push_str(",\n");
                    out.push_str("          \"usage_bps\": ");
                    push_u32_into(out, metric.usage_bps);
                    out.push_str(",\n");
                    out.push_str("          \"warn_threshold_bps\": ");
                    push_u32_into(out, metric.warn_threshold_bps);
                    out.push_str(",\n");
                    out.push_str("          \"badge\": ");
                    push_json_str(out, metric.badge.as_str());
                    out.push_str("\n        }");
                    if m_idx + 1 < pack.quota_metrics.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("      ");
            }
            out.push_str("],\n");

            out.push_str("      \"violations\": [");
            if !pack.violations.is_empty() {
                out.push('\n');
                for (v_idx, violation) in pack.violations.iter().enumerate() {
                    push_json_violation(out, violation, 8);
                    if v_idx + 1 < pack.violations.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("      ");
            }
            out.push_str("]\n    }");
            if idx + 1 < view.packs.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"visible_violations\": [");
    if !view.visible_violations.is_empty() {
        out.push('\n');
        for (idx, violation) in view.visible_violations.iter().enumerate() {
            push_json_violation(out, violation, 4);
            if idx + 1 < view.visible_violations.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

fn push_json_violation(out: &mut String, v: &SandboxViolationView, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 2);
    out.push_str(&pad);
    out.push_str("{\n");
    out.push_str(&inner);
    out.push_str("\"violation_id\": ");
    push_json_str(out, &v.violation_id);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"pack_id\": ");
    push_json_str(out, &v.pack_id);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"pack_kind\": ");
    push_json_str(out, v.pack_kind.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"category\": ");
    push_json_str(out, v.category.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"severity\": ");
    push_json_str(out, v.severity.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"diagnostic_code\": ");
    push_json_str(out, &v.diagnostic_code);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"target_path\": ");
    push_json_str(out, &v.target_path);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"detail\": ");
    push_json_str(out, &v.detail);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"is_selected\": ");
    push_bool_into(out, v.is_selected);
    out.push('\n');
    out.push_str(&pad);
    out.push('}');
}

// ============================================================================
// 规范化 RON 导出（含 *_into 缓冲复用版本）
// ============================================================================

/// 将 [`ModSandboxReviewView`] 格式化为确定性 LF 换行规范 RON 字符串。
#[must_use]
pub fn format_mod_sandbox_review_view_ron(view: &ModSandboxReviewView) -> String {
    let mut out = String::new();
    format_mod_sandbox_review_view_ron_into(view, &mut out);
    out
}

/// 将 [`ModSandboxReviewView`] 写入复用缓冲区 `out`（清空后输出确定性 LF RON）。
pub fn format_mod_sandbox_review_view_ron_into(view: &ModSandboxReviewView, out: &mut String) {
    out.clear();
    out.push_str("ModSandboxReviewView(\n");

    out.push_str("    schema_version: ");
    push_u32_into(out, view.schema_version);
    out.push_str(",\n");

    out.push_str("    view_revision: ");
    push_u64_into(out, view.view_revision);
    out.push_str(",\n");

    out.push_str("    active_preset: ");
    push_ron_str(out, view.active_preset.as_str());
    out.push_str(",\n");

    out.push_str("    comparison_preset: ");
    push_ron_opt_str(out, view.comparison_preset.map(SandboxQuotaPreset::as_str));
    out.push_str(",\n");

    out.push_str("    selected_pack_id: ");
    push_ron_opt_str(out, view.selected_pack_id.as_deref());
    out.push_str(",\n");

    out.push_str("    selected_violation_id: ");
    push_ron_opt_str(out, view.selected_violation_id.as_deref());
    out.push_str(",\n");

    out.push_str("    sort_order: ");
    push_ron_str(out, view.sort_order.as_str());
    out.push_str(",\n");

    out.push_str("    digest_blake3: ");
    push_ron_str(out, &view.digest_hex());
    out.push_str(",\n");

    out.push_str("    filter: ModSandboxReviewFilter(\n");
    out.push_str("        severity: ");
    push_ron_opt_str(
        out,
        view.filter.severity.map(SandboxFindingSeverity::as_str),
    );
    out.push_str(",\n");
    out.push_str("        category: ");
    push_ron_opt_str(
        out,
        view.filter.category.map(SandboxViolationCategory::as_str),
    );
    out.push_str(",\n");
    out.push_str("        pack_kind: ");
    push_ron_opt_str(out, view.filter.pack_kind.map(ModPackKind::as_str));
    out.push_str(",\n");
    out.push_str("        badge: ");
    push_ron_opt_str(out, view.filter.badge.map(SandboxReviewBadge::as_str));
    out.push_str(",\n");
    out.push_str("        keyword: ");
    push_ron_str(out, &view.filter.keyword);
    out.push_str(",\n    ),\n");

    out.push_str("    summary: ModSandboxReviewSummary(\n");
    out.push_str("        total_packs: ");
    push_u32_into(out, view.summary.total_packs);
    out.push_str(",\n");
    out.push_str("        visible_packs: ");
    push_u32_into(out, view.summary.visible_packs);
    out.push_str(",\n");
    out.push_str("        passed_pack_count: ");
    push_u32_into(out, view.summary.passed_pack_count);
    out.push_str(",\n");
    out.push_str("        warning_pack_count: ");
    push_u32_into(out, view.summary.warning_pack_count);
    out.push_str(",\n");
    out.push_str("        blocked_pack_count: ");
    push_u32_into(out, view.summary.blocked_pack_count);
    out.push_str(",\n");
    out.push_str("        approved_warning_pack_count: ");
    push_u32_into(out, view.summary.approved_warning_pack_count);
    out.push_str(",\n");
    out.push_str("        quarantined_pack_count: ");
    push_u32_into(out, view.summary.quarantined_pack_count);
    out.push_str(",\n");
    out.push_str("        rollback_requested_pack_count: ");
    push_u32_into(out, view.summary.rollback_requested_pack_count);
    out.push_str(",\n");
    out.push_str("        total_violations: ");
    push_u32_into(out, view.summary.total_violations);
    out.push_str(",\n");
    out.push_str("        visible_violations: ");
    push_u32_into(out, view.summary.visible_violations);
    out.push_str(",\n");
    out.push_str("        counts_by_severity: ");
    push_severity_counts_ron(out, &view.summary.counts_by_severity);
    out.push_str(",\n");
    out.push_str("        counts_by_category: ");
    push_category_counts_ron(out, &view.summary.counts_by_category);
    out.push_str(",\n");
    out.push_str("        overall_verdict: ");
    push_ron_str(out, view.summary.overall_verdict.as_str());
    out.push_str(",\n    ),\n");

    out.push_str("    packs: [");
    if !view.packs.is_empty() {
        out.push('\n');
        for pack in &view.packs {
            out.push_str("        ModSandboxPackReviewView(\n");
            out.push_str("            pack_id: ");
            push_ron_str(out, &pack.pack_id);
            out.push_str(",\n");
            out.push_str("            mod_id: ");
            push_ron_str(out, &pack.mod_id);
            out.push_str(",\n");
            out.push_str("            pack_version: ");
            push_ron_str(out, &pack.pack_version);
            out.push_str(",\n");
            out.push_str("            pack_kind: ");
            push_ron_str(out, pack.pack_kind.as_str());
            out.push_str(",\n");
            out.push_str("            base_pack_id: ");
            push_ron_opt_str(out, pack.base_pack_id.as_deref());
            out.push_str(",\n");
            out.push_str("            audited_preset: ");
            push_ron_str(out, pack.audited_preset.as_str());
            out.push_str(",\n");
            out.push_str("            evaluated_preset: ");
            push_ron_str(out, pack.evaluated_preset.as_str());
            out.push_str(",\n");
            out.push_str("            audit_tick: ");
            push_u64_into(out, pack.audit_tick);
            out.push_str(",\n");
            out.push_str("            badge: ");
            push_ron_str(out, pack.badge.as_str());
            out.push_str(",\n");
            out.push_str("            verdict: ");
            push_ron_str(out, pack.verdict.as_str());
            out.push_str(",\n");
            out.push_str("            disposition: ");
            push_ron_str(out, pack.disposition.as_str());
            out.push_str(",\n");
            out.push_str("            is_selected: ");
            push_bool_into(out, pack.is_selected);
            out.push_str(",\n");
            out.push_str("            peak_quota_bps: ");
            push_u32_into(out, pack.peak_quota_bps);
            out.push_str(",\n");
            out.push_str("            warning_count: ");
            push_u32_into(out, pack.warning_count);
            out.push_str(",\n");
            out.push_str("            blocking_count: ");
            push_u32_into(out, pack.blocking_count);
            out.push_str(",\n");
            out.push_str("            pack_digest_blake3: ");
            push_ron_str(out, &pack.pack_digest_hex());
            out.push_str(",\n");

            out.push_str("            quota_metrics: [");
            if !pack.quota_metrics.is_empty() {
                out.push('\n');
                for metric in &pack.quota_metrics {
                    out.push_str("                SandboxQuotaMetricView(\n");
                    out.push_str("                    metric: ");
                    push_ron_str(out, metric.metric.as_str());
                    out.push_str(",\n");
                    out.push_str("                    used: ");
                    push_u64_into(out, metric.used);
                    out.push_str(",\n");
                    out.push_str("                    limit: ");
                    push_u64_into(out, metric.limit);
                    out.push_str(",\n");
                    out.push_str("                    usage_bps: ");
                    push_u32_into(out, metric.usage_bps);
                    out.push_str(",\n");
                    out.push_str("                    warn_threshold_bps: ");
                    push_u32_into(out, metric.warn_threshold_bps);
                    out.push_str(",\n");
                    out.push_str("                    badge: ");
                    push_ron_str(out, metric.badge.as_str());
                    out.push_str(",\n                ),\n");
                }
                out.push_str("            ");
            }
            out.push_str("],\n");

            out.push_str("            violations: [");
            if !pack.violations.is_empty() {
                out.push('\n');
                for violation in &pack.violations {
                    push_ron_violation(out, violation, 16);
                    out.push_str(",\n");
                }
                out.push_str("            ");
            }
            out.push_str("],\n        ),\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n");

    out.push_str("    visible_violations: [");
    if !view.visible_violations.is_empty() {
        out.push('\n');
        for violation in &view.visible_violations {
            push_ron_violation(out, violation, 8);
            out.push_str(",\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n)\n");
}

fn push_ron_violation(out: &mut String, v: &SandboxViolationView, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    out.push_str(&pad);
    out.push_str("SandboxViolationView(\n");
    out.push_str(&inner);
    out.push_str("violation_id: ");
    push_ron_str(out, &v.violation_id);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("pack_id: ");
    push_ron_str(out, &v.pack_id);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("pack_kind: ");
    push_ron_str(out, v.pack_kind.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("category: ");
    push_ron_str(out, v.category.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("severity: ");
    push_ron_str(out, v.severity.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("diagnostic_code: ");
    push_ron_str(out, &v.diagnostic_code);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("target_path: ");
    push_ron_str(out, &v.target_path);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("detail: ");
    push_ron_str(out, &v.detail);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("is_selected: ");
    push_bool_into(out, v.is_selected);
    out.push_str(",\n");
    out.push_str(&pad);
    out.push(')');
}

// ============================================================================
// 严格 JSON / RON 解析与往返校验（等价于 #[serde(deny_unknown_fields)]）
// ============================================================================

/// 严格解析规范 JSON 为 [`ModSandboxReviewView`] 并校验模式版本、未知/重复/缺漏字段与 BLAKE3 指纹。
pub fn parse_mod_sandbox_review_view_json_strict(
    source: &str,
) -> Result<ModSandboxReviewView, ModSandboxReviewCodecError> {
    let mut parser = JsonParser::new(source);
    let root = parser.parse_value("ModSandboxReviewView")?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(ModSandboxReviewCodecError::SyntaxError {
            format: "json",
            offset: parser.pos,
            code: "E_UI_SANDBOX_JSON_TRAILING_TOKENS",
        });
    }
    decode_view_value("json", root)
}

/// 严格解析规范 RON 为 [`ModSandboxReviewView`] 并校验模式版本、未知/重复/缺漏字段与 BLAKE3 指纹。
pub fn parse_mod_sandbox_review_view_ron_strict(
    source: &str,
) -> Result<ModSandboxReviewView, ModSandboxReviewCodecError> {
    let mut parser = RonParser::new(source);
    let root = parser.parse_value("ModSandboxReviewView")?;
    parser.skip_ws_and_comments();
    if !parser.is_eof() {
        return Err(ModSandboxReviewCodecError::SyntaxError {
            format: "ron",
            offset: parser.pos,
            code: "E_UI_SANDBOX_RON_TRAILING_TOKENS",
        });
    }
    decode_view_value("ron", root)
}

#[derive(Debug)]
enum WireValue {
    Null,
    Bool(bool),
    UInt(u64),
    Str(String),
    List(Vec<WireValue>),
    Map(BTreeMap<String, WireValue>),
}

fn decode_view_value(
    format: &'static str,
    root: WireValue,
) -> Result<ModSandboxReviewView, ModSandboxReviewCodecError> {
    const CTX: &str = "ModSandboxReviewView";
    let mut fields = expect_map(format, CTX, root)?;

    let schema_version = take_u32(format, CTX, &mut fields, "schema_version")?;
    if schema_version != MOD_SANDBOX_REVIEW_VIEW_SCHEMA_VERSION {
        return Err(ModSandboxReviewCodecError::UnsupportedSchemaVersion {
            expected: MOD_SANDBOX_REVIEW_VIEW_SCHEMA_VERSION,
            actual: schema_version,
        });
    }

    let view_revision = take_u64(format, CTX, &mut fields, "view_revision")?;

    let active_preset_raw = take_str(format, CTX, &mut fields, "active_preset")?;
    let active_preset =
        SandboxQuotaPreset::from_str_strict(&active_preset_raw).ok_or_else(|| {
            ModSandboxReviewCodecError::InvalidValue {
                format,
                field: "active_preset",
                value: active_preset_raw,
            }
        })?;

    let comparison_preset = match take_opt_str(format, CTX, &mut fields, "comparison_preset")? {
        Some(raw) => Some(SandboxQuotaPreset::from_str_strict(&raw).ok_or_else(|| {
            ModSandboxReviewCodecError::InvalidValue {
                format,
                field: "comparison_preset",
                value: raw,
            }
        })?),
        None => None,
    };

    let selected_pack_id = take_opt_str(format, CTX, &mut fields, "selected_pack_id")?;
    let selected_violation_id = take_opt_str(format, CTX, &mut fields, "selected_violation_id")?;

    let sort_raw = take_str(format, CTX, &mut fields, "sort_order")?;
    let sort_order = SandboxReviewSortOrder::from_str_strict(&sort_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "sort_order",
            value: sort_raw,
        }
    })?;

    let digest_hex = take_str(format, CTX, &mut fields, "digest_blake3")?;
    let digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "digest_blake3",
            value: digest_hex,
        })?;

    let filter = decode_filter(format, take_field(format, CTX, &mut fields, "filter")?)?;
    let summary = decode_summary(format, take_field(format, CTX, &mut fields, "summary")?)?;

    let packs_raw = expect_list(
        format,
        "packs",
        take_field(format, CTX, &mut fields, "packs")?,
    )?;
    let mut packs = Vec::with_capacity(packs_raw.len());
    for item in packs_raw {
        packs.push(decode_pack(format, item)?);
    }

    let violations_raw = expect_list(
        format,
        "visible_violations",
        take_field(format, CTX, &mut fields, "visible_violations")?,
    )?;
    let mut visible_violations = Vec::with_capacity(violations_raw.len());
    for item in violations_raw {
        visible_violations.push(decode_violation(format, item)?);
    }

    reject_unknown_fields(format, CTX, &fields)?;

    let view = ModSandboxReviewView {
        schema_version,
        view_revision,
        active_preset,
        comparison_preset,
        selected_pack_id,
        selected_violation_id,
        filter,
        sort_order,
        summary,
        packs,
        visible_violations,
        digest_blake3,
    };

    let computed = view.compute_digest_blake3();
    if computed != view.digest_blake3 {
        return Err(ModSandboxReviewCodecError::DigestMismatch {
            context: CTX,
            declared_hex: hash_to_hex(&view.digest_blake3),
            computed_hex: hash_to_hex(&computed),
        });
    }

    Ok(view)
}

fn decode_filter(
    format: &'static str,
    val: WireValue,
) -> Result<ModSandboxReviewFilter, ModSandboxReviewCodecError> {
    const CTX: &str = "ModSandboxReviewFilter";
    let mut fields = expect_map(format, CTX, val)?;
    let severity = match take_opt_str(format, CTX, &mut fields, "severity")? {
        Some(raw) => Some(
            SandboxFindingSeverity::from_str_strict(&raw).ok_or_else(|| {
                ModSandboxReviewCodecError::InvalidValue {
                    format,
                    field: "severity",
                    value: raw,
                }
            })?,
        ),
        None => None,
    };
    let category =
        match take_opt_str(format, CTX, &mut fields, "category")? {
            Some(raw) => Some(SandboxViolationCategory::from_str_strict(&raw).ok_or_else(
                || ModSandboxReviewCodecError::InvalidValue {
                    format,
                    field: "category",
                    value: raw,
                },
            )?),
            None => None,
        };
    let pack_kind = match take_opt_str(format, CTX, &mut fields, "pack_kind")? {
        Some(raw) => Some(ModPackKind::from_str_strict(&raw).ok_or_else(|| {
            ModSandboxReviewCodecError::InvalidValue {
                format,
                field: "pack_kind",
                value: raw,
            }
        })?),
        None => None,
    };
    let badge = match take_opt_str(format, CTX, &mut fields, "badge")? {
        Some(raw) => Some(SandboxReviewBadge::from_str_strict(&raw).ok_or_else(|| {
            ModSandboxReviewCodecError::InvalidValue {
                format,
                field: "badge",
                value: raw,
            }
        })?),
        None => None,
    };
    let keyword = take_str(format, CTX, &mut fields, "keyword")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(ModSandboxReviewFilter {
        severity,
        category,
        pack_kind,
        badge,
        keyword,
    })
}

fn decode_summary(
    format: &'static str,
    val: WireValue,
) -> Result<ModSandboxReviewSummary, ModSandboxReviewCodecError> {
    const CTX: &str = "ModSandboxReviewSummary";
    let mut fields = expect_map(format, CTX, val)?;
    let total_packs = take_u32(format, CTX, &mut fields, "total_packs")?;
    let visible_packs = take_u32(format, CTX, &mut fields, "visible_packs")?;
    let passed_pack_count = take_u32(format, CTX, &mut fields, "passed_pack_count")?;
    let warning_pack_count = take_u32(format, CTX, &mut fields, "warning_pack_count")?;
    let blocked_pack_count = take_u32(format, CTX, &mut fields, "blocked_pack_count")?;
    let approved_warning_pack_count =
        take_u32(format, CTX, &mut fields, "approved_warning_pack_count")?;
    let quarantined_pack_count = take_u32(format, CTX, &mut fields, "quarantined_pack_count")?;
    let rollback_requested_pack_count =
        take_u32(format, CTX, &mut fields, "rollback_requested_pack_count")?;
    let total_violations = take_u32(format, CTX, &mut fields, "total_violations")?;
    let visible_violations = take_u32(format, CTX, &mut fields, "visible_violations")?;

    let sev_map = expect_map(
        format,
        "counts_by_severity",
        take_field(format, CTX, &mut fields, "counts_by_severity")?,
    )?;
    let mut counts_by_severity = BTreeMap::new();
    for (k, v) in sev_map {
        let sev = SandboxFindingSeverity::from_str_strict(&k).ok_or_else(|| {
            ModSandboxReviewCodecError::InvalidValue {
                format,
                field: "counts_by_severity",
                value: k,
            }
        })?;
        let count = expect_u32(format, "counts_by_severity", v)?;
        counts_by_severity.insert(sev, count);
    }

    let cat_map = expect_map(
        format,
        "counts_by_category",
        take_field(format, CTX, &mut fields, "counts_by_category")?,
    )?;
    let mut counts_by_category = BTreeMap::new();
    for (k, v) in cat_map {
        let cat = SandboxViolationCategory::from_str_strict(&k).ok_or_else(|| {
            ModSandboxReviewCodecError::InvalidValue {
                format,
                field: "counts_by_category",
                value: k,
            }
        })?;
        let count = expect_u32(format, "counts_by_category", v)?;
        counts_by_category.insert(cat, count);
    }

    let verdict_raw = take_str(format, CTX, &mut fields, "overall_verdict")?;
    let overall_verdict = SandboxReviewVerdict::from_str_strict(&verdict_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "overall_verdict",
            value: verdict_raw,
        }
    })?;

    reject_unknown_fields(format, CTX, &fields)?;
    Ok(ModSandboxReviewSummary {
        total_packs,
        visible_packs,
        passed_pack_count,
        warning_pack_count,
        blocked_pack_count,
        approved_warning_pack_count,
        quarantined_pack_count,
        rollback_requested_pack_count,
        total_violations,
        visible_violations,
        counts_by_severity,
        counts_by_category,
        overall_verdict,
    })
}

fn decode_pack(
    format: &'static str,
    val: WireValue,
) -> Result<ModSandboxPackReviewView, ModSandboxReviewCodecError> {
    const CTX: &str = "ModSandboxPackReviewView";
    let mut fields = expect_map(format, CTX, val)?;
    let pack_id = take_str(format, CTX, &mut fields, "pack_id")?;
    let mod_id = take_str(format, CTX, &mut fields, "mod_id")?;
    let pack_version = take_str(format, CTX, &mut fields, "pack_version")?;

    let kind_raw = take_str(format, CTX, &mut fields, "pack_kind")?;
    let pack_kind = ModPackKind::from_str_strict(&kind_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "pack_kind",
            value: kind_raw,
        }
    })?;

    let base_pack_id = take_opt_str(format, CTX, &mut fields, "base_pack_id")?;

    let audited_raw = take_str(format, CTX, &mut fields, "audited_preset")?;
    let audited_preset = SandboxQuotaPreset::from_str_strict(&audited_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "audited_preset",
            value: audited_raw,
        }
    })?;

    let evaluated_raw = take_str(format, CTX, &mut fields, "evaluated_preset")?;
    let evaluated_preset =
        SandboxQuotaPreset::from_str_strict(&evaluated_raw).ok_or_else(|| {
            ModSandboxReviewCodecError::InvalidValue {
                format,
                field: "evaluated_preset",
                value: evaluated_raw,
            }
        })?;

    let audit_tick = take_u64(format, CTX, &mut fields, "audit_tick")?;

    let badge_raw = take_str(format, CTX, &mut fields, "badge")?;
    let badge = SandboxReviewBadge::from_str_strict(&badge_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "badge",
            value: badge_raw,
        }
    })?;

    let verdict_raw = take_str(format, CTX, &mut fields, "verdict")?;
    let verdict = SandboxReviewVerdict::from_str_strict(&verdict_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "verdict",
            value: verdict_raw,
        }
    })?;

    let disp_raw = take_str(format, CTX, &mut fields, "disposition")?;
    let disposition = SandboxPackDisposition::from_str_strict(&disp_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "disposition",
            value: disp_raw,
        }
    })?;

    let is_selected = take_bool(format, CTX, &mut fields, "is_selected")?;
    let peak_quota_bps = take_u32(format, CTX, &mut fields, "peak_quota_bps")?;
    let warning_count = take_u32(format, CTX, &mut fields, "warning_count")?;
    let blocking_count = take_u32(format, CTX, &mut fields, "blocking_count")?;

    let digest_hex = take_str(format, CTX, &mut fields, "pack_digest_blake3")?;
    let pack_digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "pack_digest_blake3",
            value: digest_hex,
        })?;

    let metrics_raw = expect_list(
        format,
        "quota_metrics",
        take_field(format, CTX, &mut fields, "quota_metrics")?,
    )?;
    let mut quota_metrics = Vec::with_capacity(metrics_raw.len());
    for item in metrics_raw {
        quota_metrics.push(decode_quota_metric(format, item)?);
    }

    let violations_raw = expect_list(
        format,
        "violations",
        take_field(format, CTX, &mut fields, "violations")?,
    )?;
    let mut violations = Vec::with_capacity(violations_raw.len());
    for item in violations_raw {
        violations.push(decode_violation(format, item)?);
    }

    reject_unknown_fields(format, CTX, &fields)?;

    let pack = ModSandboxPackReviewView {
        pack_id,
        mod_id,
        pack_version,
        pack_kind,
        base_pack_id,
        audited_preset,
        evaluated_preset,
        audit_tick,
        badge,
        verdict,
        disposition,
        is_selected,
        peak_quota_bps,
        warning_count,
        blocking_count,
        quota_metrics,
        violations,
        pack_digest_blake3,
    };

    let computed = pack.compute_pack_digest_blake3();
    if computed != pack.pack_digest_blake3 {
        return Err(ModSandboxReviewCodecError::DigestMismatch {
            context: CTX,
            declared_hex: hash_to_hex(&pack.pack_digest_blake3),
            computed_hex: hash_to_hex(&computed),
        });
    }

    Ok(pack)
}

fn decode_quota_metric(
    format: &'static str,
    val: WireValue,
) -> Result<SandboxQuotaMetricView, ModSandboxReviewCodecError> {
    const CTX: &str = "SandboxQuotaMetricView";
    let mut fields = expect_map(format, CTX, val)?;
    let metric_raw = take_str(format, CTX, &mut fields, "metric")?;
    let metric = SandboxQuotaMetricKind::from_str_strict(&metric_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "metric",
            value: metric_raw,
        }
    })?;
    let used = take_u64(format, CTX, &mut fields, "used")?;
    let limit = take_u64(format, CTX, &mut fields, "limit")?;
    let usage_bps = take_u32(format, CTX, &mut fields, "usage_bps")?;
    let warn_threshold_bps = take_u32(format, CTX, &mut fields, "warn_threshold_bps")?;
    let badge_raw = take_str(format, CTX, &mut fields, "badge")?;
    let badge = SandboxReviewBadge::from_str_strict(&badge_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "badge",
            value: badge_raw,
        }
    })?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(SandboxQuotaMetricView {
        metric,
        used,
        limit,
        usage_bps,
        warn_threshold_bps,
        badge,
    })
}

fn decode_violation(
    format: &'static str,
    val: WireValue,
) -> Result<SandboxViolationView, ModSandboxReviewCodecError> {
    const CTX: &str = "SandboxViolationView";
    let mut fields = expect_map(format, CTX, val)?;
    let violation_id = take_str(format, CTX, &mut fields, "violation_id")?;
    let pack_id = take_str(format, CTX, &mut fields, "pack_id")?;
    let kind_raw = take_str(format, CTX, &mut fields, "pack_kind")?;
    let pack_kind = ModPackKind::from_str_strict(&kind_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "pack_kind",
            value: kind_raw,
        }
    })?;
    let cat_raw = take_str(format, CTX, &mut fields, "category")?;
    let category = SandboxViolationCategory::from_str_strict(&cat_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "category",
            value: cat_raw,
        }
    })?;
    let sev_raw = take_str(format, CTX, &mut fields, "severity")?;
    let severity = SandboxFindingSeverity::from_str_strict(&sev_raw).ok_or_else(|| {
        ModSandboxReviewCodecError::InvalidValue {
            format,
            field: "severity",
            value: sev_raw,
        }
    })?;
    let diagnostic_code = take_str(format, CTX, &mut fields, "diagnostic_code")?;
    let target_path = take_str(format, CTX, &mut fields, "target_path")?;
    let detail = take_str(format, CTX, &mut fields, "detail")?;
    let is_selected = take_bool(format, CTX, &mut fields, "is_selected")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(SandboxViolationView {
        violation_id,
        pack_id,
        pack_kind,
        category,
        severity,
        diagnostic_code,
        target_path,
        detail,
        is_selected,
    })
}

fn reject_unknown_fields(
    format: &'static str,
    context: &'static str,
    fields: &BTreeMap<String, WireValue>,
) -> Result<(), ModSandboxReviewCodecError> {
    if let Some(extra) = fields.keys().next() {
        return Err(ModSandboxReviewCodecError::UnknownField {
            format,
            context,
            field: extra.clone(),
        });
    }
    Ok(())
}

fn take_field(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<WireValue, ModSandboxReviewCodecError> {
    fields
        .remove(name)
        .ok_or(ModSandboxReviewCodecError::MissingField {
            format,
            context,
            field: name,
        })
}

fn expect_map(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<BTreeMap<String, WireValue>, ModSandboxReviewCodecError> {
    match val {
        WireValue::Map(map) => Ok(map),
        other => Err(ModSandboxReviewCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn expect_list(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<Vec<WireValue>, ModSandboxReviewCodecError> {
    match val {
        WireValue::List(list) => Ok(list),
        other => Err(ModSandboxReviewCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn expect_str(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<String, ModSandboxReviewCodecError> {
    match val {
        WireValue::Str(text) => Ok(text),
        other => Err(ModSandboxReviewCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn expect_u32(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<u32, ModSandboxReviewCodecError> {
    match val {
        WireValue::UInt(num) => {
            u32::try_from(num).map_err(|_| ModSandboxReviewCodecError::InvalidValue {
                format,
                field,
                value: num.to_string(),
            })
        }
        other => Err(ModSandboxReviewCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn take_str(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<String, ModSandboxReviewCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_str(format, name, val)
}

fn take_opt_str(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Option<String>, ModSandboxReviewCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Null => Ok(None),
        WireValue::Str(text) => Ok(Some(text)),
        other => Err(ModSandboxReviewCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

fn take_u32(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<u32, ModSandboxReviewCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_u32(format, name, val)
}

fn take_u64(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<u64, ModSandboxReviewCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::UInt(num) => Ok(num),
        other => Err(ModSandboxReviewCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

fn take_bool(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<bool, ModSandboxReviewCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Bool(flag) => Ok(flag),
        other => Err(ModSandboxReviewCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

// ============================================================================
// 零依赖严格 JSON 解析器
// ============================================================================

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModSandboxReviewCodecError> {
        self.skip_ws();
        let Some(ch) = self.peek() else {
            return Err(ModSandboxReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_SANDBOX_JSON_UNEXPECTED_EOF",
            });
        };
        match ch {
            b'{' => self.parse_object(context),
            b'[' => self.parse_array(context),
            b'"' => self.parse_string().map(WireValue::Str),
            b't' => self.parse_literal(b"true", WireValue::Bool(true)),
            b'f' => self.parse_literal(b"false", WireValue::Bool(false)),
            b'n' => self.parse_literal(b"null", WireValue::Null),
            b'0'..=b'9' => self.parse_uint().map(WireValue::UInt),
            _ => Err(ModSandboxReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_SANDBOX_JSON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: WireValue,
    ) -> Result<WireValue, ModSandboxReviewCodecError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(ModSandboxReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_SANDBOX_JSON_INVALID_LITERAL",
            })
        }
    }

    fn parse_uint(&mut self) -> Result<u64, ModSandboxReviewCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModSandboxReviewCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_SANDBOX_JSON_INVALID_NUMBER",
            }
        })?;
        slice
            .parse::<u64>()
            .map_err(|_| ModSandboxReviewCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_SANDBOX_JSON_NUMBER_OVERFLOW",
            })
    }

    fn parse_string(&mut self) -> Result<String, ModSandboxReviewCodecError> {
        if self.peek() != Some(b'"') {
            return Err(ModSandboxReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_SANDBOX_JSON_EXPECTED_STRING",
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.is_eof() {
                        return Err(ModSandboxReviewCodecError::SyntaxError {
                            format: "json",
                            offset: self.pos,
                            code: "E_UI_SANDBOX_JSON_UNTERMINATED_ESCAPE",
                        });
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code_unit = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code_unit)).ok_or(
                                ModSandboxReviewCodecError::SyntaxError {
                                    format: "json",
                                    offset: self.pos,
                                    code: "E_UI_SANDBOX_JSON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(ModSandboxReviewCodecError::SyntaxError {
                                format: "json",
                                offset: self.pos,
                                code: "E_UI_SANDBOX_JSON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(ModSandboxReviewCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_SANDBOX_JSON_UNESCAPED_CONTROL",
                    });
                }
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        ModSandboxReviewCodecError::SyntaxError {
                            format: "json",
                            offset: start,
                            code: "E_UI_SANDBOX_JSON_INVALID_UTF8",
                        }
                    })?;
                    let ch =
                        rest.chars()
                            .next()
                            .ok_or(ModSandboxReviewCodecError::SyntaxError {
                                format: "json",
                                offset: start,
                                code: "E_UI_SANDBOX_JSON_INVALID_UTF8",
                            })?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(ModSandboxReviewCodecError::SyntaxError {
            format: "json",
            offset: self.pos,
            code: "E_UI_SANDBOX_JSON_UNTERMINATED_STRING",
        })
    }

    fn parse_hex4(&mut self) -> Result<u16, ModSandboxReviewCodecError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(ModSandboxReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_SANDBOX_JSON_SHORT_UNICODE",
            });
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| {
            ModSandboxReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_SANDBOX_JSON_INVALID_UNICODE",
            }
        })?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| ModSandboxReviewCodecError::SyntaxError {
            format: "json",
            offset: self.pos,
            code: "E_UI_SANDBOX_JSON_INVALID_UNICODE",
        })
    }

    fn parse_array(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModSandboxReviewCodecError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(WireValue::List(items));
        }
        loop {
            items.push(self.parse_value(context)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::List(items));
                }
                _ => {
                    return Err(ModSandboxReviewCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_SANDBOX_JSON_EXPECTED_ARRAY_DELIM",
                    });
                }
            }
        }
    }

    fn parse_object(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModSandboxReviewCodecError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(WireValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ModSandboxReviewCodecError::SyntaxError {
                    format: "json",
                    offset: self.pos,
                    code: "E_UI_SANDBOX_JSON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModSandboxReviewCodecError::DuplicateField {
                    format: "json",
                    context,
                    field: key,
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Map(map));
                }
                _ => {
                    return Err(ModSandboxReviewCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_SANDBOX_JSON_EXPECTED_OBJECT_DELIM",
                    });
                }
            }
        }
    }
}

// ============================================================================
// 零依赖严格 RON 解析器
// ============================================================================

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RonParser<'a> {
    const fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.bytes[self.pos..].starts_with(b"//") {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn parse_value(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModSandboxReviewCodecError> {
        self.skip_ws_and_comments();
        let Some(ch) = self.peek() else {
            return Err(ModSandboxReviewCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_SANDBOX_RON_UNEXPECTED_EOF",
            });
        };
        match ch {
            b'(' => self.parse_struct_body(context),
            b'[' => self.parse_list(context),
            b'{' => self.parse_map(context),
            b'"' => self.parse_string().map(WireValue::Str),
            b'0'..=b'9' => self.parse_uint().map(WireValue::UInt),
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments();
                match ident.as_str() {
                    "true" => Ok(WireValue::Bool(true)),
                    "false" => Ok(WireValue::Bool(false)),
                    "None" => Ok(WireValue::Null),
                    "Some" => {
                        if self.peek() != Some(b'(') {
                            return Err(ModSandboxReviewCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_SANDBOX_RON_EXPECTED_SOME_LPAREN",
                            });
                        }
                        self.pos += 1;
                        let inner = self.parse_value(context)?;
                        self.skip_ws_and_comments();
                        if self.peek() != Some(b')') {
                            return Err(ModSandboxReviewCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_SANDBOX_RON_EXPECTED_SOME_RPAREN",
                            });
                        }
                        self.pos += 1;
                        Ok(inner)
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct_body(context)
                        } else {
                            Err(ModSandboxReviewCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_SANDBOX_RON_UNEXPECTED_IDENT",
                            })
                        }
                    }
                }
            }
            _ => Err(ModSandboxReviewCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_SANDBOX_RON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, ModSandboxReviewCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModSandboxReviewCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_SANDBOX_RON_EXPECTED_IDENT",
            });
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| ModSandboxReviewCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_SANDBOX_RON_INVALID_UTF8",
            })
    }

    fn parse_uint(&mut self) -> Result<u64, ModSandboxReviewCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModSandboxReviewCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_SANDBOX_RON_INVALID_NUMBER",
            }
        })?;
        slice
            .parse::<u64>()
            .map_err(|_| ModSandboxReviewCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_SANDBOX_RON_NUMBER_OVERFLOW",
            })
    }

    fn parse_string(&mut self) -> Result<String, ModSandboxReviewCodecError> {
        if self.peek() != Some(b'"') {
            return Err(ModSandboxReviewCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_SANDBOX_RON_EXPECTED_STRING",
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.is_eof() {
                        return Err(ModSandboxReviewCodecError::SyntaxError {
                            format: "ron",
                            offset: self.pos,
                            code: "E_UI_SANDBOX_RON_UNTERMINATED_ESCAPE",
                        });
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.peek() != Some(b'{') {
                                return Err(ModSandboxReviewCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_SANDBOX_RON_INVALID_UNICODE",
                                });
                            }
                            self.pos += 1;
                            let hex_start = self.pos;
                            while let Some(hb) = self.peek() {
                                if hb == b'}' {
                                    break;
                                }
                                self.pos += 1;
                            }
                            if self.peek() != Some(b'}') {
                                return Err(ModSandboxReviewCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_SANDBOX_RON_INVALID_UNICODE",
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                                .map_err(|_| ModSandboxReviewCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_SANDBOX_RON_INVALID_UNICODE",
                                })?;
                            self.pos += 1;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                ModSandboxReviewCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_SANDBOX_RON_INVALID_UNICODE",
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or(
                                ModSandboxReviewCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_SANDBOX_RON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(ModSandboxReviewCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_SANDBOX_RON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        ModSandboxReviewCodecError::SyntaxError {
                            format: "ron",
                            offset: start,
                            code: "E_UI_SANDBOX_RON_INVALID_UTF8",
                        }
                    })?;
                    let ch =
                        rest.chars()
                            .next()
                            .ok_or(ModSandboxReviewCodecError::SyntaxError {
                                format: "ron",
                                offset: start,
                                code: "E_UI_SANDBOX_RON_INVALID_UTF8",
                            })?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(ModSandboxReviewCodecError::SyntaxError {
            format: "ron",
            offset: self.pos,
            code: "E_UI_SANDBOX_RON_UNTERMINATED_STRING",
        })
    }

    fn parse_list(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModSandboxReviewCodecError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(WireValue::List(items));
            }
            items.push(self.parse_value(context)?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::List(items));
                }
                _ => {
                    return Err(ModSandboxReviewCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_SANDBOX_RON_EXPECTED_LIST_DELIM",
                    });
                }
            }
        }
    }

    fn parse_map(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModSandboxReviewCodecError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(WireValue::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments();
            if self.peek() != Some(b':') {
                return Err(ModSandboxReviewCodecError::SyntaxError {
                    format: "ron",
                    offset: self.pos,
                    code: "E_UI_SANDBOX_RON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModSandboxReviewCodecError::DuplicateField {
                    format: "ron",
                    context,
                    field: key,
                });
            }
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Map(map));
                }
                _ => {
                    return Err(ModSandboxReviewCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_SANDBOX_RON_EXPECTED_MAP_DELIM",
                    });
                }
            }
        }
    }

    fn parse_struct_body(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModSandboxReviewCodecError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(WireValue::Map(map));
            }
            let field = self.parse_ident()?;
            self.skip_ws_and_comments();
            if self.peek() != Some(b':') {
                return Err(ModSandboxReviewCodecError::SyntaxError {
                    format: "ron",
                    offset: self.pos,
                    code: "E_UI_SANDBOX_RON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(field.clone(), value).is_some() {
                return Err(ModSandboxReviewCodecError::DuplicateField {
                    format: "ron",
                    context,
                    field,
                });
            }
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    return Ok(WireValue::Map(map));
                }
                _ => {
                    return Err(ModSandboxReviewCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_SANDBOX_RON_EXPECTED_STRUCT_DELIM",
                    });
                }
            }
        }
    }
}

// ============================================================================
// 规范化格式化辅助函数
// ============================================================================

fn write_hex_32_into(out: &mut String, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.clear();
    out.reserve(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
}

fn push_u32_into(out: &mut String, value: u32) {
    let _ = write!(out, "{value}");
}

fn push_u64_into(out: &mut String, value: u64) {
    let _ = write!(out, "{value}");
}

fn push_bool_into(out: &mut String, value: bool) {
    out.push_str(if value { "true" } else { "false" });
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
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

fn push_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => push_json_str(out, text),
        None => out.push_str("null"),
    }
}

fn push_severity_counts_json(out: &mut String, counts: &BTreeMap<SandboxFindingSeverity, u32>) {
    out.push('{');
    for (idx, (sev, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, sev.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

fn push_category_counts_json(out: &mut String, counts: &BTreeMap<SandboxViolationCategory, u32>) {
    out.push('{');
    for (idx, (cat, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, cat.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

fn push_ron_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_ron_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push_str("Some(");
            push_ron_str(out, text);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn push_severity_counts_ron(out: &mut String, counts: &BTreeMap<SandboxFindingSeverity, u32>) {
    out.push('{');
    for (idx, (sev, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, sev.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

fn push_category_counts_ron(out: &mut String, counts: &BTreeMap<SandboxViolationCategory, u32>) {
    out.push('{');
    for (idx, (cat, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, cat.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_packs() -> Vec<ModSandboxPackAuditInput> {
        vec![
            ModSandboxPackAuditInput::new(
                "pack.clean",
                "mod.cosmetics",
                "1.0.0",
                ModPackKind::AssetPack,
            )
            .with_audit_tick(100)
            .with_usage(
                SandboxQuotaUsageInput::new()
                    .with_total_bytes(8 * 1024 * 1024)
                    .with_entry_count(120)
                    .with_max_single_file_bytes(1024 * 1024)
                    .with_max_path_depth(3),
            ),
            ModSandboxPackAuditInput::new(
                "pack.warn",
                "mod.hd_textures",
                "2.1.0",
                ModPackKind::AssetPack,
            )
            .with_audit_tick(200)
            .with_usage(
                SandboxQuotaUsageInput::new()
                    .with_total_bytes(220 * 1024 * 1024)
                    .with_entry_count(1_200)
                    .with_max_single_file_bytes(16 * 1024 * 1024)
                    .with_max_path_depth(6),
            ),
            ModSandboxPackAuditInput::new(
                "pack.blocked_patch",
                "mod.balance_patch",
                "1.0.1",
                ModPackKind::DeltaPatch,
            )
            .with_base_pack_id("pack.clean")
            .with_audit_tick(300)
            .with_usage(
                SandboxQuotaUsageInput::new()
                    .with_total_bytes(2 * 1024 * 1024)
                    .with_entry_count(40)
                    .with_max_single_file_bytes(512 * 1024)
                    .with_max_path_depth(4)
                    .with_patch_op_count(128),
            )
            .with_violation(SandboxViolationInput::new(
                "v.path_escape",
                SandboxViolationCategory::PathTraversal,
                "../../engine/config.ron",
                "parent_segment_disallowed",
            )),
        ]
    }

    #[test]
    fn quota_bps_and_basic_dispatch_roundtrip_work() {
        assert_eq!(compute_quota_usage_bps(0, 100), 0);
        assert_eq!(compute_quota_usage_bps(80, 100), 8_000);
        assert_eq!(compute_quota_usage_bps(100, 100), 10_000);
        assert_eq!(compute_quota_usage_bps(125, 100), 12_500);

        let mut vm =
            ModSandboxReviewViewModel::from_packs(SandboxQuotaPreset::Standard, &sample_packs())
                .expect("build model");
        let view = vm.project_view();
        assert_eq!(view.summary.total_packs, 3);
        assert_eq!(view.summary.passed_pack_count, 1);
        assert_eq!(view.summary.warning_pack_count, 1);
        assert_eq!(view.summary.blocked_pack_count, 1);
        assert_eq!(
            view.summary.overall_verdict,
            SandboxReviewVerdict::BlockedByViolations
        );

        let (next_vm, allowed) = vm
            .with_action(ModSandboxReviewAction::ConfirmWarningAllowance {
                pack_id: "pack.warn".to_owned(),
            })
            .expect("confirm warning pack");
        assert_eq!(vm.view_revision(), 0);
        assert_eq!(next_vm.view_revision(), 1);
        assert!(matches!(
            allowed.intent,
            ModSandboxReviewIntent::AllowPackWithWarnings { .. }
        ));

        let err = vm
            .dispatch(ModSandboxReviewAction::ConfirmWarningAllowance {
                pack_id: "pack.blocked_patch".to_owned(),
            })
            .expect_err("blocking pack must be intercepted");
        assert!(matches!(
            err,
            ModSandboxReviewError::BlockingViolationsPreventAllowance { .. }
        ));

        let json = allowed.view.to_json();
        let ron = allowed.view.to_ron();
        assert_eq!(
            parse_mod_sandbox_review_view_json_strict(&json).expect("json roundtrip"),
            allowed.view
        );
        assert_eq!(
            parse_mod_sandbox_review_view_ron_strict(&ron).expect("ron roundtrip"),
            allowed.view
        );
    }
}

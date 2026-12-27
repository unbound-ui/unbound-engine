//! Mod 能力权限策略审阅与变更批准无头视图模型（Spec #293）。
//!
//! 本模块面向 L1 UI 层提供纯无头、零新增外部依赖、全 `BTreeMap`/`BTreeSet`、零浮点、零墙钟的
//! Mod 能力权限策略审阅视图模型与两阶段批准状态机：
//! - 投影 Mod 能力权限策略条目（文件读写作用域、网络域名白名单、脚本预算、本地化命名空间、
//!   热重载策略、隔离级别与宿主能力声明）、风险违规与越权告警、确定性严重级别
//!   （`Info`/`Warning`/`Error`/`Blocking`）与审阅裁决摘要
//!   （`Approved`/`ApprovedWithWarnings`/`NeedsPolicyFix`/`Blocked`）；
//! - 支持按隔离级别、热重载策略、违规类型、最低严重级别、审阅状态、未解决违规、危险能力与关键字
//!   多维确定性筛选与多种稳定排序，跨输入顺序产出逐字节一致的域隔离 BLAKE3 摘要；
//! - 实现 `Idle -> Previewed -> AwaitingApproval -> Approved / Deferred / Rejected / Cancelled`
//!   两阶段审阅与批准状态机及确定性 BLAKE3 确认令牌核验，存在未解决 `Blocking` 越权违规时强制拦截
//!   `Approve`，同时允许 `Defer` 或 `Reject`；
//! - 提供单条及整套基线 vs 目标策略差异预览、带 `*_into(&mut String)` 缓冲复用的规范 LF 结尾
//!   JSON/RON 导出，以及严格往返解析（拒绝未知字段、重复字段、缺失字段、不支持版本号与摘要篡改）。

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

/// Mod 能力权限策略审阅视图快照的 Schema 版本号。
pub const MOD_CAPABILITY_POLICY_VIEW_SCHEMA_VERSION: u32 = 1;

/// 视图模型原始状态 BLAKE3 摘要域隔离前缀。
pub const MOD_CAPABILITY_POLICY_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-capability-policy-state-v1";

/// 视图快照整体 BLAKE3 摘要域隔离前缀。
pub const MOD_CAPABILITY_POLICY_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-capability-policy-view-v1";

/// 单条能力权限策略投影条目 BLAKE3 摘要域隔离前缀。
pub const MOD_CAPABILITY_POLICY_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-capability-policy-item-v1";

/// 基线与目标策略差异预览 BLAKE3 摘要域隔离前缀。
pub const MOD_CAPABILITY_POLICY_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-capability-policy-diff-v1";

/// 两阶段审阅批准确认令牌 BLAKE3 域隔离前缀。
pub const MOD_CAPABILITY_POLICY_TOKEN_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-capability-policy-token-v1";

/// 脚本单 Tick 默认最大指令操作数安全上限。
pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_OPS_PER_TICK: u64 = 250_000;

/// 脚本默认最大堆内存安全上限（字节，32 MiB）。
pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_HEAP_BYTES: u64 = 32 * 1024 * 1024;

/// 脚本单帧默认最大预算安全上限（微秒）。
pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US: u64 = 8_000;

/// 脚本默认最大调用栈深度安全上限。
pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH: u32 = 128;

/// Mod 沙箱隔离级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModCapabilityIsolationLevel {
    /// 严格沙箱：禁止网络出站、禁止跨 Mod IPC 与原生插件加载。
    #[default]
    StrictSandbox,
    /// 标准沙箱：允许受控 VFS/存档/脚本预算与显式域名白名单。
    StandardSandbox,
    /// 提权宿主级：允许经显式批准的受限高风险宿主能力。
    ElevatedHost,
    /// 非受限宿主级：高危越权级别，触发阻断级审阅告警。
    UnrestrictedHost,
}

impl ModCapabilityIsolationLevel {
    /// 返回风险排序等级（越大隔离越弱、风险越高）。
    #[must_use]
    pub const fn risk_rank(self) -> u8 {
        match self {
            Self::StrictSandbox => 0,
            Self::StandardSandbox => 1,
            Self::ElevatedHost => 2,
            Self::UnrestrictedHost => 3,
        }
    }

    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictSandbox => "strict_sandbox",
            Self::StandardSandbox => "standard_sandbox",
            Self::ElevatedHost => "elevated_host",
            Self::UnrestrictedHost => "unrestricted_host",
        }
    }

    /// 严格从规范化标识字符串解析隔离级别。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "strict_sandbox" => Some(Self::StrictSandbox),
            "standard_sandbox" => Some(Self::StandardSandbox),
            "elevated_host" => Some(Self::ElevatedHost),
            "unrestricted_host" => Some(Self::UnrestrictedHost),
            _ => None,
        }
    }
}

/// Mod 热重载权限策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModCapabilityHotReloadPolicy {
    /// 禁止热重载。
    #[default]
    Disabled,
    /// 仅允许静态资源热重载。
    AssetsOnly,
    /// 允许脚本与静态资源热重载。
    ScriptsAndAssets,
    /// 允许全量运行时热重载（含宿主钩子，高风险）。
    FullRuntime,
}

impl ModCapabilityHotReloadPolicy {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::AssetsOnly => "assets_only",
            Self::ScriptsAndAssets => "scripts_and_assets",
            Self::FullRuntime => "full_runtime",
        }
    }

    /// 严格从规范化标识字符串解析热重载策略。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "disabled" => Some(Self::Disabled),
            "assets_only" => Some(Self::AssetsOnly),
            "scripts_and_assets" => Some(Self::ScriptsAndAssets),
            "full_runtime" => Some(Self::FullRuntime),
            _ => None,
        }
    }
}

/// Mod 可声明的宿主 API 能力分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityHostKind {
    /// 只读访问 VFS 资源。
    ReadVfsAssets,
    /// 读取配置覆写项。
    ReadConfigOverlay,
    /// 查询只读世界快照。
    QueryWorldSnapshot,
    /// 查询确定性逻辑时钟。
    QueryDeterministicTime,
    /// 发送玩法事件。
    EmitGameplayEvents,
    /// 触发音频提示。
    DispatchAudioCue,
    /// 注册 UI 组件。
    RegisterUiWidget,
    /// 持久化 Mod 专属存档数据。
    PersistModSaveData,
    /// 覆写本地化文本命名空间。
    LocalizationOverride,
    /// 注册热重载生命周期钩子。
    HotReloadHook,
    /// 发起受限出站 HTTP 网络请求（危险能力）。
    OutboundNetworkHttp,
    /// 跨 Mod 进程/沙箱间通信（危险能力）。
    CrossModIpc,
    /// 加载原生动态库插件（危险能力）。
    LoadNativePlugin,
}

impl ModCapabilityHostKind {
    /// 判断该宿主能力是否属于高风险危险能力（需要显式批准）。
    #[must_use]
    pub const fn is_dangerous(self) -> bool {
        matches!(
            self,
            Self::OutboundNetworkHttp | Self::CrossModIpc | Self::LoadNativePlugin
        )
    }

    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadVfsAssets => "read_vfs_assets",
            Self::ReadConfigOverlay => "read_config_overlay",
            Self::QueryWorldSnapshot => "query_world_snapshot",
            Self::QueryDeterministicTime => "query_deterministic_time",
            Self::EmitGameplayEvents => "emit_gameplay_events",
            Self::DispatchAudioCue => "dispatch_audio_cue",
            Self::RegisterUiWidget => "register_ui_widget",
            Self::PersistModSaveData => "persist_mod_save_data",
            Self::LocalizationOverride => "localization_override",
            Self::HotReloadHook => "hot_reload_hook",
            Self::OutboundNetworkHttp => "outbound_network_http",
            Self::CrossModIpc => "cross_mod_ipc",
            Self::LoadNativePlugin => "load_native_plugin",
        }
    }

    /// 严格从规范化标识字符串解析宿主能力。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "read_vfs_assets" => Some(Self::ReadVfsAssets),
            "read_config_overlay" => Some(Self::ReadConfigOverlay),
            "query_world_snapshot" => Some(Self::QueryWorldSnapshot),
            "query_deterministic_time" => Some(Self::QueryDeterministicTime),
            "emit_gameplay_events" => Some(Self::EmitGameplayEvents),
            "dispatch_audio_cue" => Some(Self::DispatchAudioCue),
            "register_ui_widget" => Some(Self::RegisterUiWidget),
            "persist_mod_save_data" => Some(Self::PersistModSaveData),
            "localization_override" => Some(Self::LocalizationOverride),
            "hot_reload_hook" => Some(Self::HotReloadHook),
            "outbound_network_http" => Some(Self::OutboundNetworkHttp),
            "cross_mod_ipc" => Some(Self::CrossModIpc),
            "load_native_plugin" => Some(Self::LoadNativePlugin),
            _ => None,
        }
    }
}

/// 脚本执行配额预算视图（纯整数零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModCapabilityScriptBudgetView {
    /// 单 Tick 最大脚本操作数。
    pub max_ops_per_tick: u64,
    /// 最大脚本堆内存（字节）。
    pub max_heap_bytes: u64,
    /// 单帧最大脚本执行预算（微秒）。
    pub max_frame_budget_us: u64,
    /// 最大脚本调用栈深度。
    pub max_call_depth: u32,
}

impl Default for ModCapabilityScriptBudgetView {
    fn default() -> Self {
        Self {
            max_ops_per_tick: 100_000,
            max_heap_bytes: 16 * 1024 * 1024,
            max_frame_budget_us: 4_000,
            max_call_depth: 64,
        }
    }
}

/// 能力权限策略风险违规与越权告警类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityViolationKind {
    /// 文件读写路径逃逸（`..`、绝对路径或访问 `engine/internal` 等受保护前缀）。
    FsPathEscape,
    /// 文件作用域含通配符越权（`*` 或 `?`）。
    FsWildcardEscalation,
    /// 网络域名策略违规（通配符、回环/IP/内网后缀、含协议头或非法主机名）。
    NetworkPolicyViolation,
    /// 脚本配额预算无效（为 0）或超过安全上限。
    ScriptBudgetExceeded,
    /// 声明了高风险危险宿主能力但缺少显式批准。
    DangerousCapabilityUnapproved,
    /// 隔离级别与所请求能力/热重载策略冲突或处于非受限宿主级别。
    IsolationLevelMismatch,
    /// 热重载策略越权或处于高风险全量运行时热重载模式。
    HotReloadEscalation,
    /// 本地化覆写命名空间越界（如覆写 `engine.core` 或使用通配符）。
    LocalizationNamespaceEscape,
}

impl ModCapabilityViolationKind {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FsPathEscape => "fs_path_escape",
            Self::FsWildcardEscalation => "fs_wildcard_escalation",
            Self::NetworkPolicyViolation => "network_policy_violation",
            Self::ScriptBudgetExceeded => "script_budget_exceeded",
            Self::DangerousCapabilityUnapproved => "dangerous_capability_unapproved",
            Self::IsolationLevelMismatch => "isolation_level_mismatch",
            Self::HotReloadEscalation => "hot_reload_escalation",
            Self::LocalizationNamespaceEscape => "localization_namespace_escape",
        }
    }

    /// 严格从规范化标识字符串解析违规类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "fs_path_escape" => Some(Self::FsPathEscape),
            "fs_wildcard_escalation" => Some(Self::FsWildcardEscalation),
            "network_policy_violation" => Some(Self::NetworkPolicyViolation),
            "script_budget_exceeded" => Some(Self::ScriptBudgetExceeded),
            "dangerous_capability_unapproved" => Some(Self::DangerousCapabilityUnapproved),
            "isolation_level_mismatch" => Some(Self::IsolationLevelMismatch),
            "hot_reload_escalation" => Some(Self::HotReloadEscalation),
            "localization_namespace_escape" => Some(Self::LocalizationNamespaceEscape),
            _ => None,
        }
    }
}

/// 能力权限策略违规严重级别（按严重度递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityViolationSeverity {
    /// 信息提示。
    Info,
    /// 非阻断告警。
    Warning,
    /// 需策略修订的错误级告警。
    Error,
    /// 阻断批准放行的越权违规。
    Blocking,
}

impl ModCapabilityViolationSeverity {
    /// 返回用于排序和阈值过滤的数值等级（越大越严重）。
    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
            Self::Blocking => 3,
        }
    }

    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Blocking => "blocking",
        }
    }

    /// 严格从规范化标识字符串解析严重级别。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "blocking" => Some(Self::Blocking),
            _ => None,
        }
    }
}

/// 能力权限策略条目或全局审阅裁决摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityReviewVerdict {
    /// 无未解决的告警、错误或阻断越权，可直接批准。
    Approved,
    /// 仅存在非阻断告警，可带告警批准。
    ApprovedWithWarnings,
    /// 存在需修订的错误级策略问题，但无阻断级越权。
    NeedsPolicyFix,
    /// 存在未解决的阻断级越权违规，强制拦截批准。
    Blocked,
}

impl ModCapabilityReviewVerdict {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::ApprovedWithWarnings => "approved_with_warnings",
            Self::NeedsPolicyFix => "needs_policy_fix",
            Self::Blocked => "blocked",
        }
    }

    /// 严格从规范化标识字符串解析审阅裁决。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "approved" => Some(Self::Approved),
            "approved_with_warnings" => Some(Self::ApprovedWithWarnings),
            "needs_policy_fix" => Some(Self::NeedsPolicyFix),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 单条能力权限策略的审阅处置状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModCapabilityReviewStatus {
    /// 待审阅。
    #[default]
    Pending,
    /// 已批准。
    Approved,
    /// 已暂缓延后处理。
    Deferred,
    /// 已拒绝。
    Rejected,
}

impl ModCapabilityReviewStatus {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Deferred => "deferred",
            Self::Rejected => "rejected",
        }
    }

    /// 严格从规范化标识字符串解析审阅状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "deferred" => Some(Self::Deferred),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// 两阶段审阅批准处置目标动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityDispositionTarget {
    /// 批准放行策略变更（存在未解决 `Blocking` 违规时强制拦截）。
    Approve,
    /// 暂缓延后处理（允许在存在 `Blocking` 违规时执行）。
    Defer,
    /// 拒绝策略变更（允许在存在 `Blocking` 违规时执行）。
    Reject,
}

impl ModCapabilityDispositionTarget {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Defer => "defer",
            Self::Reject => "reject",
        }
    }

    /// 严格从规范化标识字符串解析处置目标。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "approve" => Some(Self::Approve),
            "defer" => Some(Self::Defer),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

/// 两阶段审阅与批准状态机阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModCapabilityReviewPhase {
    /// 空闲态，尚未发起审阅处置。
    #[default]
    Idle,
    /// 阶段一：已预览目标策略处置影响，等待进入二次确认。
    Previewed,
    /// 阶段二前奏：已颁发确定性 BLAKE3 确认令牌，等待显式提交。
    AwaitingApproval,
    /// 已确认批准。
    Approved,
    /// 已确认暂缓。
    Deferred,
    /// 已确认拒绝。
    Rejected,
    /// 审阅流程已取消。
    Cancelled,
}

impl ModCapabilityReviewPhase {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Previewed => "previewed",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Approved => "approved",
            Self::Deferred => "deferred",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }

    /// 严格从规范化标识字符串解析状态机阶段。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "idle" => Some(Self::Idle),
            "previewed" => Some(Self::Previewed),
            "awaiting_approval" => Some(Self::AwaitingApproval),
            "approved" => Some(Self::Approved),
            "deferred" => Some(Self::Deferred),
            "rejected" => Some(Self::Rejected),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// 单条能力权限策略风险违规与越权告警记录（输入与投影共用）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModCapabilityViolationView {
    /// 确定性违规记录唯一标识。
    pub violation_id: String,
    /// 违规类型。
    pub kind: ModCapabilityViolationKind,
    /// 违规严重级别。
    pub severity: ModCapabilityViolationSeverity,
    /// 结构化规则码（如 `E_CAP_FS_PATH_ESCAPE`）。
    pub rule_code: String,
    /// 触发违规的字段或权限域（如 `fs_write_scopes`、`host_capabilities`）。
    pub field: String,
    /// 命中的具体值（路径、域名、能力名或指标名）。
    pub offending_value: String,
    /// 人类可读的违规说明。
    pub detail: String,
    /// 该违规是否已由审阅人标记为解决。
    pub resolved: bool,
}

/// Mod 能力权限策略条目的视图模型输入结构。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyEntryInput {
    /// 策略审阅条目唯一标识（如 `policy.mod_alpha.v2`）。
    pub policy_id: String,
    /// 关联的 Mod ID（如 `mod.alpha`）。
    pub mod_id: String,
    /// 面向 UI 展示的 Mod 名称。
    pub display_name: String,
    /// 逻辑策略修订版本号。
    pub policy_version: u32,
    /// 沙箱隔离级别。
    pub isolation_level: ModCapabilityIsolationLevel,
    /// 允许的文件只读作用域集合。
    pub fs_read_scopes: BTreeSet<String>,
    /// 允许的文件写入作用域集合。
    pub fs_write_scopes: BTreeSet<String>,
    /// 是否启用出站网络访问。
    pub network_outbound_enabled: bool,
    /// 出站网络域名白名单集合。
    pub network_domain_allowlist: BTreeSet<String>,
    /// 脚本执行配额预算。
    pub script_budget: ModCapabilityScriptBudgetView,
    /// 是否允许本地化覆写。
    pub localization_override_allowed: bool,
    /// 允许覆写的本地化命名空间集合。
    pub localization_namespaces: BTreeSet<String>,
    /// 热重载权限策略。
    pub hot_reload_policy: ModCapabilityHotReloadPolicy,
    /// 声明的宿主 API 能力集合。
    pub host_capabilities: BTreeSet<ModCapabilityHostKind>,
    /// 已经过显式安全审批的高风险宿主能力集合。
    pub approved_dangerous_capabilities: BTreeSet<ModCapabilityHostKind>,
    /// 策略分类标签集合。
    pub tags: BTreeSet<String>,
    /// 审阅备注说明。
    pub notes: String,
    /// 初始审阅状态。
    pub initial_review_status: ModCapabilityReviewStatus,
    /// 上游或外部预检附加的结构化违规记录（与自动核验结果去重合并）。
    pub extra_violations: Vec<ModCapabilityViolationView>,
}

/// 单条 Mod 能力权限策略的只读投影视图条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyItemView {
    /// 策略条目唯一标识。
    pub policy_id: String,
    /// 关联的 Mod ID。
    pub mod_id: String,
    /// 展示名称。
    pub display_name: String,
    /// 逻辑策略修订版本号。
    pub policy_version: u32,
    /// 沙箱隔离级别。
    pub isolation_level: ModCapabilityIsolationLevel,
    /// 文件只读作用域集合。
    pub fs_read_scopes: BTreeSet<String>,
    /// 文件写入作用域集合。
    pub fs_write_scopes: BTreeSet<String>,
    /// 是否启用出站网络访问。
    pub network_outbound_enabled: bool,
    /// 出站网络域名白名单集合。
    pub network_domain_allowlist: BTreeSet<String>,
    /// 脚本执行配额预算。
    pub script_budget: ModCapabilityScriptBudgetView,
    /// 是否允许本地化覆写。
    pub localization_override_allowed: bool,
    /// 允许覆写的本地化命名空间集合。
    pub localization_namespaces: BTreeSet<String>,
    /// 热重载权限策略。
    pub hot_reload_policy: ModCapabilityHotReloadPolicy,
    /// 声明的宿主 API 能力集合。
    pub host_capabilities: BTreeSet<ModCapabilityHostKind>,
    /// 已获批准的危险宿主能力集合。
    pub approved_dangerous_capabilities: BTreeSet<ModCapabilityHostKind>,
    /// 当前声明中包含的危险宿主能力集合。
    pub dangerous_capabilities: BTreeSet<ModCapabilityHostKind>,
    /// 策略标签集合。
    pub tags: BTreeSet<String>,
    /// 审阅备注说明。
    pub notes: String,
    /// 当前生效审阅状态。
    pub review_status: ModCapabilityReviewStatus,
    /// 规范化排序去重后的全部风险违规与越权告警记录。
    pub violations: Vec<ModCapabilityViolationView>,
    /// 未解决 `Info` 级告警数。
    pub unresolved_info_count: u32,
    /// 未解决 `Warning` 级告警数。
    pub unresolved_warning_count: u32,
    /// 未解决 `Error` 级违规数。
    pub unresolved_error_count: u32,
    /// 未解决 `Blocking` 级越权违规数。
    pub unresolved_blocking_count: u32,
    /// 已解决违规数。
    pub resolved_violation_count: u32,
    /// 当前未解决违规中的最高严重级别（无未解决违规时为 `None`）。
    pub highest_unresolved_severity: Option<ModCapabilityViolationSeverity>,
    /// 确定性单条审阅裁决摘要。
    pub verdict: ModCapabilityReviewVerdict,
    /// 是否允许通过 `Approve` 放行。
    pub approve_allowed: bool,
    /// 禁止 `Approve` 放行时的全部拦截原因码。
    pub approve_block_reasons: Vec<String>,
    /// 条目域隔离 BLAKE3 摘要（64 位小写十六进制）。
    pub item_digest_blake3: String,
}

/// Mod 能力权限策略审阅多维确定性筛选条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModCapabilityPolicyFilter {
    /// 按沙箱隔离级别筛选。
    pub isolation_level: Option<ModCapabilityIsolationLevel>,
    /// 按热重载策略筛选。
    pub hot_reload_policy: Option<ModCapabilityHotReloadPolicy>,
    /// 按违规类型筛选。
    pub violation_kind: Option<ModCapabilityViolationKind>,
    /// 按最低严重级别筛选（匹配存在该级别及以上未解决违规的条目）。
    pub min_severity: Option<ModCapabilityViolationSeverity>,
    /// 按审阅状态筛选。
    pub review_status: Option<ModCapabilityReviewStatus>,
    /// 仅保留存在任意未解决违规的条目。
    pub unresolved_only: bool,
    /// 仅保留声明了危险宿主能力的条目。
    pub dangerous_only: bool,
    /// 关键字筛选（ASCII 大小写不敏感匹配策略 ID、Mod ID、名称、路径、域名、命名空间、标签、注释与违规）。
    pub keyword: String,
}

/// Mod 能力权限策略审阅确定性排序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModCapabilityPolicySortOrder {
    /// 默认：未解决最高严重级别降序，其次阻断数降序、未解决总数降序，最后按 `policy_id` 升序。
    #[default]
    SeverityDescThenIdAsc,
    /// 按 `policy_id` 字典序升序。
    IdAsc,
    /// 按 `mod_id` 字典序升序，其次按 `policy_id` 升序。
    ModIdAscThenIdAsc,
    /// 按隔离级别风险降序，其次按 `policy_id` 升序。
    IsolationLevelDescThenIdAsc,
    /// 按未解决违规总数降序，其次按 `policy_id` 升序。
    UnresolvedCountDescThenIdAsc,
    /// 按审阅状态枚举序升序，其次按 `policy_id` 升序。
    ReviewStatusAscThenIdAsc,
}

impl ModCapabilityPolicySortOrder {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SeverityDescThenIdAsc => "severity_desc_then_id_asc",
            Self::IdAsc => "id_asc",
            Self::ModIdAscThenIdAsc => "mod_id_asc_then_id_asc",
            Self::IsolationLevelDescThenIdAsc => "isolation_level_desc_then_id_asc",
            Self::UnresolvedCountDescThenIdAsc => "unresolved_count_desc_then_id_asc",
            Self::ReviewStatusAscThenIdAsc => "review_status_asc_then_id_asc",
        }
    }

    /// 严格从规范化标识字符串解析排序策略。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "severity_desc_then_id_asc" => Some(Self::SeverityDescThenIdAsc),
            "id_asc" => Some(Self::IdAsc),
            "mod_id_asc_then_id_asc" => Some(Self::ModIdAscThenIdAsc),
            "isolation_level_desc_then_id_asc" => Some(Self::IsolationLevelDescThenIdAsc),
            "unresolved_count_desc_then_id_asc" => Some(Self::UnresolvedCountDescThenIdAsc),
            "review_status_asc_then_id_asc" => Some(Self::ReviewStatusAscThenIdAsc),
            _ => None,
        }
    }
}

/// 两阶段审阅批准状态机对外投影。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModCapabilityReviewStateView {
    /// 当前审阅状态机阶段。
    pub phase: ModCapabilityReviewPhase,
    /// 当前正在审阅处置的目标策略 ID。
    pub target_policy_id: Option<String>,
    /// 当前目标处置动作。
    pub target_disposition: Option<ModCapabilityDispositionTarget>,
    /// 进入 `AwaitingApproval` 时颁发的确定性 BLAKE3 确认令牌。
    pub confirmation_token: Option<String>,
    /// 审阅人填写的审阅说明。
    pub reason: Option<String>,
    /// 当前目标策略是否触发 `Approve` 强制拦截。
    pub approve_blocked: bool,
    /// 强制拦截原因码列表。
    pub block_reasons: Vec<String>,
}

/// 基线策略条目与目标策略条目之间的结构化差异预览视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyDiffView {
    /// 基线策略 ID。
    pub baseline_policy_id: String,
    /// 目标策略 ID。
    pub target_policy_id: String,
    /// Mod ID 是否发生变化。
    pub mod_id_changed: bool,
    /// 隔离级别是否发生变化。
    pub isolation_level_changed: bool,
    /// 热重载策略是否发生变化。
    pub hot_reload_policy_changed: bool,
    /// 出站网络开关是否发生变化。
    pub network_outbound_changed: bool,
    /// 本地化覆写开关是否发生变化。
    pub localization_override_changed: bool,
    /// 审阅裁决是否发生变化。
    pub verdict_changed: bool,
    /// 脚本单 Tick 最大操作数变化量（目标 - 基线）。
    pub script_ops_delta: i64,
    /// 脚本最大堆内存变化量（目标 - 基线，字节）。
    pub script_heap_bytes_delta: i64,
    /// 脚本单帧预算变化量（目标 - 基线，微秒）。
    pub script_frame_budget_us_delta: i64,
    /// 脚本最大调用栈深度变化量（目标 - 基线）。
    pub script_call_depth_delta: i32,
    /// 未解决阻断违规数变化量（目标 - 基线）。
    pub unresolved_blocking_delta: i32,
    /// 未解决错误违规数变化量（目标 - 基线）。
    pub unresolved_error_delta: i32,
    /// 未解决告警违规数变化量（目标 - 基线）。
    pub unresolved_warning_delta: i32,
    /// 新增的文件只读作用域（升序）。
    pub added_fs_read_scopes: Vec<String>,
    /// 移除的文件只读作用域（升序）。
    pub removed_fs_read_scopes: Vec<String>,
    /// 新增的文件写入作用域（升序）。
    pub added_fs_write_scopes: Vec<String>,
    /// 移除的文件写入作用域（升序）。
    pub removed_fs_write_scopes: Vec<String>,
    /// 新增的网络域名白名单（升序）。
    pub added_network_domains: Vec<String>,
    /// 移除的网络域名白名单（升序）。
    pub removed_network_domains: Vec<String>,
    /// 新增的本地化命名空间（升序）。
    pub added_localization_namespaces: Vec<String>,
    /// 移除的本地化命名空间（升序）。
    pub removed_localization_namespaces: Vec<String>,
    /// 新增的宿主能力标识（升序）。
    pub added_host_capabilities: Vec<String>,
    /// 移除的宿主能力标识（升序）。
    pub removed_host_capabilities: Vec<String>,
    /// 新增的违规 ID（升序）。
    pub added_violation_ids: Vec<String>,
    /// 消除的违规 ID（升序）。
    pub removed_violation_ids: Vec<String>,
    /// 差异视图域隔离 BLAKE3 摘要（64 位小写十六进制）。
    pub diff_digest_blake3: String,
}

/// 基线策略快照与目标策略快照的整套策略差异预览视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicySetDiffView {
    /// 基线视图快照摘要。
    pub baseline_view_digest_blake3: String,
    /// 目标视图快照摘要。
    pub target_view_digest_blake3: String,
    /// 基线全局裁决。
    pub baseline_verdict: ModCapabilityReviewVerdict,
    /// 目标全局裁决。
    pub target_verdict: ModCapabilityReviewVerdict,
    /// 新增策略 ID 列表（升序）。
    pub added_policy_ids: Vec<String>,
    /// 移除策略 ID 列表（升序）。
    pub removed_policy_ids: Vec<String>,
    /// 内容或违规发生变化的策略差异列表（按 `policy_id` 升序）。
    pub modified_policy_diffs: Vec<ModCapabilityPolicyDiffView>,
    /// 保持不变的策略数量。
    pub unchanged_policy_count: u32,
    /// 整套策略差异域隔离 BLAKE3 摘要（64 位小写十六进制）。
    pub diff_digest_blake3: String,
}

/// 审阅面板顶部汇总统计指标与全局裁决摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicySummary {
    /// 策略条目总数。
    pub total_policies: u32,
    /// 当前筛选条件下可见策略条目数。
    pub visible_policies: u32,
    /// 全局综合审阅裁决摘要。
    pub overall_verdict: ModCapabilityReviewVerdict,
    /// 裁决为 `Approved` 的策略数。
    pub verdict_approved_count: u32,
    /// 裁决为 `ApprovedWithWarnings` 的策略数。
    pub verdict_warning_count: u32,
    /// 裁决为 `NeedsPolicyFix` 的策略数。
    pub verdict_needs_fix_count: u32,
    /// 裁决为 `Blocked` 的策略数。
    pub verdict_blocked_count: u32,
    /// 声明了危险宿主能力的策略条目数。
    pub dangerous_policy_count: u32,
    /// 累计未解决 `Info` 级告警数。
    pub unresolved_info_count: u32,
    /// 累计未解决 `Warning` 级告警数。
    pub unresolved_warning_count: u32,
    /// 累计未解决 `Error` 级违规数。
    pub unresolved_error_count: u32,
    /// 累计未解决 `Blocking` 级越权违规数。
    pub unresolved_blocking_count: u32,
    /// 审阅状态为 `Pending` 的策略数。
    pub pending_review_count: u32,
    /// 审阅状态为 `Approved` 的策略数。
    pub approved_review_count: u32,
    /// 审阅状态为 `Deferred` 的策略数。
    pub deferred_review_count: u32,
    /// 审阅状态为 `Rejected` 的策略数。
    pub rejected_review_count: u32,
}

impl Default for ModCapabilityPolicySummary {
    fn default() -> Self {
        Self {
            total_policies: 0,
            visible_policies: 0,
            overall_verdict: ModCapabilityReviewVerdict::Approved,
            verdict_approved_count: 0,
            verdict_warning_count: 0,
            verdict_needs_fix_count: 0,
            verdict_blocked_count: 0,
            dangerous_policy_count: 0,
            unresolved_info_count: 0,
            unresolved_warning_count: 0,
            unresolved_error_count: 0,
            unresolved_blocking_count: 0,
            pending_review_count: 0,
            approved_review_count: 0,
            deferred_review_count: 0,
            rejected_review_count: 0,
        }
    }
}

/// 完整的 Mod 能力权限策略审阅与变更批准只读快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyView {
    /// 视图快照 Schema 版本号。
    pub schema_version: u32,
    /// 视图模型单调递增修订号。
    pub view_revision: u64,
    /// 当前激活的多维筛选条件。
    pub filter: ModCapabilityPolicyFilter,
    /// 当前激活的确定性排序策略。
    pub sort_order: ModCapabilityPolicySortOrder,
    /// 当前选中的策略 ID。
    pub selected_policy_id: Option<String>,
    /// 当前用于差异对比的基线策略 ID。
    pub baseline_policy_id: Option<String>,
    /// 全局汇总统计与综合裁决。
    pub summary: ModCapabilityPolicySummary,
    /// 经过筛选与排序后的可见策略投影列表。
    pub items: Vec<ModCapabilityPolicyItemView>,
    /// 当前选中策略的完整详情投影。
    pub selected_detail: Option<ModCapabilityPolicyItemView>,
    /// 基线策略与当前选中策略的差异对比预览。
    pub policy_diff: Option<ModCapabilityPolicyDiffView>,
    /// 两阶段审阅批准状态机当前投影。
    pub review_state: ModCapabilityReviewStateView,
    /// 视图模型原始状态域隔离 BLAKE3 摘要。
    pub state_digest_blake3: String,
    /// 视图快照整体域隔离 BLAKE3 摘要。
    pub view_digest_blake3: String,
}

/// 视图模型可派发的受控审阅与变更批准指令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModCapabilityPolicyAction {
    /// 选中指定策略条目（传 `None` 清空选择）。
    SelectPolicy {
        /// 目标策略 ID。
        policy_id: Option<String>,
    },
    /// 设置基线差异对比策略条目（传 `None` 清空基线）。
    SetDiffBaseline {
        /// 基线策略 ID。
        policy_id: Option<String>,
    },
    /// 更新多维筛选条件。
    SetFilter {
        /// 新筛选条件。
        filter: ModCapabilityPolicyFilter,
    },
    /// 重置筛选条件为默认空过滤。
    ResetFilter,
    /// 切换列表确定性排序策略。
    SetSortOrder {
        /// 新排序策略。
        sort_order: ModCapabilityPolicySortOrder,
    },
    /// 标记或取消标记指定策略下某条违规的已解决状态（状态变化会自动使过期确认令牌失效）。
    SetViolationResolved {
        /// 目标策略 ID。
        policy_id: String,
        /// 目标违规 ID。
        violation_id: String,
        /// 是否已解决。
        resolved: bool,
    },
    /// 阶段一：预览指定策略的处置动作（存在未解决 `Blocking` 违规时强制拦截 `Approve`）。
    PreviewDisposition {
        /// 目标策略 ID。
        policy_id: String,
        /// 目标处置动作。
        target: ModCapabilityDispositionTarget,
        /// 可选审阅说明。
        reason: Option<String>,
    },
    /// 阶段二前奏：基于当前预览生成确定性 BLAKE3 确认令牌并进入 `AwaitingApproval`。
    RequestApproval,
    /// 阶段二提交：核验确认令牌并落盘审阅结果，同时产出外部执行意图。
    ConfirmApproval {
        /// 与当前状态机颁发的令牌一致的 64 位小写十六进制确认令牌。
        confirmation_token: String,
    },
    /// 取消当前处于预览或等待批准态的审阅流程。
    CancelReview,
    /// 将审阅状态机复位回 `Idle`。
    ResetReview,
}

/// 视图模型在确认提交后发出的外部业务执行意图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModCapabilityPolicyIntent {
    /// 请求上层引擎/持久化层落盘已确认的策略审阅处置。
    CommitDisposition {
        /// 目标策略 ID。
        policy_id: String,
        /// 关联的 Mod ID。
        mod_id: String,
        /// 确认执行的处置动作。
        disposition: ModCapabilityDispositionTarget,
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
pub struct ModCapabilityPolicyActionOutcome {
    /// 本次操作是否引发状态变化。
    pub changed: bool,
    /// 操作后的最新视图修订号。
    pub view_revision: u64,
    /// 操作后的审阅状态机阶段。
    pub phase: ModCapabilityReviewPhase,
    /// 若进入等待批准态，返回颁发的确定性确认令牌。
    pub confirmation_token: Option<String>,
    /// 本次操作产出的外部执行意图（若有）。
    pub emitted_intent: Option<ModCapabilityPolicyIntent>,
}

/// 视图模型操作错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModCapabilityPolicyError {
    /// 指定的策略 ID 不存在。
    PolicyNotFound {
        /// 未找到的策略 ID。
        policy_id: String,
    },
    /// 指定的违规 ID 在该策略下不存在。
    ViolationNotFound {
        /// 策略 ID。
        policy_id: String,
        /// 未找到的违规 ID。
        violation_id: String,
    },
    /// 强制安全拦截：目标策略存在未解决 `Blocking` 级越权违规，禁止 `Approve` 放行。
    ApproveBlocked {
        /// 被拦截的策略 ID。
        policy_id: String,
        /// 全部强制拦截原因码。
        reasons: Vec<String>,
    },
    /// 当前状态机阶段不允许执行该流转。
    InvalidReviewTransition {
        /// 当前阶段。
        current_phase: ModCapabilityReviewPhase,
        /// 期望阶段说明。
        expected: &'static str,
    },
    /// 二次确认令牌不匹配或缺失。
    InvalidConfirmationToken {
        /// 实际传入的令牌。
        provided: String,
    },
}

impl fmt::Display for ModCapabilityPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyNotFound { policy_id } => {
                write!(f, "未找到 Mod 能力权限策略条目：{policy_id}")
            }
            Self::ViolationNotFound {
                policy_id,
                violation_id,
            } => write!(f, "策略 {policy_id} 下未找到违规记录：{violation_id}"),
            Self::ApproveBlocked { policy_id, reasons } => write!(
                f,
                "强制拦截：策略 {policy_id} 存在未解决阻断级越权违规，禁止批准（原因：{}）",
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

impl std::error::Error for ModCapabilityPolicyError {}

/// 只读快照 JSON/RON 严格解析与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModCapabilityPolicyCodecError {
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
    /// 存在未声明的未知字段（严格拒绝未知字段）。
    UnknownField {
        /// 未知字段名。
        field: String,
    },
    /// 同一对象中出现重复字段。
    DuplicateField {
        /// 重复字段名。
        field: String,
    },
    /// 缺失必填字段。
    MissingField {
        /// 缺失字段名。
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
        /// 重新计算的期望摘要。
        expected: String,
        /// 输入中声称的摘要。
        found: String,
    },
}

impl fmt::Display for ModCapabilityPolicyCodecError {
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

impl std::error::Error for ModCapabilityPolicyCodecError {}

/// 计算两阶段能力权限策略审阅批准确认令牌（域隔离 BLAKE3 64 位小写十六进制）。
#[must_use]
pub fn compute_capability_policy_approval_token(
    policy_id: &str,
    item_digest_blake3: &str,
    target: ModCapabilityDispositionTarget,
    state_digest_blake3: &str,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_TOKEN_DOMAIN);
    hash_str(&mut hasher, policy_id);
    hash_str(&mut hasher, item_digest_blake3);
    hash_str(&mut hasher, target.as_str());
    hash_str(&mut hasher, state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

/// 对比基线与目标两份 Mod 能力权限策略只读视图快照，生成整套策略差异预览（确定性 BLAKE3 摘要）。
#[must_use]
pub fn diff_mod_capability_policy_views(
    baseline: &ModCapabilityPolicyView,
    target: &ModCapabilityPolicyView,
) -> ModCapabilityPolicySetDiffView {
    let base_map: BTreeMap<&str, &ModCapabilityPolicyItemView> = baseline
        .items
        .iter()
        .map(|item| (item.policy_id.as_str(), item))
        .collect();
    let target_map: BTreeMap<&str, &ModCapabilityPolicyItemView> = target
        .items
        .iter()
        .map(|item| (item.policy_id.as_str(), item))
        .collect();

    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    all_ids.extend(base_map.keys().copied());
    all_ids.extend(target_map.keys().copied());

    let mut added_policy_ids = Vec::new();
    let mut removed_policy_ids = Vec::new();
    let mut modified_policy_diffs = Vec::new();
    let mut unchanged_policy_count = 0u32;

    for id in all_ids {
        match (base_map.get(id), target_map.get(id)) {
            (None, Some(_)) => added_policy_ids.push(id.to_string()),
            (Some(_), None) => removed_policy_ids.push(id.to_string()),
            (Some(b_item), Some(t_item)) => {
                if b_item.item_digest_blake3 == t_item.item_digest_blake3 {
                    unchanged_policy_count = unchanged_policy_count.saturating_add(1);
                } else {
                    modified_policy_diffs.push(build_policy_diff(b_item, t_item));
                }
            }
            (None, None) => {}
        }
    }

    let mut diff = ModCapabilityPolicySetDiffView {
        baseline_view_digest_blake3: baseline.view_digest_blake3.clone(),
        target_view_digest_blake3: target.view_digest_blake3.clone(),
        baseline_verdict: baseline.summary.overall_verdict,
        target_verdict: target.summary.overall_verdict,
        added_policy_ids,
        removed_policy_ids,
        modified_policy_diffs,
        unchanged_policy_count,
        diff_digest_blake3: String::new(),
    };
    diff.diff_digest_blake3 = compute_policy_set_diff_digest(&diff);
    diff
}

/// Mod 能力权限策略审阅与变更批准无头视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyViewModel {
    entries: BTreeMap<String, ModCapabilityPolicyEntryInput>,
    filter: ModCapabilityPolicyFilter,
    sort_order: ModCapabilityPolicySortOrder,
    selected_policy_id: Option<String>,
    baseline_policy_id: Option<String>,
    committed_dispositions: BTreeMap<String, ModCapabilityDispositionTarget>,
    violation_overrides: BTreeMap<(String, String), bool>,
    review_state: ModCapabilityReviewStateView,
    pending_intents: Vec<ModCapabilityPolicyIntent>,
    view_revision: u64,
}

impl ModCapabilityPolicyViewModel {
    /// 从一组 Mod 能力权限策略条目输入创建确定性视图模型（跨输入顺序逐字节一致）。
    #[must_use]
    pub fn new(entries: Vec<ModCapabilityPolicyEntryInput>) -> Self {
        let mut map = BTreeMap::new();
        for entry in entries {
            let canonical = canonicalize_policy_input(entry);
            if !canonical.policy_id.is_empty() {
                map.insert(canonical.policy_id.clone(), canonical);
            }
        }
        Self {
            entries: map,
            filter: ModCapabilityPolicyFilter::default(),
            sort_order: ModCapabilityPolicySortOrder::default(),
            selected_policy_id: None,
            baseline_policy_id: None,
            committed_dispositions: BTreeMap::new(),
            violation_overrides: BTreeMap::new(),
            review_state: ModCapabilityReviewStateView::default(),
            pending_intents: Vec::new(),
            view_revision: 0,
        }
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回待消费的外部执行意图只读切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[ModCapabilityPolicyIntent] {
        &self.pending_intents
    }

    /// 取出并清空当前累积的全部待消费外部执行意图。
    pub fn drain_pending_intents(&mut self) -> Vec<ModCapabilityPolicyIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 返回视图模型原始状态的域隔离 BLAKE3 摘要（与输入顺序无关）。
    #[must_use]
    pub fn state_digest_blake3(&self) -> String {
        compute_state_digest(self)
    }

    /// 投影生成当前只读审阅视图快照。
    #[must_use]
    pub fn snapshot(&self) -> ModCapabilityPolicyView {
        let state_digest_blake3 = self.state_digest_blake3();
        let mut all_items: BTreeMap<String, ModCapabilityPolicyItemView> = BTreeMap::new();
        let mut summary = ModCapabilityPolicySummary {
            total_policies: u32::try_from(self.entries.len()).unwrap_or(u32::MAX),
            ..ModCapabilityPolicySummary::default()
        };

        for (id, entry) in &self.entries {
            let committed = self.committed_dispositions.get(id).copied();
            let projected = project_policy_entry(entry, committed, &self.violation_overrides);

            match projected.verdict {
                ModCapabilityReviewVerdict::Approved => summary.verdict_approved_count += 1,
                ModCapabilityReviewVerdict::ApprovedWithWarnings => {
                    summary.verdict_warning_count += 1;
                }
                ModCapabilityReviewVerdict::NeedsPolicyFix => {
                    summary.verdict_needs_fix_count += 1;
                }
                ModCapabilityReviewVerdict::Blocked => summary.verdict_blocked_count += 1,
            }
            if !projected.dangerous_capabilities.is_empty() {
                summary.dangerous_policy_count += 1;
            }
            summary.unresolved_info_count = summary
                .unresolved_info_count
                .saturating_add(projected.unresolved_info_count);
            summary.unresolved_warning_count = summary
                .unresolved_warning_count
                .saturating_add(projected.unresolved_warning_count);
            summary.unresolved_error_count = summary
                .unresolved_error_count
                .saturating_add(projected.unresolved_error_count);
            summary.unresolved_blocking_count = summary
                .unresolved_blocking_count
                .saturating_add(projected.unresolved_blocking_count);
            match projected.review_status {
                ModCapabilityReviewStatus::Pending => summary.pending_review_count += 1,
                ModCapabilityReviewStatus::Approved => summary.approved_review_count += 1,
                ModCapabilityReviewStatus::Deferred => summary.deferred_review_count += 1,
                ModCapabilityReviewStatus::Rejected => summary.rejected_review_count += 1,
            }

            all_items.insert(id.clone(), projected);
        }

        summary.overall_verdict = verdict_from_counts(
            summary.unresolved_warning_count,
            summary.unresolved_error_count,
            summary.unresolved_blocking_count,
        );

        let mut visible: Vec<ModCapabilityPolicyItemView> = all_items
            .values()
            .filter(|item| matches_filter(item, &self.filter))
            .cloned()
            .collect();
        sort_items(&mut visible, self.sort_order);
        summary.visible_policies = u32::try_from(visible.len()).unwrap_or(u32::MAX);

        let selected_detail = self
            .selected_policy_id
            .as_ref()
            .and_then(|id| all_items.get(id).cloned());
        let policy_diff = match (&self.baseline_policy_id, &selected_detail) {
            (Some(base_id), Some(target_item)) => all_items
                .get(base_id)
                .map(|base_item| build_policy_diff(base_item, target_item)),
            _ => None,
        };

        let mut view = ModCapabilityPolicyView {
            schema_version: MOD_CAPABILITY_POLICY_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            selected_policy_id: self.selected_policy_id.clone(),
            baseline_policy_id: self.baseline_policy_id.clone(),
            summary,
            items: visible,
            selected_detail,
            policy_diff,
            review_state: self.review_state.clone(),
            state_digest_blake3,
            view_digest_blake3: String::new(),
        };
        view.view_digest_blake3 = compute_view_digest(&view);
        view
    }

    /// 纯函数式派发操作：不修改原实例，返回更新后的新视图模型与操作回报。
    pub fn with_action(
        &self,
        action: ModCapabilityPolicyAction,
    ) -> Result<(Self, ModCapabilityPolicyActionOutcome), ModCapabilityPolicyError> {
        let mut next = self.clone();
        let outcome = next.dispatch(action)?;
        Ok((next, outcome))
    }

    /// 原地派发审阅与变更批准操作指令。
    pub fn dispatch(
        &mut self,
        action: ModCapabilityPolicyAction,
    ) -> Result<ModCapabilityPolicyActionOutcome, ModCapabilityPolicyError> {
        let mut changed = false;
        let mut emitted_intent = None;

        match action {
            ModCapabilityPolicyAction::SelectPolicy { policy_id } => {
                let normalized = normalize_optional_text(policy_id);
                if let Some(ref id) = normalized
                    && !self.entries.contains_key(id)
                {
                    return Err(ModCapabilityPolicyError::PolicyNotFound {
                        policy_id: id.clone(),
                    });
                }
                if self.selected_policy_id != normalized {
                    self.selected_policy_id = normalized;
                    changed = true;
                }
            }
            ModCapabilityPolicyAction::SetDiffBaseline { policy_id } => {
                let normalized = normalize_optional_text(policy_id);
                if let Some(ref id) = normalized
                    && !self.entries.contains_key(id)
                {
                    return Err(ModCapabilityPolicyError::PolicyNotFound {
                        policy_id: id.clone(),
                    });
                }
                if self.baseline_policy_id != normalized {
                    self.baseline_policy_id = normalized;
                    changed = true;
                }
            }
            ModCapabilityPolicyAction::SetFilter { filter } => {
                let normalized = normalize_filter(filter);
                if self.filter != normalized {
                    self.filter = normalized;
                    changed = true;
                }
            }
            ModCapabilityPolicyAction::ResetFilter => {
                let default_filter = ModCapabilityPolicyFilter::default();
                if self.filter != default_filter {
                    self.filter = default_filter;
                    changed = true;
                }
            }
            ModCapabilityPolicyAction::SetSortOrder { sort_order } => {
                if self.sort_order != sort_order {
                    self.sort_order = sort_order;
                    changed = true;
                }
            }
            ModCapabilityPolicyAction::SetViolationResolved {
                policy_id,
                violation_id,
                resolved,
            } => {
                let pid = policy_id.trim().to_string();
                let vid = violation_id.trim().to_string();
                let projected = self.project_by_id(&pid)?;
                let Some(existing) = projected.violations.iter().find(|v| v.violation_id == vid)
                else {
                    return Err(ModCapabilityPolicyError::ViolationNotFound {
                        policy_id: pid,
                        violation_id: vid,
                    });
                };
                if existing.resolved != resolved {
                    self.violation_overrides.insert((pid, vid), resolved);
                    self.invalidate_stale_confirmation_if_needed();
                    changed = true;
                }
            }
            ModCapabilityPolicyAction::PreviewDisposition {
                policy_id,
                target,
                reason,
            } => {
                let trimmed = policy_id.trim().to_string();
                let projected = self.project_by_id(&trimmed)?;
                if target == ModCapabilityDispositionTarget::Approve && !projected.approve_allowed {
                    return Err(ModCapabilityPolicyError::ApproveBlocked {
                        policy_id: trimmed,
                        reasons: projected.approve_block_reasons,
                    });
                }
                self.selected_policy_id = Some(trimmed.clone());
                self.review_state = ModCapabilityReviewStateView {
                    phase: ModCapabilityReviewPhase::Previewed,
                    target_policy_id: Some(trimmed),
                    target_disposition: Some(target),
                    confirmation_token: None,
                    reason: normalize_optional_text(reason),
                    approve_blocked: !projected.approve_allowed,
                    block_reasons: projected.approve_block_reasons,
                };
                changed = true;
            }
            ModCapabilityPolicyAction::RequestApproval => {
                if self.review_state.phase != ModCapabilityReviewPhase::Previewed {
                    return Err(ModCapabilityPolicyError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed",
                    });
                }
                let Some(target_id) = self.review_state.target_policy_id.clone() else {
                    return Err(ModCapabilityPolicyError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed with target_policy_id",
                    });
                };
                let Some(target_disp) = self.review_state.target_disposition else {
                    return Err(ModCapabilityPolicyError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed with target_disposition",
                    });
                };
                let projected = self.project_by_id(&target_id)?;
                if target_disp == ModCapabilityDispositionTarget::Approve
                    && !projected.approve_allowed
                {
                    self.review_state.approve_blocked = true;
                    self.review_state.block_reasons = projected.approve_block_reasons.clone();
                    return Err(ModCapabilityPolicyError::ApproveBlocked {
                        policy_id: target_id,
                        reasons: projected.approve_block_reasons,
                    });
                }
                let state_digest = self.state_digest_blake3();
                let token = compute_capability_policy_approval_token(
                    &target_id,
                    &projected.item_digest_blake3,
                    target_disp,
                    &state_digest,
                );
                self.review_state.phase = ModCapabilityReviewPhase::AwaitingApproval;
                self.review_state.confirmation_token = Some(token);
                self.review_state.approve_blocked = !projected.approve_allowed;
                self.review_state.block_reasons = projected.approve_block_reasons;
                changed = true;
            }
            ModCapabilityPolicyAction::ConfirmApproval { confirmation_token } => {
                if self.review_state.phase != ModCapabilityReviewPhase::AwaitingApproval {
                    return Err(ModCapabilityPolicyError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_approval",
                    });
                }
                let expected_token = self
                    .review_state
                    .confirmation_token
                    .as_deref()
                    .unwrap_or("");
                if confirmation_token.trim() != expected_token || expected_token.is_empty() {
                    return Err(ModCapabilityPolicyError::InvalidConfirmationToken {
                        provided: confirmation_token,
                    });
                }
                let Some(target_id) = self.review_state.target_policy_id.clone() else {
                    return Err(ModCapabilityPolicyError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_approval with target_policy_id",
                    });
                };
                let Some(target_disp) = self.review_state.target_disposition else {
                    return Err(ModCapabilityPolicyError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_approval with target_disposition",
                    });
                };
                let projected = self.project_by_id(&target_id)?;
                if target_disp == ModCapabilityDispositionTarget::Approve
                    && !projected.approve_allowed
                {
                    self.review_state.approve_blocked = true;
                    self.review_state.block_reasons = projected.approve_block_reasons.clone();
                    return Err(ModCapabilityPolicyError::ApproveBlocked {
                        policy_id: target_id,
                        reasons: projected.approve_block_reasons,
                    });
                }
                let next_phase = match target_disp {
                    ModCapabilityDispositionTarget::Approve => ModCapabilityReviewPhase::Approved,
                    ModCapabilityDispositionTarget::Defer => ModCapabilityReviewPhase::Deferred,
                    ModCapabilityDispositionTarget::Reject => ModCapabilityReviewPhase::Rejected,
                };
                self.committed_dispositions
                    .insert(target_id.clone(), target_disp);
                self.review_state.phase = next_phase;
                let intent = ModCapabilityPolicyIntent::CommitDisposition {
                    policy_id: target_id,
                    mod_id: projected.mod_id,
                    disposition: target_disp,
                    confirmation_token: expected_token.to_string(),
                    reason: self.review_state.reason.clone(),
                    item_digest_blake3: projected.item_digest_blake3,
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);
                changed = true;
            }
            ModCapabilityPolicyAction::CancelReview => match self.review_state.phase {
                ModCapabilityReviewPhase::Previewed
                | ModCapabilityReviewPhase::AwaitingApproval => {
                    self.review_state.phase = ModCapabilityReviewPhase::Cancelled;
                    self.review_state.confirmation_token = None;
                    changed = true;
                }
                ModCapabilityReviewPhase::Idle | ModCapabilityReviewPhase::Cancelled => {}
                other => {
                    return Err(ModCapabilityPolicyError::InvalidReviewTransition {
                        current_phase: other,
                        expected: "previewed or awaiting_approval",
                    });
                }
            },
            ModCapabilityPolicyAction::ResetReview => {
                let idle = ModCapabilityReviewStateView::default();
                if self.review_state != idle {
                    self.review_state = idle;
                    changed = true;
                }
            }
        }

        if changed {
            self.view_revision = self.view_revision.saturating_add(1);
        }

        Ok(ModCapabilityPolicyActionOutcome {
            changed,
            view_revision: self.view_revision,
            phase: self.review_state.phase,
            confirmation_token: self.review_state.confirmation_token.clone(),
            emitted_intent,
        })
    }

    fn project_by_id(
        &self,
        policy_id: &str,
    ) -> Result<ModCapabilityPolicyItemView, ModCapabilityPolicyError> {
        let Some(entry) = self.entries.get(policy_id) else {
            return Err(ModCapabilityPolicyError::PolicyNotFound {
                policy_id: policy_id.to_string(),
            });
        };
        let committed = self.committed_dispositions.get(policy_id).copied();
        Ok(project_policy_entry(
            entry,
            committed,
            &self.violation_overrides,
        ))
    }

    fn invalidate_stale_confirmation_if_needed(&mut self) {
        if self.review_state.phase == ModCapabilityReviewPhase::AwaitingApproval {
            self.review_state.phase = ModCapabilityReviewPhase::Previewed;
            self.review_state.confirmation_token = None;
        }
        if let Some(ref target_id) = self.review_state.target_policy_id
            && let Ok(projected) = self.project_by_id(target_id)
        {
            self.review_state.approve_blocked = !projected.approve_allowed;
            self.review_state.block_reasons = projected.approve_block_reasons;
        }
    }
}

fn canonicalize_policy_input(
    mut entry: ModCapabilityPolicyEntryInput,
) -> ModCapabilityPolicyEntryInput {
    entry.policy_id = entry.policy_id.trim().to_string();
    entry.mod_id = entry.mod_id.trim().to_string();
    entry.display_name = entry.display_name.trim().to_string();

    entry.fs_read_scopes = entry
        .fs_read_scopes
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    entry.fs_write_scopes = entry
        .fs_write_scopes
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    entry.network_domain_allowlist = entry
        .network_domain_allowlist
        .into_iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    entry.localization_namespaces = entry
        .localization_namespaces
        .into_iter()
        .map(|ns| ns.trim().to_string())
        .filter(|ns| !ns.is_empty())
        .collect();
    entry.tags = entry
        .tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    entry.notes = entry.notes.trim().to_string();

    for v in &mut entry.extra_violations {
        v.violation_id = v.violation_id.trim().to_string();
        v.rule_code = v.rule_code.trim().to_string();
        v.field = v.field.trim().to_string();
        v.offending_value = v.offending_value.trim().to_string();
        v.detail = v.detail.trim().to_string();
    }
    entry.extra_violations.sort();
    entry.extra_violations.dedup();
    entry
}

fn normalize_filter(mut filter: ModCapabilityPolicyFilter) -> ModCapabilityPolicyFilter {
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

fn is_fs_path_escape(scope: &str) -> bool {
    if scope.starts_with('/') || scope.starts_with('\\') {
        return true;
    }
    let bytes = scope.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    let normalized = scope.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    if lower == "engine/internal" || lower.starts_with("engine/internal/") {
        return true;
    }
    normalized.split('/').any(|seg| seg == "..")
}

fn has_wildcard(raw: &str) -> bool {
    raw.contains('*') || raw.contains('?')
}

fn is_forbidden_or_invalid_network_domain(domain: &str) -> Option<&'static str> {
    if domain.contains("://") || domain.contains('/') || domain.contains(' ') {
        return Some("域名不得包含协议头、路径或空白字符");
    }
    if has_wildcard(domain) {
        return Some("禁止在网络域名白名单中使用通配符越权");
    }
    if domain == "localhost"
        || domain.ends_with(".localhost")
        || domain.ends_with(".local")
        || domain.ends_with(".internal")
    {
        return Some("禁止访问本机回环或内网保留域名");
    }
    if domain
        .split('.')
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return Some("禁止在网络域名白名单中直接放行裸 IPv4 地址");
    }
    if !domain.contains('.') {
        return Some("网络域名必须为合法的完全限定域名（FQDN）");
    }
    if !domain.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }) {
        return Some("网络域名包含非法主机名字符");
    }
    None
}

fn verdict_from_counts(warning: u32, error: u32, blocking: u32) -> ModCapabilityReviewVerdict {
    if blocking > 0 {
        ModCapabilityReviewVerdict::Blocked
    } else if error > 0 {
        ModCapabilityReviewVerdict::NeedsPolicyFix
    } else if warning > 0 {
        ModCapabilityReviewVerdict::ApprovedWithWarnings
    } else {
        ModCapabilityReviewVerdict::Approved
    }
}

fn project_policy_entry(
    entry: &ModCapabilityPolicyEntryInput,
    committed: Option<ModCapabilityDispositionTarget>,
    overrides: &BTreeMap<(String, String), bool>,
) -> ModCapabilityPolicyItemView {
    let mut violations: Vec<ModCapabilityViolationView> = Vec::new();

    // 1. 文件读写作用域安全检查（路径逃逸与通配符越权）
    for (field, scopes) in [
        ("fs_read_scopes", &entry.fs_read_scopes),
        ("fs_write_scopes", &entry.fs_write_scopes),
    ] {
        for scope in scopes {
            if is_fs_path_escape(scope) {
                violations.push(ModCapabilityViolationView {
                    violation_id: format!("auto:fs_escape:{field}:{scope}"),
                    kind: ModCapabilityViolationKind::FsPathEscape,
                    severity: ModCapabilityViolationSeverity::Blocking,
                    rule_code: "E_CAP_FS_PATH_ESCAPE".to_string(),
                    field: field.to_string(),
                    offending_value: scope.clone(),
                    detail: format!("{field} 包含越界路径或受保护内核前缀 `{scope}`"),
                    resolved: false,
                });
            }
            if has_wildcard(scope) {
                violations.push(ModCapabilityViolationView {
                    violation_id: format!("auto:fs_wildcard:{field}:{scope}"),
                    kind: ModCapabilityViolationKind::FsWildcardEscalation,
                    severity: ModCapabilityViolationSeverity::Blocking,
                    rule_code: "E_CAP_FS_WILDCARD".to_string(),
                    field: field.to_string(),
                    offending_value: scope.clone(),
                    detail: format!("{field} 禁止使用通配符提权作用域 `{scope}`"),
                    resolved: false,
                });
            }
        }
    }

    // 2. 网络出站策略与域名白名单检查
    for domain in &entry.network_domain_allowlist {
        if let Some(reason) = is_forbidden_or_invalid_network_domain(domain) {
            violations.push(ModCapabilityViolationView {
                violation_id: format!("auto:net_domain:{domain}"),
                kind: ModCapabilityViolationKind::NetworkPolicyViolation,
                severity: ModCapabilityViolationSeverity::Blocking,
                rule_code: "E_CAP_NET_DOMAIN_INVALID".to_string(),
                field: "network_domain_allowlist".to_string(),
                offending_value: domain.clone(),
                detail: format!("网络域名 `{domain}` 违规：{reason}"),
                resolved: false,
            });
        }
    }
    if entry.network_outbound_enabled && entry.network_domain_allowlist.is_empty() {
        violations.push(ModCapabilityViolationView {
            violation_id: "auto:net_empty_allowlist".to_string(),
            kind: ModCapabilityViolationKind::NetworkPolicyViolation,
            severity: ModCapabilityViolationSeverity::Error,
            rule_code: "E_CAP_NET_ALLOWLIST_EMPTY".to_string(),
            field: "network_domain_allowlist".to_string(),
            offending_value: "empty".to_string(),
            detail: "已开启出站网络访问但未声明任何域名白名单".to_string(),
            resolved: false,
        });
    }
    if entry.network_outbound_enabled
        && !entry
            .host_capabilities
            .contains(&ModCapabilityHostKind::OutboundNetworkHttp)
    {
        violations.push(ModCapabilityViolationView {
            violation_id: "auto:net_missing_host_cap".to_string(),
            kind: ModCapabilityViolationKind::NetworkPolicyViolation,
            severity: ModCapabilityViolationSeverity::Warning,
            rule_code: "W_CAP_NET_CAP_UNDECLARED".to_string(),
            field: "network_outbound_enabled".to_string(),
            offending_value: "outbound_network_http".to_string(),
            detail: "已开启网络开关但未在 host_capabilities 中声明 outbound_network_http"
                .to_string(),
            resolved: false,
        });
    }

    // 3. 脚本配额预算边界检查
    let budget = entry.script_budget;
    if budget.max_ops_per_tick == 0
        || budget.max_ops_per_tick > MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_OPS_PER_TICK
    {
        violations.push(ModCapabilityViolationView {
            violation_id: "auto:script_ops_budget".to_string(),
            kind: ModCapabilityViolationKind::ScriptBudgetExceeded,
            severity: ModCapabilityViolationSeverity::Blocking,
            rule_code: "E_CAP_SCRIPT_OPS_LIMIT".to_string(),
            field: "script_budget.max_ops_per_tick".to_string(),
            offending_value: budget.max_ops_per_tick.to_string(),
            detail: format!(
                "脚本单 Tick 操作数预算 {} 超出安全范围 (1..={})",
                budget.max_ops_per_tick, MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_OPS_PER_TICK
            ),
            resolved: false,
        });
    }
    if budget.max_heap_bytes == 0
        || budget.max_heap_bytes > MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_HEAP_BYTES
    {
        violations.push(ModCapabilityViolationView {
            violation_id: "auto:script_heap_budget".to_string(),
            kind: ModCapabilityViolationKind::ScriptBudgetExceeded,
            severity: ModCapabilityViolationSeverity::Blocking,
            rule_code: "E_CAP_SCRIPT_HEAP_LIMIT".to_string(),
            field: "script_budget.max_heap_bytes".to_string(),
            offending_value: budget.max_heap_bytes.to_string(),
            detail: format!(
                "脚本堆内存预算 {} 字节超出安全范围 (1..={})",
                budget.max_heap_bytes, MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_HEAP_BYTES
            ),
            resolved: false,
        });
    }
    if budget.max_frame_budget_us == 0
        || budget.max_frame_budget_us > MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US
    {
        violations.push(ModCapabilityViolationView {
            violation_id: "auto:script_frame_budget".to_string(),
            kind: ModCapabilityViolationKind::ScriptBudgetExceeded,
            severity: ModCapabilityViolationSeverity::Error,
            rule_code: "E_CAP_SCRIPT_FRAME_LIMIT".to_string(),
            field: "script_budget.max_frame_budget_us".to_string(),
            offending_value: budget.max_frame_budget_us.to_string(),
            detail: format!(
                "脚本单帧预算 {}us 超出建议安全范围 (1..={})",
                budget.max_frame_budget_us, MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US
            ),
            resolved: false,
        });
    }
    if budget.max_call_depth == 0
        || budget.max_call_depth > MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH
    {
        violations.push(ModCapabilityViolationView {
            violation_id: "auto:script_call_depth".to_string(),
            kind: ModCapabilityViolationKind::ScriptBudgetExceeded,
            severity: ModCapabilityViolationSeverity::Error,
            rule_code: "E_CAP_SCRIPT_DEPTH_LIMIT".to_string(),
            field: "script_budget.max_call_depth".to_string(),
            offending_value: budget.max_call_depth.to_string(),
            detail: format!(
                "脚本最大调用深度 {} 超出安全范围 (1..={})",
                budget.max_call_depth, MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH
            ),
            resolved: false,
        });
    }

    // 4. 危险宿主能力未批准检查
    let dangerous_capabilities: BTreeSet<ModCapabilityHostKind> = entry
        .host_capabilities
        .iter()
        .copied()
        .filter(|cap| cap.is_dangerous())
        .collect();
    for cap in &dangerous_capabilities {
        if !entry.approved_dangerous_capabilities.contains(cap) {
            violations.push(ModCapabilityViolationView {
                violation_id: format!("auto:dangerous_unapproved:{}", cap.as_str()),
                kind: ModCapabilityViolationKind::DangerousCapabilityUnapproved,
                severity: ModCapabilityViolationSeverity::Blocking,
                rule_code: "E_CAP_DANGEROUS_UNAPPROVED".to_string(),
                field: "host_capabilities".to_string(),
                offending_value: cap.as_str().to_string(),
                detail: format!("高风险宿主能力 `{}` 缺少显式安全批准", cap.as_str()),
                resolved: false,
            });
        }
    }

    // 5. 隔离级别一致性与越权检查
    if entry.isolation_level == ModCapabilityIsolationLevel::UnrestrictedHost {
        violations.push(ModCapabilityViolationView {
            violation_id: "auto:isolation_unrestricted".to_string(),
            kind: ModCapabilityViolationKind::IsolationLevelMismatch,
            severity: ModCapabilityViolationSeverity::Blocking,
            rule_code: "E_CAP_ISOLATION_UNRESTRICTED".to_string(),
            field: "isolation_level".to_string(),
            offending_value: entry.isolation_level.as_str().to_string(),
            detail: "非受限宿主隔离级别（unrestricted_host）触发阻断级安全审阅".to_string(),
            resolved: false,
        });
    } else if entry.isolation_level == ModCapabilityIsolationLevel::StrictSandbox
        && (!dangerous_capabilities.is_empty() || entry.network_outbound_enabled)
    {
        violations.push(ModCapabilityViolationView {
            violation_id: "auto:isolation_strict_conflict".to_string(),
            kind: ModCapabilityViolationKind::IsolationLevelMismatch,
            severity: ModCapabilityViolationSeverity::Blocking,
            rule_code: "E_CAP_STRICT_SANDBOX_CONFLICT".to_string(),
            field: "isolation_level".to_string(),
            offending_value: entry.isolation_level.as_str().to_string(),
            detail: "strict_sandbox 隔离级别禁止同时声明出站网络或危险宿主能力".to_string(),
            resolved: false,
        });
    }

    // 6. 热重载策略越权检查
    if entry.hot_reload_policy == ModCapabilityHotReloadPolicy::FullRuntime {
        let severity = if entry.isolation_level == ModCapabilityIsolationLevel::StrictSandbox {
            ModCapabilityViolationSeverity::Blocking
        } else {
            ModCapabilityViolationSeverity::Warning
        };
        violations.push(ModCapabilityViolationView {
            violation_id: "auto:hot_reload_full_runtime".to_string(),
            kind: ModCapabilityViolationKind::HotReloadEscalation,
            severity,
            rule_code: "E_CAP_HOT_RELOAD_FULL_RUNTIME".to_string(),
            field: "hot_reload_policy".to_string(),
            offending_value: entry.hot_reload_policy.as_str().to_string(),
            detail: "全量运行时热重载策略可能绕过确定性生命周期检查，需人工审阅".to_string(),
            resolved: false,
        });
    }

    // 7. 本地化覆写命名空间越界检查
    for ns in &entry.localization_namespaces {
        let lower = ns.to_ascii_lowercase();
        if has_wildcard(ns) || lower == "engine.core" || lower.starts_with("engine.core.") {
            violations.push(ModCapabilityViolationView {
                violation_id: format!("auto:loc_ns_escape:{ns}"),
                kind: ModCapabilityViolationKind::LocalizationNamespaceEscape,
                severity: ModCapabilityViolationSeverity::Blocking,
                rule_code: "E_CAP_LOC_NAMESPACE_ESCAPE".to_string(),
                field: "localization_namespaces".to_string(),
                offending_value: ns.clone(),
                detail: format!("本地化命名空间 `{ns}` 禁止使用通配符或覆写 `engine.core`"),
                resolved: false,
            });
        }
    }
    if entry.localization_override_allowed && entry.localization_namespaces.is_empty() {
        violations.push(ModCapabilityViolationView {
            violation_id: "auto:loc_ns_empty".to_string(),
            kind: ModCapabilityViolationKind::LocalizationNamespaceEscape,
            severity: ModCapabilityViolationSeverity::Warning,
            rule_code: "W_CAP_LOC_NAMESPACE_EMPTY".to_string(),
            field: "localization_namespaces".to_string(),
            offending_value: "empty".to_string(),
            detail: "已开启本地化覆写权限但未声明允许覆写的命名空间".to_string(),
            resolved: false,
        });
    }

    // 8. 合并外部附加违规并按确定性顺序去重排序
    violations.extend(entry.extra_violations.iter().cloned());

    let mut dedup_map: BTreeMap<String, ModCapabilityViolationView> = BTreeMap::new();
    for mut v in violations {
        if let Some(&override_resolved) =
            overrides.get(&(entry.policy_id.clone(), v.violation_id.clone()))
        {
            v.resolved = override_resolved;
        }
        dedup_map.entry(v.violation_id.clone()).or_insert(v);
    }
    let mut final_violations: Vec<ModCapabilityViolationView> = dedup_map.into_values().collect();
    final_violations.sort_by(|a, b| {
        a.resolved
            .cmp(&b.resolved)
            .then_with(|| b.severity.severity_rank().cmp(&a.severity.severity_rank()))
            .then_with(|| a.violation_id.cmp(&b.violation_id))
    });

    let mut unresolved_info_count = 0u32;
    let mut unresolved_warning_count = 0u32;
    let mut unresolved_error_count = 0u32;
    let mut unresolved_blocking_count = 0u32;
    let mut resolved_violation_count = 0u32;
    let mut highest_unresolved_severity: Option<ModCapabilityViolationSeverity> = None;
    let mut approve_block_reasons = Vec::new();

    for v in &final_violations {
        if v.resolved {
            resolved_violation_count = resolved_violation_count.saturating_add(1);
            continue;
        }
        highest_unresolved_severity = Some(match highest_unresolved_severity {
            Some(cur) if cur.severity_rank() >= v.severity.severity_rank() => cur,
            _ => v.severity,
        });
        match v.severity {
            ModCapabilityViolationSeverity::Info => unresolved_info_count += 1,
            ModCapabilityViolationSeverity::Warning => unresolved_warning_count += 1,
            ModCapabilityViolationSeverity::Error => unresolved_error_count += 1,
            ModCapabilityViolationSeverity::Blocking => {
                unresolved_blocking_count += 1;
                approve_block_reasons.push(format!("{}:{}", v.kind.as_str(), v.violation_id));
            }
        }
    }

    let verdict = verdict_from_counts(
        unresolved_warning_count,
        unresolved_error_count,
        unresolved_blocking_count,
    );
    let approve_allowed = unresolved_blocking_count == 0;
    let review_status = match committed {
        Some(ModCapabilityDispositionTarget::Approve) => ModCapabilityReviewStatus::Approved,
        Some(ModCapabilityDispositionTarget::Defer) => ModCapabilityReviewStatus::Deferred,
        Some(ModCapabilityDispositionTarget::Reject) => ModCapabilityReviewStatus::Rejected,
        None => entry.initial_review_status,
    };

    let mut item = ModCapabilityPolicyItemView {
        policy_id: entry.policy_id.clone(),
        mod_id: entry.mod_id.clone(),
        display_name: entry.display_name.clone(),
        policy_version: entry.policy_version,
        isolation_level: entry.isolation_level,
        fs_read_scopes: entry.fs_read_scopes.clone(),
        fs_write_scopes: entry.fs_write_scopes.clone(),
        network_outbound_enabled: entry.network_outbound_enabled,
        network_domain_allowlist: entry.network_domain_allowlist.clone(),
        script_budget: entry.script_budget,
        localization_override_allowed: entry.localization_override_allowed,
        localization_namespaces: entry.localization_namespaces.clone(),
        hot_reload_policy: entry.hot_reload_policy,
        host_capabilities: entry.host_capabilities.clone(),
        approved_dangerous_capabilities: entry.approved_dangerous_capabilities.clone(),
        dangerous_capabilities,
        tags: entry.tags.clone(),
        notes: entry.notes.clone(),
        review_status,
        violations: final_violations,
        unresolved_info_count,
        unresolved_warning_count,
        unresolved_error_count,
        unresolved_blocking_count,
        resolved_violation_count,
        highest_unresolved_severity,
        verdict,
        approve_allowed,
        approve_block_reasons,
        item_digest_blake3: String::new(),
    };
    item.item_digest_blake3 = compute_item_digest(&item);
    item
}

fn matches_filter(item: &ModCapabilityPolicyItemView, filter: &ModCapabilityPolicyFilter) -> bool {
    if let Some(expected_iso) = filter.isolation_level
        && item.isolation_level != expected_iso
    {
        return false;
    }
    if let Some(expected_hr) = filter.hot_reload_policy
        && item.hot_reload_policy != expected_hr
    {
        return false;
    }
    if let Some(expected_kind) = filter.violation_kind
        && !item.violations.iter().any(|v| v.kind == expected_kind)
    {
        return false;
    }
    if let Some(min_sev) = filter.min_severity {
        let Some(actual) = item.highest_unresolved_severity else {
            return false;
        };
        if actual.severity_rank() < min_sev.severity_rank() {
            return false;
        }
    }
    if let Some(expected_status) = filter.review_status
        && item.review_status != expected_status
    {
        return false;
    }
    if filter.unresolved_only && item.highest_unresolved_severity.is_none() {
        return false;
    }
    if filter.dangerous_only && item.dangerous_capabilities.is_empty() {
        return false;
    }
    if !filter.keyword.is_empty() {
        let needle = filter.keyword.to_ascii_lowercase();
        let hay_hit = item.policy_id.to_ascii_lowercase().contains(&needle)
            || item.mod_id.to_ascii_lowercase().contains(&needle)
            || item.display_name.to_ascii_lowercase().contains(&needle)
            || item.notes.to_ascii_lowercase().contains(&needle)
            || item
                .tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(&needle))
            || item
                .fs_read_scopes
                .iter()
                .any(|s| s.to_ascii_lowercase().contains(&needle))
            || item
                .fs_write_scopes
                .iter()
                .any(|s| s.to_ascii_lowercase().contains(&needle))
            || item
                .network_domain_allowlist
                .iter()
                .any(|d| d.to_ascii_lowercase().contains(&needle))
            || item
                .localization_namespaces
                .iter()
                .any(|n| n.to_ascii_lowercase().contains(&needle))
            || item
                .host_capabilities
                .iter()
                .any(|c| c.as_str().contains(&needle))
            || item.violations.iter().any(|v| {
                v.violation_id.to_ascii_lowercase().contains(&needle)
                    || v.rule_code.to_ascii_lowercase().contains(&needle)
                    || v.field.to_ascii_lowercase().contains(&needle)
                    || v.offending_value.to_ascii_lowercase().contains(&needle)
                    || v.detail.to_ascii_lowercase().contains(&needle)
            });
        if !hay_hit {
            return false;
        }
    }
    true
}

fn unresolved_total(item: &ModCapabilityPolicyItemView) -> u32 {
    item.unresolved_info_count
        .saturating_add(item.unresolved_warning_count)
        .saturating_add(item.unresolved_error_count)
        .saturating_add(item.unresolved_blocking_count)
}

fn severity_sort_key(item: &ModCapabilityPolicyItemView) -> u8 {
    item.highest_unresolved_severity
        .map_or(0, |s| s.severity_rank() + 1)
}

fn sort_items(items: &mut [ModCapabilityPolicyItemView], order: ModCapabilityPolicySortOrder) {
    items.sort_by(|a, b| match order {
        ModCapabilityPolicySortOrder::SeverityDescThenIdAsc => severity_sort_key(b)
            .cmp(&severity_sort_key(a))
            .then_with(|| {
                b.unresolved_blocking_count
                    .cmp(&a.unresolved_blocking_count)
            })
            .then_with(|| unresolved_total(b).cmp(&unresolved_total(a)))
            .then_with(|| a.policy_id.cmp(&b.policy_id)),
        ModCapabilityPolicySortOrder::IdAsc => a.policy_id.cmp(&b.policy_id),
        ModCapabilityPolicySortOrder::ModIdAscThenIdAsc => a
            .mod_id
            .cmp(&b.mod_id)
            .then_with(|| a.policy_id.cmp(&b.policy_id)),
        ModCapabilityPolicySortOrder::IsolationLevelDescThenIdAsc => b
            .isolation_level
            .risk_rank()
            .cmp(&a.isolation_level.risk_rank())
            .then_with(|| a.policy_id.cmp(&b.policy_id)),
        ModCapabilityPolicySortOrder::UnresolvedCountDescThenIdAsc => unresolved_total(b)
            .cmp(&unresolved_total(a))
            .then_with(|| a.policy_id.cmp(&b.policy_id)),
        ModCapabilityPolicySortOrder::ReviewStatusAscThenIdAsc => a
            .review_status
            .cmp(&b.review_status)
            .then_with(|| a.policy_id.cmp(&b.policy_id)),
    });
}

fn build_policy_diff(
    baseline: &ModCapabilityPolicyItemView,
    target: &ModCapabilityPolicyItemView,
) -> ModCapabilityPolicyDiffView {
    let added_fs_read_scopes: Vec<String> = target
        .fs_read_scopes
        .difference(&baseline.fs_read_scopes)
        .cloned()
        .collect();
    let removed_fs_read_scopes: Vec<String> = baseline
        .fs_read_scopes
        .difference(&target.fs_read_scopes)
        .cloned()
        .collect();
    let added_fs_write_scopes: Vec<String> = target
        .fs_write_scopes
        .difference(&baseline.fs_write_scopes)
        .cloned()
        .collect();
    let removed_fs_write_scopes: Vec<String> = baseline
        .fs_write_scopes
        .difference(&target.fs_write_scopes)
        .cloned()
        .collect();
    let added_network_domains: Vec<String> = target
        .network_domain_allowlist
        .difference(&baseline.network_domain_allowlist)
        .cloned()
        .collect();
    let removed_network_domains: Vec<String> = baseline
        .network_domain_allowlist
        .difference(&target.network_domain_allowlist)
        .cloned()
        .collect();
    let added_localization_namespaces: Vec<String> = target
        .localization_namespaces
        .difference(&baseline.localization_namespaces)
        .cloned()
        .collect();
    let removed_localization_namespaces: Vec<String> = baseline
        .localization_namespaces
        .difference(&target.localization_namespaces)
        .cloned()
        .collect();

    let added_host_capabilities: Vec<String> = target
        .host_capabilities
        .difference(&baseline.host_capabilities)
        .map(|c| c.as_str().to_string())
        .collect();
    let removed_host_capabilities: Vec<String> = baseline
        .host_capabilities
        .difference(&target.host_capabilities)
        .map(|c| c.as_str().to_string())
        .collect();

    let base_vids: BTreeSet<&str> = baseline
        .violations
        .iter()
        .map(|v| v.violation_id.as_str())
        .collect();
    let target_vids: BTreeSet<&str> = target
        .violations
        .iter()
        .map(|v| v.violation_id.as_str())
        .collect();
    let added_violation_ids: Vec<String> = target_vids
        .difference(&base_vids)
        .map(|s| (*s).to_string())
        .collect();
    let removed_violation_ids: Vec<String> = base_vids
        .difference(&target_vids)
        .map(|s| (*s).to_string())
        .collect();

    let mut diff = ModCapabilityPolicyDiffView {
        baseline_policy_id: baseline.policy_id.clone(),
        target_policy_id: target.policy_id.clone(),
        mod_id_changed: baseline.mod_id != target.mod_id,
        isolation_level_changed: baseline.isolation_level != target.isolation_level,
        hot_reload_policy_changed: baseline.hot_reload_policy != target.hot_reload_policy,
        network_outbound_changed: baseline.network_outbound_enabled
            != target.network_outbound_enabled,
        localization_override_changed: baseline.localization_override_allowed
            != target.localization_override_allowed,
        verdict_changed: baseline.verdict != target.verdict,
        script_ops_delta: saturating_diff_u64(
            target.script_budget.max_ops_per_tick,
            baseline.script_budget.max_ops_per_tick,
        ),
        script_heap_bytes_delta: saturating_diff_u64(
            target.script_budget.max_heap_bytes,
            baseline.script_budget.max_heap_bytes,
        ),
        script_frame_budget_us_delta: saturating_diff_u64(
            target.script_budget.max_frame_budget_us,
            baseline.script_budget.max_frame_budget_us,
        ),
        script_call_depth_delta: saturating_diff_u32(
            target.script_budget.max_call_depth,
            baseline.script_budget.max_call_depth,
        ),
        unresolved_blocking_delta: saturating_diff_u32(
            target.unresolved_blocking_count,
            baseline.unresolved_blocking_count,
        ),
        unresolved_error_delta: saturating_diff_u32(
            target.unresolved_error_count,
            baseline.unresolved_error_count,
        ),
        unresolved_warning_delta: saturating_diff_u32(
            target.unresolved_warning_count,
            baseline.unresolved_warning_count,
        ),
        added_fs_read_scopes,
        removed_fs_read_scopes,
        added_fs_write_scopes,
        removed_fs_write_scopes,
        added_network_domains,
        removed_network_domains,
        added_localization_namespaces,
        removed_localization_namespaces,
        added_host_capabilities,
        removed_host_capabilities,
        added_violation_ids,
        removed_violation_ids,
        diff_digest_blake3: String::new(),
    };
    diff.diff_digest_blake3 = compute_policy_diff_digest(&diff);
    diff
}

fn saturating_diff_u32(target: u32, baseline: u32) -> i32 {
    match target.cmp(&baseline) {
        Ordering::Greater => i32::try_from(target - baseline).unwrap_or(i32::MAX),
        Ordering::Less => {
            let mag = baseline - target;
            i32::try_from(mag).map(|v| -v).unwrap_or(i32::MIN)
        }
        Ordering::Equal => 0,
    }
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

fn hash_str_set(hasher: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hash_u64(hasher, set.len() as u64);
    for s in set {
        hash_str(hasher, s);
    }
}

fn hash_cap_set(hasher: &mut Blake3Hasher, set: &BTreeSet<ModCapabilityHostKind>) {
    hash_u64(hasher, set.len() as u64);
    for cap in set {
        hash_str(hasher, cap.as_str());
    }
}

fn hash_budget(hasher: &mut Blake3Hasher, b: ModCapabilityScriptBudgetView) {
    hash_u64(hasher, b.max_ops_per_tick);
    hash_u64(hasher, b.max_heap_bytes);
    hash_u64(hasher, b.max_frame_budget_us);
    hash_u32(hasher, b.max_call_depth);
}

fn hash_violation(hasher: &mut Blake3Hasher, v: &ModCapabilityViolationView) {
    hash_str(hasher, &v.violation_id);
    hash_str(hasher, v.kind.as_str());
    hash_str(hasher, v.severity.as_str());
    hash_str(hasher, &v.rule_code);
    hash_str(hasher, &v.field);
    hash_str(hasher, &v.offending_value);
    hash_str(hasher, &v.detail);
    hash_bool(hasher, v.resolved);
}

fn compute_state_digest(vm: &ModCapabilityPolicyViewModel) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_STATE_DIGEST_DOMAIN);
    hash_u32(&mut hasher, MOD_CAPABILITY_POLICY_VIEW_SCHEMA_VERSION);

    hash_u64(&mut hasher, vm.entries.len() as u64);
    for entry in vm.entries.values() {
        hash_str(&mut hasher, &entry.policy_id);
        hash_str(&mut hasher, &entry.mod_id);
        hash_str(&mut hasher, &entry.display_name);
        hash_u32(&mut hasher, entry.policy_version);
        hash_str(&mut hasher, entry.isolation_level.as_str());
        hash_str_set(&mut hasher, &entry.fs_read_scopes);
        hash_str_set(&mut hasher, &entry.fs_write_scopes);
        hash_bool(&mut hasher, entry.network_outbound_enabled);
        hash_str_set(&mut hasher, &entry.network_domain_allowlist);
        hash_budget(&mut hasher, entry.script_budget);
        hash_bool(&mut hasher, entry.localization_override_allowed);
        hash_str_set(&mut hasher, &entry.localization_namespaces);
        hash_str(&mut hasher, entry.hot_reload_policy.as_str());
        hash_cap_set(&mut hasher, &entry.host_capabilities);
        hash_cap_set(&mut hasher, &entry.approved_dangerous_capabilities);
        hash_str_set(&mut hasher, &entry.tags);
        hash_str(&mut hasher, &entry.notes);
        hash_str(&mut hasher, entry.initial_review_status.as_str());
        hash_u64(&mut hasher, entry.extra_violations.len() as u64);
        for v in &entry.extra_violations {
            hash_violation(&mut hasher, v);
        }
    }

    hash_u64(&mut hasher, vm.committed_dispositions.len() as u64);
    for (k, disp) in &vm.committed_dispositions {
        hash_str(&mut hasher, k);
        hash_str(&mut hasher, disp.as_str());
    }

    hash_u64(&mut hasher, vm.violation_overrides.len() as u64);
    for ((pid, vid), resolved) in &vm.violation_overrides {
        hash_str(&mut hasher, pid);
        hash_str(&mut hasher, vid);
        hash_bool(&mut hasher, *resolved);
    }

    hash_to_hex(&hasher.finalize())
}

fn compute_item_digest(item: &ModCapabilityPolicyItemView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_ITEM_DIGEST_DOMAIN);
    hash_str(&mut hasher, &item.policy_id);
    hash_str(&mut hasher, &item.mod_id);
    hash_str(&mut hasher, &item.display_name);
    hash_u32(&mut hasher, item.policy_version);
    hash_str(&mut hasher, item.isolation_level.as_str());
    hash_str_set(&mut hasher, &item.fs_read_scopes);
    hash_str_set(&mut hasher, &item.fs_write_scopes);
    hash_bool(&mut hasher, item.network_outbound_enabled);
    hash_str_set(&mut hasher, &item.network_domain_allowlist);
    hash_budget(&mut hasher, item.script_budget);
    hash_bool(&mut hasher, item.localization_override_allowed);
    hash_str_set(&mut hasher, &item.localization_namespaces);
    hash_str(&mut hasher, item.hot_reload_policy.as_str());
    hash_cap_set(&mut hasher, &item.host_capabilities);
    hash_cap_set(&mut hasher, &item.approved_dangerous_capabilities);
    hash_cap_set(&mut hasher, &item.dangerous_capabilities);
    hash_str_set(&mut hasher, &item.tags);
    hash_str(&mut hasher, &item.notes);
    hash_str(&mut hasher, item.review_status.as_str());
    hash_u64(&mut hasher, item.violations.len() as u64);
    for v in &item.violations {
        hash_violation(&mut hasher, v);
    }
    hash_u32(&mut hasher, item.unresolved_info_count);
    hash_u32(&mut hasher, item.unresolved_warning_count);
    hash_u32(&mut hasher, item.unresolved_error_count);
    hash_u32(&mut hasher, item.unresolved_blocking_count);
    hash_u32(&mut hasher, item.resolved_violation_count);
    hash_opt_str(
        &mut hasher,
        item.highest_unresolved_severity
            .map(ModCapabilityViolationSeverity::as_str),
    );
    hash_str(&mut hasher, item.verdict.as_str());
    hash_bool(&mut hasher, item.approve_allowed);
    hash_u64(&mut hasher, item.approve_block_reasons.len() as u64);
    for r in &item.approve_block_reasons {
        hash_str(&mut hasher, r);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_policy_diff_digest(diff: &ModCapabilityPolicyDiffView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, &diff.baseline_policy_id);
    hash_str(&mut hasher, &diff.target_policy_id);
    hash_bool(&mut hasher, diff.mod_id_changed);
    hash_bool(&mut hasher, diff.isolation_level_changed);
    hash_bool(&mut hasher, diff.hot_reload_policy_changed);
    hash_bool(&mut hasher, diff.network_outbound_changed);
    hash_bool(&mut hasher, diff.localization_override_changed);
    hash_bool(&mut hasher, diff.verdict_changed);
    hash_i64(&mut hasher, diff.script_ops_delta);
    hash_i64(&mut hasher, diff.script_heap_bytes_delta);
    hash_i64(&mut hasher, diff.script_frame_budget_us_delta);
    hash_i32(&mut hasher, diff.script_call_depth_delta);
    hash_i32(&mut hasher, diff.unresolved_blocking_delta);
    hash_i32(&mut hasher, diff.unresolved_error_delta);
    hash_i32(&mut hasher, diff.unresolved_warning_delta);
    for list in [
        &diff.added_fs_read_scopes,
        &diff.removed_fs_read_scopes,
        &diff.added_fs_write_scopes,
        &diff.removed_fs_write_scopes,
        &diff.added_network_domains,
        &diff.removed_network_domains,
        &diff.added_localization_namespaces,
        &diff.removed_localization_namespaces,
        &diff.added_host_capabilities,
        &diff.removed_host_capabilities,
        &diff.added_violation_ids,
        &diff.removed_violation_ids,
    ] {
        hash_u64(&mut hasher, list.len() as u64);
        for item in list {
            hash_str(&mut hasher, item);
        }
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_policy_set_diff_digest(diff: &ModCapabilityPolicySetDiffView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, "policy_set");
    hash_str(&mut hasher, &diff.baseline_view_digest_blake3);
    hash_str(&mut hasher, &diff.target_view_digest_blake3);
    hash_str(&mut hasher, diff.baseline_verdict.as_str());
    hash_str(&mut hasher, diff.target_verdict.as_str());
    hash_u64(&mut hasher, diff.added_policy_ids.len() as u64);
    for id in &diff.added_policy_ids {
        hash_str(&mut hasher, id);
    }
    hash_u64(&mut hasher, diff.removed_policy_ids.len() as u64);
    for id in &diff.removed_policy_ids {
        hash_str(&mut hasher, id);
    }
    hash_u64(&mut hasher, diff.modified_policy_diffs.len() as u64);
    for d in &diff.modified_policy_diffs {
        hash_str(&mut hasher, &d.diff_digest_blake3);
    }
    hash_u32(&mut hasher, diff.unchanged_policy_count);
    hash_to_hex(&hasher.finalize())
}

fn compute_view_digest(view: &ModCapabilityPolicyView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_VIEW_DIGEST_DOMAIN);
    hash_u32(&mut hasher, view.schema_version);
    hash_u64(&mut hasher, view.view_revision);
    hash_opt_str(
        &mut hasher,
        view.filter
            .isolation_level
            .map(ModCapabilityIsolationLevel::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter
            .hot_reload_policy
            .map(ModCapabilityHotReloadPolicy::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter
            .violation_kind
            .map(ModCapabilityViolationKind::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter
            .min_severity
            .map(ModCapabilityViolationSeverity::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter
            .review_status
            .map(ModCapabilityReviewStatus::as_str),
    );
    hash_bool(&mut hasher, view.filter.unresolved_only);
    hash_bool(&mut hasher, view.filter.dangerous_only);
    hash_str(&mut hasher, &view.filter.keyword);
    hash_str(&mut hasher, view.sort_order.as_str());
    hash_opt_str(&mut hasher, view.selected_policy_id.as_deref());
    hash_opt_str(&mut hasher, view.baseline_policy_id.as_deref());
    hash_u32(&mut hasher, view.summary.total_policies);
    hash_u32(&mut hasher, view.summary.visible_policies);
    hash_str(&mut hasher, view.summary.overall_verdict.as_str());
    hash_u32(&mut hasher, view.summary.verdict_approved_count);
    hash_u32(&mut hasher, view.summary.verdict_warning_count);
    hash_u32(&mut hasher, view.summary.verdict_needs_fix_count);
    hash_u32(&mut hasher, view.summary.verdict_blocked_count);
    hash_u32(&mut hasher, view.summary.dangerous_policy_count);
    hash_u32(&mut hasher, view.summary.unresolved_info_count);
    hash_u32(&mut hasher, view.summary.unresolved_warning_count);
    hash_u32(&mut hasher, view.summary.unresolved_error_count);
    hash_u32(&mut hasher, view.summary.unresolved_blocking_count);
    hash_u32(&mut hasher, view.summary.pending_review_count);
    hash_u32(&mut hasher, view.summary.approved_review_count);
    hash_u32(&mut hasher, view.summary.deferred_review_count);
    hash_u32(&mut hasher, view.summary.rejected_review_count);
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
        view.policy_diff
            .as_ref()
            .map(|d| d.diff_digest_blake3.as_str()),
    );
    hash_str(&mut hasher, view.review_state.phase.as_str());
    hash_opt_str(&mut hasher, view.review_state.target_policy_id.as_deref());
    hash_opt_str(
        &mut hasher,
        view.review_state
            .target_disposition
            .map(ModCapabilityDispositionTarget::as_str),
    );
    hash_opt_str(&mut hasher, view.review_state.confirmation_token.as_deref());
    hash_opt_str(&mut hasher, view.review_state.reason.as_deref());
    hash_bool(&mut hasher, view.review_state.approve_blocked);
    hash_u64(&mut hasher, view.review_state.block_reasons.len() as u64);
    for r in &view.review_state.block_reasons {
        hash_str(&mut hasher, r);
    }
    hash_str(&mut hasher, &view.state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

/// 将视图快照格式化为紧凑只读审阅摘要文本。
#[must_use]
pub fn format_mod_capability_policy_summary(view: &ModCapabilityPolicyView) -> String {
    let mut out = String::with_capacity(512);
    format_mod_capability_policy_summary_into(view, &mut out);
    out
}

/// 将视图快照格式化为紧凑只读审阅摘要文本并复用目标缓冲区。
pub fn format_mod_capability_policy_summary_into(view: &ModCapabilityPolicyView, out: &mut String) {
    out.clear();
    let _ = writeln!(
        out,
        "ModCapabilityPolicyView v{} (rev={}, verdict={})",
        view.schema_version,
        view.view_revision,
        view.summary.overall_verdict.as_str()
    );
    let _ = writeln!(
        out,
        "Policies={}/{} Dangerous={} Unresolved(Blocking={}, Error={}, Warning={}, Info={})",
        view.summary.visible_policies,
        view.summary.total_policies,
        view.summary.dangerous_policy_count,
        view.summary.unresolved_blocking_count,
        view.summary.unresolved_error_count,
        view.summary.unresolved_warning_count,
        view.summary.unresolved_info_count
    );
    let _ = writeln!(
        out,
        "ReviewPhase={} ViewDigest={}",
        view.review_state.phase.as_str(),
        view.view_digest_blake3
    );
}

/// 将视图快照格式化为规范化 LF 结尾 JSON 字符串。
#[must_use]
pub fn format_mod_capability_policy_view_json(view: &ModCapabilityPolicyView) -> String {
    let mut out = String::with_capacity(4096);
    format_mod_capability_policy_view_json_into(view, &mut out);
    out
}

/// 将视图快照格式化为规范化 LF 结尾 JSON 字符串并复用目标缓冲区。
pub fn format_mod_capability_policy_view_json_into(
    view: &ModCapabilityPolicyView,
    out: &mut String,
) {
    out.clear();
    let mut w = JsonWriter::new(out);
    w.write_view(view);
    out.push('\n');
}

/// 将视图快照格式化为规范化 LF 结尾 RON 字符串。
#[must_use]
pub fn format_mod_capability_policy_view_ron(view: &ModCapabilityPolicyView) -> String {
    let mut out = String::with_capacity(4096);
    format_mod_capability_policy_view_ron_into(view, &mut out);
    out
}

/// 将视图快照格式化为规范化 LF 结尾 RON 字符串并复用目标缓冲区。
pub fn format_mod_capability_policy_view_ron_into(
    view: &ModCapabilityPolicyView,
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

    fn str_set(&mut self, set: &BTreeSet<String>) {
        self.out.push('[');
        for (i, s) in set.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s);
        }
        self.out.push(']');
    }

    fn cap_set(&mut self, set: &BTreeSet<ModCapabilityHostKind>) {
        self.out.push('[');
        for (i, cap) in set.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, cap.as_str());
        }
        self.out.push(']');
    }

    fn write_budget(&mut self, b: ModCapabilityScriptBudgetView) {
        self.out.push('{');
        self.key("max_ops_per_tick", true);
        let _ = write!(self.out, "{}", b.max_ops_per_tick);
        self.key("max_heap_bytes", false);
        let _ = write!(self.out, "{}", b.max_heap_bytes);
        self.key("max_frame_budget_us", false);
        let _ = write!(self.out, "{}", b.max_frame_budget_us);
        self.key("max_call_depth", false);
        let _ = write!(self.out, "{}", b.max_call_depth);
        self.out.push('}');
    }

    fn write_view(&mut self, view: &ModCapabilityPolicyView) {
        self.out.push('{');
        self.key("schema_version", true);
        let _ = write!(self.out, "{}", view.schema_version);
        self.key("view_revision", false);
        let _ = write!(self.out, "{}", view.view_revision);
        self.key("filter", false);
        self.write_filter(&view.filter);
        self.key("sort_order", false);
        self.str_val(view.sort_order.as_str());
        self.key("selected_policy_id", false);
        self.opt_str_val(view.selected_policy_id.as_deref());
        self.key("baseline_policy_id", false);
        self.opt_str_val(view.baseline_policy_id.as_deref());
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
        self.key("policy_diff", false);
        match &view.policy_diff {
            Some(diff) => self.write_diff(diff),
            None => self.out.push_str("null"),
        }
        self.key("review_state", false);
        self.write_review_state(&view.review_state);
        self.key("state_digest_blake3", false);
        self.str_val(&view.state_digest_blake3);
        self.key("view_digest_blake3", false);
        self.str_val(&view.view_digest_blake3);
        self.out.push('}');
    }

    fn write_filter(&mut self, f: &ModCapabilityPolicyFilter) {
        self.out.push('{');
        self.key("isolation_level", true);
        self.opt_str_val(f.isolation_level.map(ModCapabilityIsolationLevel::as_str));
        self.key("hot_reload_policy", false);
        self.opt_str_val(
            f.hot_reload_policy
                .map(ModCapabilityHotReloadPolicy::as_str),
        );
        self.key("violation_kind", false);
        self.opt_str_val(f.violation_kind.map(ModCapabilityViolationKind::as_str));
        self.key("min_severity", false);
        self.opt_str_val(f.min_severity.map(ModCapabilityViolationSeverity::as_str));
        self.key("review_status", false);
        self.opt_str_val(f.review_status.map(ModCapabilityReviewStatus::as_str));
        self.key("unresolved_only", false);
        self.bool_val(f.unresolved_only);
        self.key("dangerous_only", false);
        self.bool_val(f.dangerous_only);
        self.key("keyword", false);
        self.str_val(&f.keyword);
        self.out.push('}');
    }

    fn write_summary(&mut self, s: &ModCapabilityPolicySummary) {
        self.out.push('{');
        self.key("total_policies", true);
        let _ = write!(self.out, "{}", s.total_policies);
        self.key("visible_policies", false);
        let _ = write!(self.out, "{}", s.visible_policies);
        self.key("overall_verdict", false);
        self.str_val(s.overall_verdict.as_str());
        self.key("verdict_approved_count", false);
        let _ = write!(self.out, "{}", s.verdict_approved_count);
        self.key("verdict_warning_count", false);
        let _ = write!(self.out, "{}", s.verdict_warning_count);
        self.key("verdict_needs_fix_count", false);
        let _ = write!(self.out, "{}", s.verdict_needs_fix_count);
        self.key("verdict_blocked_count", false);
        let _ = write!(self.out, "{}", s.verdict_blocked_count);
        self.key("dangerous_policy_count", false);
        let _ = write!(self.out, "{}", s.dangerous_policy_count);
        self.key("unresolved_info_count", false);
        let _ = write!(self.out, "{}", s.unresolved_info_count);
        self.key("unresolved_warning_count", false);
        let _ = write!(self.out, "{}", s.unresolved_warning_count);
        self.key("unresolved_error_count", false);
        let _ = write!(self.out, "{}", s.unresolved_error_count);
        self.key("unresolved_blocking_count", false);
        let _ = write!(self.out, "{}", s.unresolved_blocking_count);
        self.key("pending_review_count", false);
        let _ = write!(self.out, "{}", s.pending_review_count);
        self.key("approved_review_count", false);
        let _ = write!(self.out, "{}", s.approved_review_count);
        self.key("deferred_review_count", false);
        let _ = write!(self.out, "{}", s.deferred_review_count);
        self.key("rejected_review_count", false);
        let _ = write!(self.out, "{}", s.rejected_review_count);
        self.out.push('}');
    }

    fn write_item(&mut self, item: &ModCapabilityPolicyItemView) {
        self.out.push('{');
        self.key("policy_id", true);
        self.str_val(&item.policy_id);
        self.key("mod_id", false);
        self.str_val(&item.mod_id);
        self.key("display_name", false);
        self.str_val(&item.display_name);
        self.key("policy_version", false);
        let _ = write!(self.out, "{}", item.policy_version);
        self.key("isolation_level", false);
        self.str_val(item.isolation_level.as_str());
        self.key("fs_read_scopes", false);
        self.str_set(&item.fs_read_scopes);
        self.key("fs_write_scopes", false);
        self.str_set(&item.fs_write_scopes);
        self.key("network_outbound_enabled", false);
        self.bool_val(item.network_outbound_enabled);
        self.key("network_domain_allowlist", false);
        self.str_set(&item.network_domain_allowlist);
        self.key("script_budget", false);
        self.write_budget(item.script_budget);
        self.key("localization_override_allowed", false);
        self.bool_val(item.localization_override_allowed);
        self.key("localization_namespaces", false);
        self.str_set(&item.localization_namespaces);
        self.key("hot_reload_policy", false);
        self.str_val(item.hot_reload_policy.as_str());
        self.key("host_capabilities", false);
        self.cap_set(&item.host_capabilities);
        self.key("approved_dangerous_capabilities", false);
        self.cap_set(&item.approved_dangerous_capabilities);
        self.key("dangerous_capabilities", false);
        self.cap_set(&item.dangerous_capabilities);
        self.key("tags", false);
        self.str_set(&item.tags);
        self.key("notes", false);
        self.str_val(&item.notes);
        self.key("review_status", false);
        self.str_val(item.review_status.as_str());
        self.key("violations", false);
        self.out.push('[');
        for (i, v) in item.violations.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_violation(v);
        }
        self.out.push(']');
        self.key("unresolved_info_count", false);
        let _ = write!(self.out, "{}", item.unresolved_info_count);
        self.key("unresolved_warning_count", false);
        let _ = write!(self.out, "{}", item.unresolved_warning_count);
        self.key("unresolved_error_count", false);
        let _ = write!(self.out, "{}", item.unresolved_error_count);
        self.key("unresolved_blocking_count", false);
        let _ = write!(self.out, "{}", item.unresolved_blocking_count);
        self.key("resolved_violation_count", false);
        let _ = write!(self.out, "{}", item.resolved_violation_count);
        self.key("highest_unresolved_severity", false);
        self.opt_str_val(
            item.highest_unresolved_severity
                .map(ModCapabilityViolationSeverity::as_str),
        );
        self.key("verdict", false);
        self.str_val(item.verdict.as_str());
        self.key("approve_allowed", false);
        self.bool_val(item.approve_allowed);
        self.key("approve_block_reasons", false);
        self.str_list(&item.approve_block_reasons);
        self.key("item_digest_blake3", false);
        self.str_val(&item.item_digest_blake3);
        self.out.push('}');
    }

    fn write_violation(&mut self, v: &ModCapabilityViolationView) {
        self.out.push('{');
        self.key("violation_id", true);
        self.str_val(&v.violation_id);
        self.key("kind", false);
        self.str_val(v.kind.as_str());
        self.key("severity", false);
        self.str_val(v.severity.as_str());
        self.key("rule_code", false);
        self.str_val(&v.rule_code);
        self.key("field", false);
        self.str_val(&v.field);
        self.key("offending_value", false);
        self.str_val(&v.offending_value);
        self.key("detail", false);
        self.str_val(&v.detail);
        self.key("resolved", false);
        self.bool_val(v.resolved);
        self.out.push('}');
    }

    fn write_diff(&mut self, d: &ModCapabilityPolicyDiffView) {
        self.out.push('{');
        self.key("baseline_policy_id", true);
        self.str_val(&d.baseline_policy_id);
        self.key("target_policy_id", false);
        self.str_val(&d.target_policy_id);
        self.key("mod_id_changed", false);
        self.bool_val(d.mod_id_changed);
        self.key("isolation_level_changed", false);
        self.bool_val(d.isolation_level_changed);
        self.key("hot_reload_policy_changed", false);
        self.bool_val(d.hot_reload_policy_changed);
        self.key("network_outbound_changed", false);
        self.bool_val(d.network_outbound_changed);
        self.key("localization_override_changed", false);
        self.bool_val(d.localization_override_changed);
        self.key("verdict_changed", false);
        self.bool_val(d.verdict_changed);
        self.key("script_ops_delta", false);
        let _ = write!(self.out, "{}", d.script_ops_delta);
        self.key("script_heap_bytes_delta", false);
        let _ = write!(self.out, "{}", d.script_heap_bytes_delta);
        self.key("script_frame_budget_us_delta", false);
        let _ = write!(self.out, "{}", d.script_frame_budget_us_delta);
        self.key("script_call_depth_delta", false);
        let _ = write!(self.out, "{}", d.script_call_depth_delta);
        self.key("unresolved_blocking_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_blocking_delta);
        self.key("unresolved_error_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_error_delta);
        self.key("unresolved_warning_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_warning_delta);
        self.key("added_fs_read_scopes", false);
        self.str_list(&d.added_fs_read_scopes);
        self.key("removed_fs_read_scopes", false);
        self.str_list(&d.removed_fs_read_scopes);
        self.key("added_fs_write_scopes", false);
        self.str_list(&d.added_fs_write_scopes);
        self.key("removed_fs_write_scopes", false);
        self.str_list(&d.removed_fs_write_scopes);
        self.key("added_network_domains", false);
        self.str_list(&d.added_network_domains);
        self.key("removed_network_domains", false);
        self.str_list(&d.removed_network_domains);
        self.key("added_localization_namespaces", false);
        self.str_list(&d.added_localization_namespaces);
        self.key("removed_localization_namespaces", false);
        self.str_list(&d.removed_localization_namespaces);
        self.key("added_host_capabilities", false);
        self.str_list(&d.added_host_capabilities);
        self.key("removed_host_capabilities", false);
        self.str_list(&d.removed_host_capabilities);
        self.key("added_violation_ids", false);
        self.str_list(&d.added_violation_ids);
        self.key("removed_violation_ids", false);
        self.str_list(&d.removed_violation_ids);
        self.key("diff_digest_blake3", false);
        self.str_val(&d.diff_digest_blake3);
        self.out.push('}');
    }

    fn write_review_state(&mut self, s: &ModCapabilityReviewStateView) {
        self.out.push('{');
        self.key("phase", true);
        self.str_val(s.phase.as_str());
        self.key("target_policy_id", false);
        self.opt_str_val(s.target_policy_id.as_deref());
        self.key("target_disposition", false);
        self.opt_str_val(
            s.target_disposition
                .map(ModCapabilityDispositionTarget::as_str),
        );
        self.key("confirmation_token", false);
        self.opt_str_val(s.confirmation_token.as_deref());
        self.key("reason", false);
        self.opt_str_val(s.reason.as_deref());
        self.key("approve_blocked", false);
        self.bool_val(s.approve_blocked);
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

    fn str_set(&mut self, set: &BTreeSet<String>) {
        self.out.push('[');
        for (i, s) in set.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s);
        }
        self.out.push(']');
    }

    fn cap_set(&mut self, set: &BTreeSet<ModCapabilityHostKind>) {
        self.out.push('[');
        for (i, cap) in set.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, cap.as_str());
        }
        self.out.push(']');
    }

    fn write_budget(&mut self, b: ModCapabilityScriptBudgetView) {
        self.out.push('(');
        self.key("max_ops_per_tick", true);
        let _ = write!(self.out, "{}", b.max_ops_per_tick);
        self.key("max_heap_bytes", false);
        let _ = write!(self.out, "{}", b.max_heap_bytes);
        self.key("max_frame_budget_us", false);
        let _ = write!(self.out, "{}", b.max_frame_budget_us);
        self.key("max_call_depth", false);
        let _ = write!(self.out, "{}", b.max_call_depth);
        self.out.push(')');
    }

    fn write_view(&mut self, view: &ModCapabilityPolicyView) {
        self.out.push('(');
        self.key("schema_version", true);
        let _ = write!(self.out, "{}", view.schema_version);
        self.key("view_revision", false);
        let _ = write!(self.out, "{}", view.view_revision);
        self.key("filter", false);
        self.write_filter(&view.filter);
        self.key("sort_order", false);
        self.str_val(view.sort_order.as_str());
        self.key("selected_policy_id", false);
        self.opt_str_val(view.selected_policy_id.as_deref());
        self.key("baseline_policy_id", false);
        self.opt_str_val(view.baseline_policy_id.as_deref());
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
        self.key("policy_diff", false);
        match &view.policy_diff {
            Some(diff) => {
                self.out.push_str("Some(");
                self.write_diff(diff);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
        self.key("review_state", false);
        self.write_review_state(&view.review_state);
        self.key("state_digest_blake3", false);
        self.str_val(&view.state_digest_blake3);
        self.key("view_digest_blake3", false);
        self.str_val(&view.view_digest_blake3);
        self.out.push(')');
    }

    fn write_filter(&mut self, f: &ModCapabilityPolicyFilter) {
        self.out.push('(');
        self.key("isolation_level", true);
        self.opt_str_val(f.isolation_level.map(ModCapabilityIsolationLevel::as_str));
        self.key("hot_reload_policy", false);
        self.opt_str_val(
            f.hot_reload_policy
                .map(ModCapabilityHotReloadPolicy::as_str),
        );
        self.key("violation_kind", false);
        self.opt_str_val(f.violation_kind.map(ModCapabilityViolationKind::as_str));
        self.key("min_severity", false);
        self.opt_str_val(f.min_severity.map(ModCapabilityViolationSeverity::as_str));
        self.key("review_status", false);
        self.opt_str_val(f.review_status.map(ModCapabilityReviewStatus::as_str));
        self.key("unresolved_only", false);
        self.bool_val(f.unresolved_only);
        self.key("dangerous_only", false);
        self.bool_val(f.dangerous_only);
        self.key("keyword", false);
        self.str_val(&f.keyword);
        self.out.push(')');
    }

    fn write_summary(&mut self, s: &ModCapabilityPolicySummary) {
        self.out.push('(');
        self.key("total_policies", true);
        let _ = write!(self.out, "{}", s.total_policies);
        self.key("visible_policies", false);
        let _ = write!(self.out, "{}", s.visible_policies);
        self.key("overall_verdict", false);
        self.str_val(s.overall_verdict.as_str());
        self.key("verdict_approved_count", false);
        let _ = write!(self.out, "{}", s.verdict_approved_count);
        self.key("verdict_warning_count", false);
        let _ = write!(self.out, "{}", s.verdict_warning_count);
        self.key("verdict_needs_fix_count", false);
        let _ = write!(self.out, "{}", s.verdict_needs_fix_count);
        self.key("verdict_blocked_count", false);
        let _ = write!(self.out, "{}", s.verdict_blocked_count);
        self.key("dangerous_policy_count", false);
        let _ = write!(self.out, "{}", s.dangerous_policy_count);
        self.key("unresolved_info_count", false);
        let _ = write!(self.out, "{}", s.unresolved_info_count);
        self.key("unresolved_warning_count", false);
        let _ = write!(self.out, "{}", s.unresolved_warning_count);
        self.key("unresolved_error_count", false);
        let _ = write!(self.out, "{}", s.unresolved_error_count);
        self.key("unresolved_blocking_count", false);
        let _ = write!(self.out, "{}", s.unresolved_blocking_count);
        self.key("pending_review_count", false);
        let _ = write!(self.out, "{}", s.pending_review_count);
        self.key("approved_review_count", false);
        let _ = write!(self.out, "{}", s.approved_review_count);
        self.key("deferred_review_count", false);
        let _ = write!(self.out, "{}", s.deferred_review_count);
        self.key("rejected_review_count", false);
        let _ = write!(self.out, "{}", s.rejected_review_count);
        self.out.push(')');
    }

    fn write_item(&mut self, item: &ModCapabilityPolicyItemView) {
        self.out.push('(');
        self.key("policy_id", true);
        self.str_val(&item.policy_id);
        self.key("mod_id", false);
        self.str_val(&item.mod_id);
        self.key("display_name", false);
        self.str_val(&item.display_name);
        self.key("policy_version", false);
        let _ = write!(self.out, "{}", item.policy_version);
        self.key("isolation_level", false);
        self.str_val(item.isolation_level.as_str());
        self.key("fs_read_scopes", false);
        self.str_set(&item.fs_read_scopes);
        self.key("fs_write_scopes", false);
        self.str_set(&item.fs_write_scopes);
        self.key("network_outbound_enabled", false);
        self.bool_val(item.network_outbound_enabled);
        self.key("network_domain_allowlist", false);
        self.str_set(&item.network_domain_allowlist);
        self.key("script_budget", false);
        self.write_budget(item.script_budget);
        self.key("localization_override_allowed", false);
        self.bool_val(item.localization_override_allowed);
        self.key("localization_namespaces", false);
        self.str_set(&item.localization_namespaces);
        self.key("hot_reload_policy", false);
        self.str_val(item.hot_reload_policy.as_str());
        self.key("host_capabilities", false);
        self.cap_set(&item.host_capabilities);
        self.key("approved_dangerous_capabilities", false);
        self.cap_set(&item.approved_dangerous_capabilities);
        self.key("dangerous_capabilities", false);
        self.cap_set(&item.dangerous_capabilities);
        self.key("tags", false);
        self.str_set(&item.tags);
        self.key("notes", false);
        self.str_val(&item.notes);
        self.key("review_status", false);
        self.str_val(item.review_status.as_str());
        self.key("violations", false);
        self.out.push('[');
        for (i, v) in item.violations.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_violation(v);
        }
        self.out.push(']');
        self.key("unresolved_info_count", false);
        let _ = write!(self.out, "{}", item.unresolved_info_count);
        self.key("unresolved_warning_count", false);
        let _ = write!(self.out, "{}", item.unresolved_warning_count);
        self.key("unresolved_error_count", false);
        let _ = write!(self.out, "{}", item.unresolved_error_count);
        self.key("unresolved_blocking_count", false);
        let _ = write!(self.out, "{}", item.unresolved_blocking_count);
        self.key("resolved_violation_count", false);
        let _ = write!(self.out, "{}", item.resolved_violation_count);
        self.key("highest_unresolved_severity", false);
        self.opt_str_val(
            item.highest_unresolved_severity
                .map(ModCapabilityViolationSeverity::as_str),
        );
        self.key("verdict", false);
        self.str_val(item.verdict.as_str());
        self.key("approve_allowed", false);
        self.bool_val(item.approve_allowed);
        self.key("approve_block_reasons", false);
        self.str_list(&item.approve_block_reasons);
        self.key("item_digest_blake3", false);
        self.str_val(&item.item_digest_blake3);
        self.out.push(')');
    }

    fn write_violation(&mut self, v: &ModCapabilityViolationView) {
        self.out.push('(');
        self.key("violation_id", true);
        self.str_val(&v.violation_id);
        self.key("kind", false);
        self.str_val(v.kind.as_str());
        self.key("severity", false);
        self.str_val(v.severity.as_str());
        self.key("rule_code", false);
        self.str_val(&v.rule_code);
        self.key("field", false);
        self.str_val(&v.field);
        self.key("offending_value", false);
        self.str_val(&v.offending_value);
        self.key("detail", false);
        self.str_val(&v.detail);
        self.key("resolved", false);
        self.bool_val(v.resolved);
        self.out.push(')');
    }

    fn write_diff(&mut self, d: &ModCapabilityPolicyDiffView) {
        self.out.push('(');
        self.key("baseline_policy_id", true);
        self.str_val(&d.baseline_policy_id);
        self.key("target_policy_id", false);
        self.str_val(&d.target_policy_id);
        self.key("mod_id_changed", false);
        self.bool_val(d.mod_id_changed);
        self.key("isolation_level_changed", false);
        self.bool_val(d.isolation_level_changed);
        self.key("hot_reload_policy_changed", false);
        self.bool_val(d.hot_reload_policy_changed);
        self.key("network_outbound_changed", false);
        self.bool_val(d.network_outbound_changed);
        self.key("localization_override_changed", false);
        self.bool_val(d.localization_override_changed);
        self.key("verdict_changed", false);
        self.bool_val(d.verdict_changed);
        self.key("script_ops_delta", false);
        let _ = write!(self.out, "{}", d.script_ops_delta);
        self.key("script_heap_bytes_delta", false);
        let _ = write!(self.out, "{}", d.script_heap_bytes_delta);
        self.key("script_frame_budget_us_delta", false);
        let _ = write!(self.out, "{}", d.script_frame_budget_us_delta);
        self.key("script_call_depth_delta", false);
        let _ = write!(self.out, "{}", d.script_call_depth_delta);
        self.key("unresolved_blocking_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_blocking_delta);
        self.key("unresolved_error_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_error_delta);
        self.key("unresolved_warning_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_warning_delta);
        self.key("added_fs_read_scopes", false);
        self.str_list(&d.added_fs_read_scopes);
        self.key("removed_fs_read_scopes", false);
        self.str_list(&d.removed_fs_read_scopes);
        self.key("added_fs_write_scopes", false);
        self.str_list(&d.added_fs_write_scopes);
        self.key("removed_fs_write_scopes", false);
        self.str_list(&d.removed_fs_write_scopes);
        self.key("added_network_domains", false);
        self.str_list(&d.added_network_domains);
        self.key("removed_network_domains", false);
        self.str_list(&d.removed_network_domains);
        self.key("added_localization_namespaces", false);
        self.str_list(&d.added_localization_namespaces);
        self.key("removed_localization_namespaces", false);
        self.str_list(&d.removed_localization_namespaces);
        self.key("added_host_capabilities", false);
        self.str_list(&d.added_host_capabilities);
        self.key("removed_host_capabilities", false);
        self.str_list(&d.removed_host_capabilities);
        self.key("added_violation_ids", false);
        self.str_list(&d.added_violation_ids);
        self.key("removed_violation_ids", false);
        self.str_list(&d.removed_violation_ids);
        self.key("diff_digest_blake3", false);
        self.str_val(&d.diff_digest_blake3);
        self.out.push(')');
    }

    fn write_review_state(&mut self, s: &ModCapabilityReviewStateView) {
        self.out.push('(');
        self.key("phase", true);
        self.str_val(s.phase.as_str());
        self.key("target_policy_id", false);
        self.opt_str_val(s.target_policy_id.as_deref());
        self.key("target_disposition", false);
        self.opt_str_val(
            s.target_disposition
                .map(ModCapabilityDispositionTarget::as_str),
        );
        self.key("confirmation_token", false);
        self.opt_str_val(s.confirmation_token.as_deref());
        self.key("reason", false);
        self.opt_str_val(s.reason.as_deref());
        self.key("approve_blocked", false);
        self.bool_val(s.approve_blocked);
        self.key("block_reasons", false);
        self.str_list(&s.block_reasons);
        self.out.push(')');
    }
}

/// 严格解析 JSON 格式的 Mod 能力权限策略审阅快照，拒绝未知字段、重复字段、缺失字段、不支持版本号与摘要篡改。
pub fn parse_mod_capability_policy_view_json_strict(
    input: &str,
) -> Result<ModCapabilityPolicyView, ModCapabilityPolicyCodecError> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(ModCapabilityPolicyCodecError::Syntax {
            offset: parser.pos,
            message: "JSON 末尾存在多余字符".to_string(),
        });
    }
    decode_and_verify_view(val)
}

/// 严格解析 RON 格式的 Mod 能力权限策略审阅快照，拒绝未知字段、重复字段、缺失字段、不支持版本号与摘要篡改。
pub fn parse_mod_capability_policy_view_ron_strict(
    input: &str,
) -> Result<ModCapabilityPolicyView, ModCapabilityPolicyCodecError> {
    let mut parser = RonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(ModCapabilityPolicyCodecError::Syntax {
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModCapabilityPolicyCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(ModCapabilityPolicyCodecError::Syntax {
                offset: self.pos,
                message: format!("期望字符 '{}'", expected as char),
            }),
        }
    }

    fn parse_value(&mut self) -> Result<WireValue, ModCapabilityPolicyCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(ModCapabilityPolicyCodecError::Syntax {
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
            _ => Err(ModCapabilityPolicyCodecError::Syntax {
                offset: self.pos,
                message: format!("非法起始字符 '{}'", b as char),
            }),
        }
    }

    fn parse_literal(
        &mut self,
        lit: &[u8],
        val: WireValue,
    ) -> Result<WireValue, ModCapabilityPolicyCodecError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(ModCapabilityPolicyCodecError::Syntax {
                offset: self.pos,
                message: "非法字面量".to_string(),
            })
        }
    }

    fn parse_int(&mut self) -> Result<WireValue, ModCapabilityPolicyCodecError> {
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
            return Err(ModCapabilityPolicyCodecError::Syntax {
                offset: start,
                message: "无效整数".to_string(),
            });
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModCapabilityPolicyCodecError::Syntax {
                offset: start,
                message: "非 UTF-8 数字".to_string(),
            }
        })?;
        let parsed = slice
            .parse::<i128>()
            .map_err(|_| ModCapabilityPolicyCodecError::Syntax {
                offset: start,
                message: format!("整数溢出或非法：{slice}"),
            })?;
        Ok(WireValue::Int(parsed))
    }

    fn parse_string(&mut self) -> Result<String, ModCapabilityPolicyCodecError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.peek() else {
                        return Err(ModCapabilityPolicyCodecError::Syntax {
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
                                return Err(ModCapabilityPolicyCodecError::Syntax {
                                    offset: self.pos,
                                    message: "Unicode 转义不足 4 位".to_string(),
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| ModCapabilityPolicyCodecError::Syntax {
                                    offset: self.pos,
                                    message: "非法 Unicode 转义".to_string(),
                                })?;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                ModCapabilityPolicyCodecError::Syntax {
                                    offset: self.pos,
                                    message: "非法十六进制转义".to_string(),
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                ModCapabilityPolicyCodecError::Syntax {
                                    offset: self.pos,
                                    message: "无效 Unicode 码点".to_string(),
                                }
                            })?;
                            self.pos += 4;
                            out.push(ch);
                        }
                        _ => {
                            return Err(ModCapabilityPolicyCodecError::Syntax {
                                offset: self.pos,
                                message: format!("不支持的转义字符 '{}'", esc as char),
                            });
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        ModCapabilityPolicyCodecError::Syntax {
                            offset: start,
                            message: "非法 UTF-8 字符".to_string(),
                        }
                    })?;
                    let ch = remaining.chars().next().ok_or_else(|| {
                        ModCapabilityPolicyCodecError::Syntax {
                            offset: start,
                            message: "空字符读取失败".to_string(),
                        }
                    })?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err(ModCapabilityPolicyCodecError::Syntax {
            offset: self.pos,
            message: "字符串未闭合".to_string(),
        })
    }

    fn parse_array(&mut self) -> Result<WireValue, ModCapabilityPolicyCodecError> {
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
                    return Err(ModCapabilityPolicyCodecError::Syntax {
                        offset: self.pos,
                        message: "数组缺少 ',' 或 ']'".to_string(),
                    });
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<WireValue, ModCapabilityPolicyCodecError> {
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
                return Err(ModCapabilityPolicyCodecError::DuplicateField { field: key });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Object(map));
                }
                _ => {
                    return Err(ModCapabilityPolicyCodecError::Syntax {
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModCapabilityPolicyCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(ModCapabilityPolicyCodecError::Syntax {
                offset: self.pos,
                message: format!("RON 期望字符 '{}'", expected as char),
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, ModCapabilityPolicyCodecError> {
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
            return Err(ModCapabilityPolicyCodecError::Syntax {
                offset: start,
                message: "期望 RON 标识符".to_string(),
            });
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModCapabilityPolicyCodecError::Syntax {
                offset: start,
                message: "非 UTF-8 标识符".to_string(),
            }
        })?;
        Ok(s.to_string())
    }

    fn parse_string(&mut self) -> Result<String, ModCapabilityPolicyCodecError> {
        let mut jp = JsonParser {
            bytes: self.bytes,
            pos: self.pos,
        };
        let s = jp.parse_string()?;
        self.pos = jp.pos;
        Ok(s)
    }

    fn parse_value(&mut self) -> Result<WireValue, ModCapabilityPolicyCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(ModCapabilityPolicyCodecError::Syntax {
                offset: self.pos,
                message: "RON 意外结束".to_string(),
            });
        };
        match b {
            b'(' => self.parse_struct(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(WireValue::Str),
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
                    _ => Err(ModCapabilityPolicyCodecError::Syntax {
                        offset: self.pos,
                        message: format!("未知 RON 标识符：{ident}"),
                    }),
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<WireValue, ModCapabilityPolicyCodecError> {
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
                    return Err(ModCapabilityPolicyCodecError::Syntax {
                        offset: self.pos,
                        message: "RON 数组缺少 ',' 或 ']'".to_string(),
                    });
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<WireValue, ModCapabilityPolicyCodecError> {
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
                return Err(ModCapabilityPolicyCodecError::DuplicateField { field: key });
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
                    return Err(ModCapabilityPolicyCodecError::Syntax {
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
) -> Result<BTreeMap<String, WireValue>, ModCapabilityPolicyCodecError> {
    match val {
        WireValue::Object(map) => Ok(map),
        _ => Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望对象/结构体".to_string(),
        }),
    }
}

fn ensure_no_unknown_fields(
    map: &BTreeMap<String, WireValue>,
) -> Result<(), ModCapabilityPolicyCodecError> {
    if let Some(key) = map.keys().next() {
        return Err(ModCapabilityPolicyCodecError::UnknownField { field: key.clone() });
    }
    Ok(())
}

fn take_field(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<WireValue, ModCapabilityPolicyCodecError> {
    map.remove(field)
        .ok_or_else(|| ModCapabilityPolicyCodecError::MissingField {
            field: field.to_string(),
        })
}

fn take_str(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<String, ModCapabilityPolicyCodecError> {
    match take_field(map, field)? {
        WireValue::Str(s) => Ok(s),
        _ => Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串".to_string(),
        }),
    }
}

fn take_opt_str(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Option<String>, ModCapabilityPolicyCodecError> {
    match take_field(map, field)? {
        WireValue::Null => Ok(None),
        WireValue::Str(s) => Ok(Some(s)),
        _ => Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串或 null/None".to_string(),
        }),
    }
}

fn take_bool(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<bool, ModCapabilityPolicyCodecError> {
    match take_field(map, field)? {
        WireValue::Bool(b) => Ok(b),
        _ => Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望布尔值".to_string(),
        }),
    }
}

fn take_u32(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u32, ModCapabilityPolicyCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u32::try_from(v).map_err(|_| ModCapabilityPolicyCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u32 范围：{v}"),
            })
        }
        _ => Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u32 整数".to_string(),
        }),
    }
}

fn take_i32(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<i32, ModCapabilityPolicyCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            i32::try_from(v).map_err(|_| ModCapabilityPolicyCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 i32 范围：{v}"),
            })
        }
        _ => Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 i32 整数".to_string(),
        }),
    }
}

fn take_u64(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u64, ModCapabilityPolicyCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u64::try_from(v).map_err(|_| ModCapabilityPolicyCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u64 范围：{v}"),
            })
        }
        _ => Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u64 整数".to_string(),
        }),
    }
}

fn take_i64(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<i64, ModCapabilityPolicyCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            i64::try_from(v).map_err(|_| ModCapabilityPolicyCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 i64 范围：{v}"),
            })
        }
        _ => Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 i64 整数".to_string(),
        }),
    }
}

fn take_str_list(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Vec<String>, ModCapabilityPolicyCodecError> {
    let WireValue::Array(arr) = take_field(map, field)? else {
        return Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串数组".to_string(),
        });
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let WireValue::Str(s) = item else {
            return Err(ModCapabilityPolicyCodecError::InvalidValue {
                field: field.to_string(),
                message: "数组元素必须为字符串".to_string(),
            });
        };
        out.push(s);
    }
    Ok(out)
}

fn take_str_set(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<BTreeSet<String>, ModCapabilityPolicyCodecError> {
    Ok(take_str_list(map, field)?.into_iter().collect())
}

fn take_cap_set(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<BTreeSet<ModCapabilityHostKind>, ModCapabilityPolicyCodecError> {
    let list = take_str_list(map, field)?;
    let mut out = BTreeSet::new();
    for raw in list {
        let cap = ModCapabilityHostKind::from_str_strict(&raw).ok_or_else(|| {
            ModCapabilityPolicyCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("未知宿主能力：{raw}"),
            }
        })?;
        out.insert(cap);
    }
    Ok(out)
}

fn validate_blake3_hex(value: &str, field: &str) -> Result<(), ModCapabilityPolicyCodecError> {
    if hex_to_hash(value).is_none() || value.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: field.to_string(),
            message: format!("无效的 64 位小写 BLAKE3 十六进制摘要：{value}"),
        });
    }
    Ok(())
}

fn decode_budget(
    val: WireValue,
) -> Result<ModCapabilityScriptBudgetView, ModCapabilityPolicyCodecError> {
    let mut obj = expect_obj(val, "script_budget")?;
    let out = ModCapabilityScriptBudgetView {
        max_ops_per_tick: take_u64(&mut obj, "max_ops_per_tick")?,
        max_heap_bytes: take_u64(&mut obj, "max_heap_bytes")?,
        max_frame_budget_us: take_u64(&mut obj, "max_frame_budget_us")?,
        max_call_depth: take_u32(&mut obj, "max_call_depth")?,
    };
    ensure_no_unknown_fields(&obj)?;
    Ok(out)
}

fn decode_and_verify_view(
    val: WireValue,
) -> Result<ModCapabilityPolicyView, ModCapabilityPolicyCodecError> {
    let mut obj = expect_obj(val, "root")?;
    let schema_version = take_u32(&mut obj, "schema_version")?;
    if schema_version != MOD_CAPABILITY_POLICY_VIEW_SCHEMA_VERSION {
        return Err(ModCapabilityPolicyCodecError::UnsupportedSchemaVersion {
            found: schema_version,
            expected: MOD_CAPABILITY_POLICY_VIEW_SCHEMA_VERSION,
        });
    }
    let view_revision = take_u64(&mut obj, "view_revision")?;
    let filter = decode_filter(take_field(&mut obj, "filter")?)?;
    let sort_raw = take_str(&mut obj, "sort_order")?;
    let sort_order = ModCapabilityPolicySortOrder::from_str_strict(&sort_raw).ok_or_else(|| {
        ModCapabilityPolicyCodecError::InvalidValue {
            field: "sort_order".to_string(),
            message: format!("未知排序策略：{sort_raw}"),
        }
    })?;
    let selected_policy_id = take_opt_str(&mut obj, "selected_policy_id")?;
    let baseline_policy_id = take_opt_str(&mut obj, "baseline_policy_id")?;
    let summary = decode_summary(take_field(&mut obj, "summary")?)?;

    let WireValue::Array(raw_items) = take_field(&mut obj, "items")? else {
        return Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: "items".to_string(),
            message: "期望策略条目数组".to_string(),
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
    let policy_diff = match take_field(&mut obj, "policy_diff")? {
        WireValue::Null => None,
        other => Some(decode_and_verify_diff(other)?),
    };
    let review_state = decode_review_state(take_field(&mut obj, "review_state")?)?;
    let state_digest_blake3 = take_str(&mut obj, "state_digest_blake3")?;
    validate_blake3_hex(&state_digest_blake3, "state_digest_blake3")?;
    let view_digest_blake3 = take_str(&mut obj, "view_digest_blake3")?;
    validate_blake3_hex(&view_digest_blake3, "view_digest_blake3")?;
    ensure_no_unknown_fields(&obj)?;

    let view = ModCapabilityPolicyView {
        schema_version,
        view_revision,
        filter,
        sort_order,
        selected_policy_id,
        baseline_policy_id,
        summary,
        items,
        selected_detail,
        policy_diff,
        review_state,
        state_digest_blake3,
        view_digest_blake3: view_digest_blake3.clone(),
    };

    let expected_digest = compute_view_digest(&view);
    if expected_digest != view_digest_blake3 {
        return Err(ModCapabilityPolicyCodecError::DigestMismatch {
            field: "view_digest_blake3".to_string(),
            expected: expected_digest,
            found: view_digest_blake3,
        });
    }
    Ok(view)
}

fn decode_filter(
    val: WireValue,
) -> Result<ModCapabilityPolicyFilter, ModCapabilityPolicyCodecError> {
    let mut obj = expect_obj(val, "filter")?;
    let isolation_level = match take_opt_str(&mut obj, "isolation_level")? {
        Some(raw) => Some(
            ModCapabilityIsolationLevel::from_str_strict(&raw).ok_or_else(|| {
                ModCapabilityPolicyCodecError::InvalidValue {
                    field: "filter.isolation_level".to_string(),
                    message: format!("未知隔离级别：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let hot_reload_policy = match take_opt_str(&mut obj, "hot_reload_policy")? {
        Some(raw) => Some(
            ModCapabilityHotReloadPolicy::from_str_strict(&raw).ok_or_else(|| {
                ModCapabilityPolicyCodecError::InvalidValue {
                    field: "filter.hot_reload_policy".to_string(),
                    message: format!("未知热重载策略：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let violation_kind = match take_opt_str(&mut obj, "violation_kind")? {
        Some(raw) => Some(
            ModCapabilityViolationKind::from_str_strict(&raw).ok_or_else(|| {
                ModCapabilityPolicyCodecError::InvalidValue {
                    field: "filter.violation_kind".to_string(),
                    message: format!("未知违规类型：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let min_severity = match take_opt_str(&mut obj, "min_severity")? {
        Some(raw) => Some(
            ModCapabilityViolationSeverity::from_str_strict(&raw).ok_or_else(|| {
                ModCapabilityPolicyCodecError::InvalidValue {
                    field: "filter.min_severity".to_string(),
                    message: format!("未知严重级别：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let review_status =
        match take_opt_str(&mut obj, "review_status")? {
            Some(raw) => Some(ModCapabilityReviewStatus::from_str_strict(&raw).ok_or_else(
                || ModCapabilityPolicyCodecError::InvalidValue {
                    field: "filter.review_status".to_string(),
                    message: format!("未知审阅状态：{raw}"),
                },
            )?),
            None => None,
        };
    let unresolved_only = take_bool(&mut obj, "unresolved_only")?;
    let dangerous_only = take_bool(&mut obj, "dangerous_only")?;
    let keyword = take_str(&mut obj, "keyword")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(ModCapabilityPolicyFilter {
        isolation_level,
        hot_reload_policy,
        violation_kind,
        min_severity,
        review_status,
        unresolved_only,
        dangerous_only,
        keyword,
    })
}

fn decode_summary(
    val: WireValue,
) -> Result<ModCapabilityPolicySummary, ModCapabilityPolicyCodecError> {
    let mut obj = expect_obj(val, "summary")?;
    let verdict_raw = take_str(&mut obj, "overall_verdict")?;
    let overall_verdict =
        ModCapabilityReviewVerdict::from_str_strict(&verdict_raw).ok_or_else(|| {
            ModCapabilityPolicyCodecError::InvalidValue {
                field: "summary.overall_verdict".to_string(),
                message: format!("未知审阅裁决：{verdict_raw}"),
            }
        })?;
    let out = ModCapabilityPolicySummary {
        total_policies: take_u32(&mut obj, "total_policies")?,
        visible_policies: take_u32(&mut obj, "visible_policies")?,
        overall_verdict,
        verdict_approved_count: take_u32(&mut obj, "verdict_approved_count")?,
        verdict_warning_count: take_u32(&mut obj, "verdict_warning_count")?,
        verdict_needs_fix_count: take_u32(&mut obj, "verdict_needs_fix_count")?,
        verdict_blocked_count: take_u32(&mut obj, "verdict_blocked_count")?,
        dangerous_policy_count: take_u32(&mut obj, "dangerous_policy_count")?,
        unresolved_info_count: take_u32(&mut obj, "unresolved_info_count")?,
        unresolved_warning_count: take_u32(&mut obj, "unresolved_warning_count")?,
        unresolved_error_count: take_u32(&mut obj, "unresolved_error_count")?,
        unresolved_blocking_count: take_u32(&mut obj, "unresolved_blocking_count")?,
        pending_review_count: take_u32(&mut obj, "pending_review_count")?,
        approved_review_count: take_u32(&mut obj, "approved_review_count")?,
        deferred_review_count: take_u32(&mut obj, "deferred_review_count")?,
        rejected_review_count: take_u32(&mut obj, "rejected_review_count")?,
    };
    ensure_no_unknown_fields(&obj)?;
    Ok(out)
}

fn decode_and_verify_item(
    val: WireValue,
) -> Result<ModCapabilityPolicyItemView, ModCapabilityPolicyCodecError> {
    let mut obj = expect_obj(val, "item")?;
    let policy_id = take_str(&mut obj, "policy_id")?;
    let mod_id = take_str(&mut obj, "mod_id")?;
    let display_name = take_str(&mut obj, "display_name")?;
    let policy_version = take_u32(&mut obj, "policy_version")?;
    let iso_raw = take_str(&mut obj, "isolation_level")?;
    let isolation_level =
        ModCapabilityIsolationLevel::from_str_strict(&iso_raw).ok_or_else(|| {
            ModCapabilityPolicyCodecError::InvalidValue {
                field: "item.isolation_level".to_string(),
                message: format!("未知隔离级别：{iso_raw}"),
            }
        })?;
    let fs_read_scopes = take_str_set(&mut obj, "fs_read_scopes")?;
    let fs_write_scopes = take_str_set(&mut obj, "fs_write_scopes")?;
    let network_outbound_enabled = take_bool(&mut obj, "network_outbound_enabled")?;
    let network_domain_allowlist = take_str_set(&mut obj, "network_domain_allowlist")?;
    let script_budget = decode_budget(take_field(&mut obj, "script_budget")?)?;
    let localization_override_allowed = take_bool(&mut obj, "localization_override_allowed")?;
    let localization_namespaces = take_str_set(&mut obj, "localization_namespaces")?;
    let hr_raw = take_str(&mut obj, "hot_reload_policy")?;
    let hot_reload_policy =
        ModCapabilityHotReloadPolicy::from_str_strict(&hr_raw).ok_or_else(|| {
            ModCapabilityPolicyCodecError::InvalidValue {
                field: "item.hot_reload_policy".to_string(),
                message: format!("未知热重载策略：{hr_raw}"),
            }
        })?;
    let host_capabilities = take_cap_set(&mut obj, "host_capabilities")?;
    let approved_dangerous_capabilities =
        take_cap_set(&mut obj, "approved_dangerous_capabilities")?;
    let dangerous_capabilities = take_cap_set(&mut obj, "dangerous_capabilities")?;
    let tags = take_str_set(&mut obj, "tags")?;
    let notes = take_str(&mut obj, "notes")?;
    let status_raw = take_str(&mut obj, "review_status")?;
    let review_status =
        ModCapabilityReviewStatus::from_str_strict(&status_raw).ok_or_else(|| {
            ModCapabilityPolicyCodecError::InvalidValue {
                field: "item.review_status".to_string(),
                message: format!("未知审阅状态：{status_raw}"),
            }
        })?;

    let WireValue::Array(raw_violations) = take_field(&mut obj, "violations")? else {
        return Err(ModCapabilityPolicyCodecError::InvalidValue {
            field: "item.violations".to_string(),
            message: "期望违规数组".to_string(),
        });
    };
    let mut violations = Vec::with_capacity(raw_violations.len());
    for raw in raw_violations {
        violations.push(decode_violation(raw)?);
    }

    let unresolved_info_count = take_u32(&mut obj, "unresolved_info_count")?;
    let unresolved_warning_count = take_u32(&mut obj, "unresolved_warning_count")?;
    let unresolved_error_count = take_u32(&mut obj, "unresolved_error_count")?;
    let unresolved_blocking_count = take_u32(&mut obj, "unresolved_blocking_count")?;
    let resolved_violation_count = take_u32(&mut obj, "resolved_violation_count")?;
    let highest_unresolved_severity = match take_opt_str(&mut obj, "highest_unresolved_severity")? {
        Some(raw) => Some(
            ModCapabilityViolationSeverity::from_str_strict(&raw).ok_or_else(|| {
                ModCapabilityPolicyCodecError::InvalidValue {
                    field: "item.highest_unresolved_severity".to_string(),
                    message: format!("未知严重级别：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let verdict_raw = take_str(&mut obj, "verdict")?;
    let verdict = ModCapabilityReviewVerdict::from_str_strict(&verdict_raw).ok_or_else(|| {
        ModCapabilityPolicyCodecError::InvalidValue {
            field: "item.verdict".to_string(),
            message: format!("未知审阅裁决：{verdict_raw}"),
        }
    })?;
    let approve_allowed = take_bool(&mut obj, "approve_allowed")?;
    let approve_block_reasons = take_str_list(&mut obj, "approve_block_reasons")?;
    let item_digest_blake3 = take_str(&mut obj, "item_digest_blake3")?;
    validate_blake3_hex(&item_digest_blake3, "item_digest_blake3")?;
    ensure_no_unknown_fields(&obj)?;

    let item = ModCapabilityPolicyItemView {
        policy_id,
        mod_id,
        display_name,
        policy_version,
        isolation_level,
        fs_read_scopes,
        fs_write_scopes,
        network_outbound_enabled,
        network_domain_allowlist,
        script_budget,
        localization_override_allowed,
        localization_namespaces,
        hot_reload_policy,
        host_capabilities,
        approved_dangerous_capabilities,
        dangerous_capabilities,
        tags,
        notes,
        review_status,
        violations,
        unresolved_info_count,
        unresolved_warning_count,
        unresolved_error_count,
        unresolved_blocking_count,
        resolved_violation_count,
        highest_unresolved_severity,
        verdict,
        approve_allowed,
        approve_block_reasons,
        item_digest_blake3: item_digest_blake3.clone(),
    };

    let expected_digest = compute_item_digest(&item);
    if expected_digest != item_digest_blake3 {
        return Err(ModCapabilityPolicyCodecError::DigestMismatch {
            field: "item_digest_blake3".to_string(),
            expected: expected_digest,
            found: item_digest_blake3,
        });
    }
    Ok(item)
}

fn decode_violation(
    val: WireValue,
) -> Result<ModCapabilityViolationView, ModCapabilityPolicyCodecError> {
    let mut obj = expect_obj(val, "violation")?;
    let violation_id = take_str(&mut obj, "violation_id")?;
    let kind_raw = take_str(&mut obj, "kind")?;
    let kind = ModCapabilityViolationKind::from_str_strict(&kind_raw).ok_or_else(|| {
        ModCapabilityPolicyCodecError::InvalidValue {
            field: "violation.kind".to_string(),
            message: format!("未知违规类型：{kind_raw}"),
        }
    })?;
    let sev_raw = take_str(&mut obj, "severity")?;
    let severity = ModCapabilityViolationSeverity::from_str_strict(&sev_raw).ok_or_else(|| {
        ModCapabilityPolicyCodecError::InvalidValue {
            field: "violation.severity".to_string(),
            message: format!("未知严重级别：{sev_raw}"),
        }
    })?;
    let rule_code = take_str(&mut obj, "rule_code")?;
    let field = take_str(&mut obj, "field")?;
    let offending_value = take_str(&mut obj, "offending_value")?;
    let detail = take_str(&mut obj, "detail")?;
    let resolved = take_bool(&mut obj, "resolved")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(ModCapabilityViolationView {
        violation_id,
        kind,
        severity,
        rule_code,
        field,
        offending_value,
        detail,
        resolved,
    })
}

fn decode_and_verify_diff(
    val: WireValue,
) -> Result<ModCapabilityPolicyDiffView, ModCapabilityPolicyCodecError> {
    let mut obj = expect_obj(val, "policy_diff")?;
    let diff_digest_blake3 = take_str(&mut obj, "diff_digest_blake3")?;
    validate_blake3_hex(&diff_digest_blake3, "diff_digest_blake3")?;
    let diff = ModCapabilityPolicyDiffView {
        baseline_policy_id: take_str(&mut obj, "baseline_policy_id")?,
        target_policy_id: take_str(&mut obj, "target_policy_id")?,
        mod_id_changed: take_bool(&mut obj, "mod_id_changed")?,
        isolation_level_changed: take_bool(&mut obj, "isolation_level_changed")?,
        hot_reload_policy_changed: take_bool(&mut obj, "hot_reload_policy_changed")?,
        network_outbound_changed: take_bool(&mut obj, "network_outbound_changed")?,
        localization_override_changed: take_bool(&mut obj, "localization_override_changed")?,
        verdict_changed: take_bool(&mut obj, "verdict_changed")?,
        script_ops_delta: take_i64(&mut obj, "script_ops_delta")?,
        script_heap_bytes_delta: take_i64(&mut obj, "script_heap_bytes_delta")?,
        script_frame_budget_us_delta: take_i64(&mut obj, "script_frame_budget_us_delta")?,
        script_call_depth_delta: take_i32(&mut obj, "script_call_depth_delta")?,
        unresolved_blocking_delta: take_i32(&mut obj, "unresolved_blocking_delta")?,
        unresolved_error_delta: take_i32(&mut obj, "unresolved_error_delta")?,
        unresolved_warning_delta: take_i32(&mut obj, "unresolved_warning_delta")?,
        added_fs_read_scopes: take_str_list(&mut obj, "added_fs_read_scopes")?,
        removed_fs_read_scopes: take_str_list(&mut obj, "removed_fs_read_scopes")?,
        added_fs_write_scopes: take_str_list(&mut obj, "added_fs_write_scopes")?,
        removed_fs_write_scopes: take_str_list(&mut obj, "removed_fs_write_scopes")?,
        added_network_domains: take_str_list(&mut obj, "added_network_domains")?,
        removed_network_domains: take_str_list(&mut obj, "removed_network_domains")?,
        added_localization_namespaces: take_str_list(&mut obj, "added_localization_namespaces")?,
        removed_localization_namespaces: take_str_list(
            &mut obj,
            "removed_localization_namespaces",
        )?,
        added_host_capabilities: take_str_list(&mut obj, "added_host_capabilities")?,
        removed_host_capabilities: take_str_list(&mut obj, "removed_host_capabilities")?,
        added_violation_ids: take_str_list(&mut obj, "added_violation_ids")?,
        removed_violation_ids: take_str_list(&mut obj, "removed_violation_ids")?,
        diff_digest_blake3: diff_digest_blake3.clone(),
    };
    ensure_no_unknown_fields(&obj)?;

    let expected_digest = compute_policy_diff_digest(&diff);
    if expected_digest != diff_digest_blake3 {
        return Err(ModCapabilityPolicyCodecError::DigestMismatch {
            field: "diff_digest_blake3".to_string(),
            expected: expected_digest,
            found: diff_digest_blake3,
        });
    }
    Ok(diff)
}

fn decode_review_state(
    val: WireValue,
) -> Result<ModCapabilityReviewStateView, ModCapabilityPolicyCodecError> {
    let mut obj = expect_obj(val, "review_state")?;
    let phase_raw = take_str(&mut obj, "phase")?;
    let phase = ModCapabilityReviewPhase::from_str_strict(&phase_raw).ok_or_else(|| {
        ModCapabilityPolicyCodecError::InvalidValue {
            field: "review_state.phase".to_string(),
            message: format!("未知审阅阶段：{phase_raw}"),
        }
    })?;
    let target_policy_id = take_opt_str(&mut obj, "target_policy_id")?;
    let target_disposition = match take_opt_str(&mut obj, "target_disposition")? {
        Some(raw) => Some(
            ModCapabilityDispositionTarget::from_str_strict(&raw).ok_or_else(|| {
                ModCapabilityPolicyCodecError::InvalidValue {
                    field: "review_state.target_disposition".to_string(),
                    message: format!("未知处置目标：{raw}"),
                }
            })?,
        ),
        None => None,
    };
    let confirmation_token = take_opt_str(&mut obj, "confirmation_token")?;
    let reason = take_opt_str(&mut obj, "reason")?;
    let approve_blocked = take_bool(&mut obj, "approve_blocked")?;
    let block_reasons = take_str_list(&mut obj, "block_reasons")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(ModCapabilityReviewStateView {
        phase,
        target_policy_id,
        target_disposition,
        confirmation_token,
        reason,
        approve_blocked,
        block_reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_clean_policy() -> ModCapabilityPolicyEntryInput {
        ModCapabilityPolicyEntryInput {
            policy_id: "policy.alpha.v1".to_string(),
            mod_id: "mod.alpha".to_string(),
            display_name: "Alpha Pack".to_string(),
            policy_version: 1,
            isolation_level: ModCapabilityIsolationLevel::StandardSandbox,
            fs_read_scopes: BTreeSet::from(["mods/alpha/assets".to_string()]),
            fs_write_scopes: BTreeSet::from(["saves/alpha".to_string()]),
            network_outbound_enabled: false,
            network_domain_allowlist: BTreeSet::new(),
            script_budget: ModCapabilityScriptBudgetView::default(),
            localization_override_allowed: true,
            localization_namespaces: BTreeSet::from(["mod.alpha".to_string()]),
            hot_reload_policy: ModCapabilityHotReloadPolicy::AssetsOnly,
            host_capabilities: BTreeSet::from([
                ModCapabilityHostKind::ReadVfsAssets,
                ModCapabilityHostKind::PersistModSaveData,
            ]),
            approved_dangerous_capabilities: BTreeSet::new(),
            tags: BTreeSet::from(["sandbox".to_string()]),
            notes: "clean baseline policy".to_string(),
            initial_review_status: ModCapabilityReviewStatus::Pending,
            extra_violations: Vec::new(),
        }
    }

    #[test]
    fn clean_policy_projects_approved_and_roundtrips_json_and_ron() {
        let vm = ModCapabilityPolicyViewModel::new(vec![sample_clean_policy()]);
        let snap = vm.snapshot();
        assert_eq!(
            snap.summary.overall_verdict,
            ModCapabilityReviewVerdict::Approved
        );
        assert!(snap.items[0].approve_allowed);

        let json = format_mod_capability_policy_view_json(&snap);
        let ron = format_mod_capability_policy_view_ron(&snap);
        assert!(json.ends_with('\n'));
        assert!(ron.ends_with('\n'));
        assert_eq!(
            parse_mod_capability_policy_view_json_strict(&json).expect("json roundtrip"),
            snap
        );
        assert_eq!(
            parse_mod_capability_policy_view_ron_strict(&ron).expect("ron roundtrip"),
            snap
        );
    }
}

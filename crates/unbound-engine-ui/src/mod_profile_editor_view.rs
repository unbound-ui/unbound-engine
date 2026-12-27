//! 确定性 UI 层 Mod 配置档切换、加载顺序编排与锁文件差异视图模型。
//!
//! 面向 Spec #293（Mod 生态与交互管理）的非渲染视图状态层，提供纯整数、跨平台确定性的
//! 配置档摘要投影、有序 Mod 列表编排、锁文件差异/篡改诊断、受控交互意图输出与规范化 RON/JSON 导出：
//! - 配置档列表与加载顺序编排投影（[`ModProfileEditorView`]）：展示多配置档摘要（激活状态、启用
//!   Mod 数量、锁文件完整性健康度、漂移计数）、当前选中配置档的确定性有序 Mod 条目（含版本、启用开关、
//!   依赖/冲突/锁文件徽章与加载序索引）以及锁文件差异项（缺漏、未登记、版本漂移、摘要篡改、顺序漂移）；
//! - 受控交互意图输出（[`ModProfileEditorAction`] / [`ModProfileEditorIntent`]）：支持选择/切换配置档、
//!   启停单个 Mod、上移/下移/按索引重排加载顺序（严格拦截越界与非法索引）、按严重度/差异类型/关键词过滤、
//!   重置未应用修改以及发出应用修改或触发锁文件重算意图；所有操作均保持确定性纯值或内存状态迁移，绝不直接写盘；
//! - 域隔离 BLAKE3 指纹与规范化 LF RON / JSON 导出（含 `*_into(&mut String)` 复用缓冲版本）及严格往返解析校验
//!   （等价于 `#[serde(deny_unknown_fields)]`，拒绝未知字段、重复字段、缺失字段、版本不匹配与指纹篡改）。

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

/// Mod 配置档编辑器视图快照的模式版本号。
pub const MOD_PROFILE_EDITOR_VIEW_SCHEMA_VERSION: u32 = 1;

/// [`ModProfileEditorViewModel`] 内部状态哈希的 BLAKE3 域隔离前缀。
pub const MOD_PROFILE_EDITOR_STATE_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.mod-profile-editor-state.v1";

/// [`ModProfileEditorView`] 视图快照指纹的 BLAKE3 域隔离前缀。
pub const MOD_PROFILE_EDITOR_VIEW_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.mod-profile-editor-view.v1";

/// [`ModProfileSummaryView`] 单配置档指纹的 BLAKE3 域隔离前缀。
pub const MOD_PROFILE_EDITOR_PROFILE_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.mod-profile-editor-profile.v1";

/// 锁文件差异与条目标记的严重级别（按 `Info < Warning < Error` 递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModProfileDiffSeverity {
    /// 提示级信息。
    Info,
    /// 告警级漂移（如顺序漂移、版本漂移或未登记 Mod）。
    Warning,
    /// 阻断级错误（如摘要篡改、锁文件缺漏、依赖缺失或不兼容冲突）。
    Error,
}

impl ModProfileDiffSeverity {
    /// 按规范顺序排列的全部严重级别。
    pub const ALL: [Self; 3] = [Self::Info, Self::Warning, Self::Error];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    /// 严格从规范小写标识符解析严重级别。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希与确定性排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }
}

/// 单个配置档的锁文件完整性健康度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum LockfileHealth {
    /// 锁文件存在且与当前配置档完全一致，无任何漂移或篡改。
    #[default]
    Clean,
    /// 锁文件存在，存在未登记 Mod、版本漂移或加载顺序漂移等告警级差异。
    DriftWarning,
    /// 锁文件存在，检测到内容摘要篡改或锁文件记录缺漏等错误级差异。
    IntegrityError,
    /// 当前配置档尚未生成锁文件基线。
    MissingLockfile,
}

impl LockfileHealth {
    /// 按规范顺序排列的全部健康度状态。
    pub const ALL: [Self; 4] = [
        Self::Clean,
        Self::DriftWarning,
        Self::IntegrityError,
        Self::MissingLockfile,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::DriftWarning => "drift_warning",
            Self::IntegrityError => "integrity_error",
            Self::MissingLockfile => "missing_lockfile",
        }
    }

    /// 严格从规范小写蛇形标识符解析锁文件健康度。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "clean" => Some(Self::Clean),
            "drift_warning" => Some(Self::DriftWarning),
            "integrity_error" => Some(Self::IntegrityError),
            "missing_lockfile" => Some(Self::MissingLockfile),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Clean => 1,
            Self::DriftWarning => 2,
            Self::IntegrityError => 3,
            Self::MissingLockfile => 4,
        }
    }
}

/// 锁文件相对当前配置档的差异类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LockfileDiffKind {
    /// 锁文件记录了该 Mod，但当前配置档中缺失或已禁用。
    MissingInCurrent,
    /// 当前配置档启用了该 Mod，但锁文件中未登记。
    UnregisteredInLockfile,
    /// 当前配置档与锁文件记录的版本号不一致。
    VersionMismatch,
    /// 当前配置档与锁文件记录的内容摘要不一致（疑似篡改）。
    DigestTampered,
    /// 当前配置档与锁文件记录的加载顺序索引不一致。
    LoadOrderDrift,
}

impl LockfileDiffKind {
    /// 按规范顺序排列的全部锁文件差异类型。
    pub const ALL: [Self; 5] = [
        Self::MissingInCurrent,
        Self::UnregisteredInLockfile,
        Self::VersionMismatch,
        Self::DigestTampered,
        Self::LoadOrderDrift,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingInCurrent => "missing_in_current",
            Self::UnregisteredInLockfile => "unregistered_in_lockfile",
            Self::VersionMismatch => "version_mismatch",
            Self::DigestTampered => "digest_tampered",
            Self::LoadOrderDrift => "load_order_drift",
        }
    }

    /// 严格从规范小写蛇形标识符解析锁文件差异类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "missing_in_current" => Some(Self::MissingInCurrent),
            "unregistered_in_lockfile" => Some(Self::UnregisteredInLockfile),
            "version_mismatch" => Some(Self::VersionMismatch),
            "digest_tampered" => Some(Self::DigestTampered),
            "load_order_drift" => Some(Self::LoadOrderDrift),
            _ => None,
        }
    }

    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingInCurrent => "E_UI_MOD_LOCK_MISSING_IN_CURRENT",
            Self::UnregisteredInLockfile => "W_UI_MOD_LOCK_UNREGISTERED",
            Self::VersionMismatch => "W_UI_MOD_LOCK_VERSION_MISMATCH",
            Self::DigestTampered => "E_UI_MOD_LOCK_DIGEST_TAMPERED",
            Self::LoadOrderDrift => "W_UI_MOD_LOCK_ORDER_DRIFT",
        }
    }

    /// 返回该差异类型对应的默认严重级别。
    #[must_use]
    pub const fn default_severity(self) -> ModProfileDiffSeverity {
        match self {
            Self::MissingInCurrent | Self::DigestTampered => ModProfileDiffSeverity::Error,
            Self::UnregisteredInLockfile | Self::VersionMismatch | Self::LoadOrderDrift => {
                ModProfileDiffSeverity::Warning
            }
        }
    }

    /// 返回用于 BLAKE3 哈希与规范排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::MissingInCurrent => 1,
            Self::UnregisteredInLockfile => 2,
            Self::VersionMismatch => 3,
            Self::DigestTampered => 4,
            Self::LoadOrderDrift => 5,
        }
    }
}

/// 单个 Mod 条目上的依赖、冲突或锁文件状态徽章类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModProfileEntryBadgeKind {
    /// 声明的必选依赖未安装于当前配置档。
    MissingDependency,
    /// 声明的必选依赖已存在但处于禁用状态。
    DisabledDependency,
    /// 声明的必选依赖已启用但加载顺序位于当前 Mod 之后。
    DependencyOrderViolation,
    /// 与另一个已启用 Mod 声明不兼容。
    IncompatibleMod,
    /// 与锁文件存在版本、未登记或加载顺序漂移。
    LockfileDrift,
    /// 与锁文件存在内容摘要篡改。
    LockfileTampered,
}

impl ModProfileEntryBadgeKind {
    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingDependency => "missing_dependency",
            Self::DisabledDependency => "disabled_dependency",
            Self::DependencyOrderViolation => "dependency_order_violation",
            Self::IncompatibleMod => "incompatible_mod",
            Self::LockfileDrift => "lockfile_drift",
            Self::LockfileTampered => "lockfile_tampered",
        }
    }

    /// 严格从规范小写蛇形标识符解析徽章类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "missing_dependency" => Some(Self::MissingDependency),
            "disabled_dependency" => Some(Self::DisabledDependency),
            "dependency_order_violation" => Some(Self::DependencyOrderViolation),
            "incompatible_mod" => Some(Self::IncompatibleMod),
            "lockfile_drift" => Some(Self::LockfileDrift),
            "lockfile_tampered" => Some(Self::LockfileTampered),
            _ => None,
        }
    }

    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingDependency => "E_UI_PROFILE_MISSING_DEPENDENCY",
            Self::DisabledDependency => "E_UI_PROFILE_DISABLED_DEPENDENCY",
            Self::DependencyOrderViolation => "W_UI_PROFILE_DEPENDENCY_ORDER",
            Self::IncompatibleMod => "E_UI_PROFILE_INCOMPATIBLE_MOD",
            Self::LockfileDrift => "W_UI_PROFILE_LOCKFILE_DRIFT",
            Self::LockfileTampered => "E_UI_PROFILE_LOCKFILE_TAMPERED",
        }
    }

    /// 返回该徽章类型对应的严重级别。
    #[must_use]
    pub const fn severity(self) -> ModProfileDiffSeverity {
        match self {
            Self::MissingDependency
            | Self::DisabledDependency
            | Self::IncompatibleMod
            | Self::LockfileTampered => ModProfileDiffSeverity::Error,
            Self::DependencyOrderViolation | Self::LockfileDrift => ModProfileDiffSeverity::Warning,
        }
    }

    /// 返回用于 BLAKE3 哈希与规范排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::MissingDependency => 1,
            Self::DisabledDependency => 2,
            Self::DependencyOrderViolation => 3,
            Self::IncompatibleMod => 4,
            Self::LockfileDrift => 5,
            Self::LockfileTampered => 6,
        }
    }
}

/// 锁文件中单条已锁定 Mod 的基线输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileEntryInput {
    /// Mod 全局唯一标识符。
    pub mod_id: String,
    /// 锁定的语义化版本号。
    pub locked_version: String,
    /// 锁定的内容摘要（小写十六进制字符串）。
    pub locked_digest_hex: String,
    /// 锁定的加载顺序索引（从 0 开始）。
    pub locked_load_index: u32,
}

impl ModLockfileEntryInput {
    /// 创建单条锁文件基线输入。
    #[must_use]
    pub fn new(
        mod_id: impl Into<String>,
        locked_version: impl Into<String>,
        locked_digest_hex: impl Into<String>,
        locked_load_index: u32,
    ) -> Self {
        Self {
            mod_id: mod_id.into(),
            locked_version: locked_version.into(),
            locked_digest_hex: locked_digest_hex.into(),
            locked_load_index,
        }
    }
}

/// 配置档中单个 Mod 条目的输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileModInput {
    /// Mod 全局唯一标识符。
    pub mod_id: String,
    /// 面向 UI 展示的 Mod 名称。
    pub display_name: String,
    /// 当前安装版本号。
    pub version: String,
    /// 当前内容摘要（小写十六进制字符串）。
    pub content_digest_hex: String,
    /// 初始启用状态。
    pub enabled: bool,
    /// 初始加载顺序提示值（越小越靠前，同值按 `mod_id` 字典序规范化）。
    pub load_order: u32,
    /// 声明的必选依赖 `mod_id` 集合。
    pub dependencies: BTreeSet<String>,
    /// 声明的不兼容 `mod_id` 集合。
    pub incompatibilities: BTreeSet<String>,
    /// 检索与分类标签集合。
    pub tags: BTreeSet<String>,
}

impl ModProfileModInput {
    /// 创建配置档 Mod 输入（默认启用、`load_order = 0`）。
    #[must_use]
    pub fn new(
        mod_id: impl Into<String>,
        display_name: impl Into<String>,
        version: impl Into<String>,
        content_digest_hex: impl Into<String>,
    ) -> Self {
        Self {
            mod_id: mod_id.into(),
            display_name: display_name.into(),
            version: version.into(),
            content_digest_hex: content_digest_hex.into(),
            enabled: true,
            load_order: 0,
            dependencies: BTreeSet::new(),
            incompatibilities: BTreeSet::new(),
            tags: BTreeSet::new(),
        }
    }

    /// 设置初始启用状态。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// 设置初始加载顺序提示值。
    #[must_use]
    pub const fn with_load_order(mut self, load_order: u32) -> Self {
        self.load_order = load_order;
        self
    }

    /// 添加单个必选依赖。
    #[must_use]
    pub fn with_dependency(mut self, dep_id: impl Into<String>) -> Self {
        self.dependencies.insert(dep_id.into());
        self
    }

    /// 添加单个不兼容 Mod 声明。
    #[must_use]
    pub fn with_incompatibility(mut self, mod_id: impl Into<String>) -> Self {
        self.incompatibilities.insert(mod_id.into());
        self
    }

    /// 添加单个检索标签。
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }
}

/// 单个 Mod 配置档的初始输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileInput {
    /// 配置档唯一标识符。
    pub profile_id: String,
    /// 配置档展示名称。
    pub display_name: String,
    /// 是否为当前激活配置档。
    pub active: bool,
    /// 配置档已提交修订号。
    pub revision: u64,
    /// 配置档包含的 Mod 条目列表（构建时自动按 `(load_order, mod_id)` 规范化）。
    pub mods: Vec<ModProfileModInput>,
    /// 可选的锁文件条目列表（`None` 表示尚未生成锁文件）。
    pub lockfile_entries: Option<Vec<ModLockfileEntryInput>>,
}

impl ModProfileInput {
    /// 创建配置档输入描述。
    #[must_use]
    pub fn new(profile_id: impl Into<String>, display_name: impl Into<String>) -> Self {
        Self {
            profile_id: profile_id.into(),
            display_name: display_name.into(),
            active: false,
            revision: 1,
            mods: Vec::new(),
            lockfile_entries: None,
        }
    }

    /// 设置是否为激活配置档。
    #[must_use]
    pub const fn with_active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }

    /// 设置已提交修订号。
    #[must_use]
    pub const fn with_revision(mut self, revision: u64) -> Self {
        self.revision = revision;
        self
    }

    /// 追加单个 Mod 条目。
    #[must_use]
    pub fn with_mod(mut self, entry: ModProfileModInput) -> Self {
        self.mods.push(entry);
        self
    }

    /// 设置全部 Mod 条目。
    #[must_use]
    pub fn with_mods(mut self, mods: Vec<ModProfileModInput>) -> Self {
        self.mods = mods;
        self
    }

    /// 设置锁文件基线条目列表。
    #[must_use]
    pub fn with_lockfile_entries(mut self, entries: Vec<ModLockfileEntryInput>) -> Self {
        self.lockfile_entries = Some(entries);
        self
    }
}

/// 配置档列表中的单条配置档摘要投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileSummaryView {
    /// 配置档唯一标识符。
    pub profile_id: String,
    /// 配置档展示名称。
    pub display_name: String,
    /// 是否为当前激活配置档。
    pub is_active: bool,
    /// 是否为当前选中编辑的配置档。
    pub is_selected: bool,
    /// 已提交修订号。
    pub revision: u64,
    /// 配置档内的 Mod 总数。
    pub total_mod_count: u32,
    /// 已启用 Mod 数量。
    pub enabled_mod_count: u32,
    /// 已禁用 Mod 数量。
    pub disabled_mod_count: u32,
    /// 锁文件完整性健康度。
    pub lockfile_health: LockfileHealth,
    /// 锁文件差异总数（漂移与篡改合计）。
    pub drift_count: u32,
    /// 错误级锁文件差异数。
    pub error_diff_count: u32,
    /// 告警级锁文件差异数。
    pub warning_diff_count: u32,
    /// 相对初始基线是否存在未应用修改。
    pub has_unapplied_changes: bool,
    /// 该配置档当前状态的域隔离 BLAKE3 指纹。
    pub profile_digest_blake3: [u8; 32],
}

impl ModProfileSummaryView {
    /// 返回配置档指纹的 64 位小写十六进制字符串。
    #[must_use]
    pub fn profile_digest_hex(&self) -> String {
        hash_to_hex(&self.profile_digest_blake3)
    }
}

/// 单个 Mod 条目的依赖/冲突/锁文件徽章投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileEntryBadge {
    /// 徽章类型。
    pub kind: ModProfileEntryBadgeKind,
    /// 徽章严重级别。
    pub severity: ModProfileDiffSeverity,
    /// 机器可读诊断码。
    pub code: String,
    /// 关联的对端或依赖 Mod ID（如适用）。
    pub related_mod_id: Option<String>,
}

/// 当前选中配置档中的单个有序 Mod 条目投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileEntryView {
    /// Mod 全局唯一标识符。
    pub mod_id: String,
    /// 展示名称。
    pub display_name: String,
    /// 当前版本号。
    pub version: String,
    /// 当前内容摘要十六进制字符串。
    pub content_digest_hex: String,
    /// 当前启用开关。
    pub enabled: bool,
    /// 当前确定性加载顺序索引（从 0 开始）。
    pub load_index: u32,
    /// 相对配置档基线是否发生启用态或加载顺序修改。
    pub is_dirty: bool,
    /// 声明的必选依赖集合。
    pub dependencies: BTreeSet<String>,
    /// 声明的不兼容集合。
    pub incompatibilities: BTreeSet<String>,
    /// 检索标签集合。
    pub tags: BTreeSet<String>,
    /// 规范有序的依赖/冲突/锁文件徽章列表。
    pub badges: Vec<ModProfileEntryBadge>,
    /// 该条目上的最高严重级别（无徽章时为 `None`）。
    pub max_severity: Option<ModProfileDiffSeverity>,
}

/// 单条锁文件差异诊断项投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockfileDiffItemView {
    /// 涉及的 Mod 全局唯一标识符。
    pub mod_id: String,
    /// 差异类型。
    pub kind: LockfileDiffKind,
    /// 差异严重级别。
    pub severity: ModProfileDiffSeverity,
    /// 机器可读诊断码。
    pub diagnostic_code: String,
    /// 锁文件记录的版本号（若适用）。
    pub locked_version: Option<String>,
    /// 当前配置档中的版本号（若适用）。
    pub current_version: Option<String>,
    /// 锁文件记录的内容摘要（若适用）。
    pub locked_digest_hex: Option<String>,
    /// 当前配置档中的内容摘要（若适用）。
    pub current_digest_hex: Option<String>,
    /// 锁文件记录的加载顺序索引（若适用）。
    pub locked_load_index: Option<u32>,
    /// 当前配置档中的加载顺序索引（若适用）。
    pub current_load_index: Option<u32>,
}

/// 配置档编辑器的确定性过滤条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModProfileEditorFilter {
    /// 最低严重级别过滤（`None` 表示不限；同时作用于 Mod 条目徽章与锁文件差异项）。
    pub min_severity: Option<ModProfileDiffSeverity>,
    /// 按锁文件差异类型过滤差异项（`None` 表示不限）。
    pub diff_kind: Option<LockfileDiffKind>,
    /// 仅显示已启用的 Mod 条目。
    pub enabled_only: bool,
    /// 仅显示存在未应用修改的 Mod 条目。
    pub dirty_only: bool,
    /// 关键词过滤（ASCII 大小写不敏感匹配 `mod_id`、`display_name`、`version`、`tags` 与诊断码）。
    pub keyword: String,
}

impl ModProfileEditorFilter {
    /// 创建默认过滤器（不过滤任何条目）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置最低严重级别过滤。
    #[must_use]
    pub const fn with_min_severity(mut self, severity: ModProfileDiffSeverity) -> Self {
        self.min_severity = Some(severity);
        self
    }

    /// 设置锁文件差异类型过滤。
    #[must_use]
    pub const fn with_diff_kind(mut self, diff_kind: LockfileDiffKind) -> Self {
        self.diff_kind = Some(diff_kind);
        self
    }

    /// 设置仅显示已启用 Mod。
    #[must_use]
    pub const fn with_enabled_only(mut self, enabled_only: bool) -> Self {
        self.enabled_only = enabled_only;
        self
    }

    /// 设置仅显示存在未应用修改的 Mod。
    #[must_use]
    pub const fn with_dirty_only(mut self, dirty_only: bool) -> Self {
        self.dirty_only = dirty_only;
        self
    }

    /// 设置关键词过滤条件。
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.keyword = keyword.into();
        self
    }
}

/// Mod 配置档切换、加载顺序编排与锁文件差异的不可变确定性视图投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileEditorView {
    /// 视图导出模式版本号。
    pub schema_version: u32,
    /// 视图修订号（每次状态迁移单调递增）。
    pub view_revision: u64,
    /// 当前激活的配置档 ID（如有）。
    pub active_profile_id: Option<String>,
    /// 当前选中编辑的配置档 ID（如有）。
    pub selected_profile_id: Option<String>,
    /// 生成本视图时激活的过滤条件。
    pub filter: ModProfileEditorFilter,
    /// 按 `profile_id` 规范有序的全部配置档摘要列表。
    pub profiles: Vec<ModProfileSummaryView>,
    /// 当前选中配置档经过滤后的确定性有序 Mod 条目列表。
    pub selected_mods: Vec<ModProfileEntryView>,
    /// 当前选中配置档的 Mod 总数（过滤前）。
    pub selected_total_mod_count: u32,
    /// 当前选中配置档的可见 Mod 数（过滤后）。
    pub selected_visible_mod_count: u32,
    /// 当前选中配置档经过滤后的锁文件差异项列表。
    pub lockfile_diffs: Vec<LockfileDiffItemView>,
    /// 当前选中配置档的锁文件差异总数（过滤前）。
    pub total_lockfile_diff_count: u32,
    /// 当前选中配置档的可见锁文件差异数（过滤后）。
    pub visible_lockfile_diff_count: u32,
    /// 当前选中配置档的锁文件完整性健康度。
    pub selected_lockfile_health: LockfileHealth,
    /// 当前选中配置档是否存在未应用修改。
    pub selected_has_unapplied_changes: bool,
    /// 视图级域隔离 BLAKE3 指纹。
    pub digest_blake3: [u8; 32],
}

impl ModProfileEditorView {
    /// 返回视图指纹的 64 位小写十六进制字符串。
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
        format_mod_profile_editor_view_json(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行规范 JSON。
    pub fn to_json_into(&self, out: &mut String) {
        format_mod_profile_editor_view_json_into(self, out);
    }

    /// 导出确定性 LF 换行规范 RON 字符串。
    #[must_use]
    pub fn to_ron(&self) -> String {
        format_mod_profile_editor_view_ron(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行规范 RON。
    pub fn to_ron_into(&self, out: &mut String) {
        format_mod_profile_editor_view_ron_into(self, out);
    }
}

/// 面向 UI 与编辑器的受控交互动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModProfileEditorAction {
    /// 切换当前选中的配置档进行查看与编辑。
    SelectProfile {
        /// 目标配置档 ID。
        profile_id: String,
    },
    /// 请求激活指定配置档（同时选中并输出受控激活意图，绝不直接写盘）。
    ActivateProfile {
        /// 目标配置档 ID。
        profile_id: String,
    },
    /// 显式设置当前选中配置档中指定 Mod 的启用状态。
    SetModEnabled {
        /// 目标 Mod ID。
        mod_id: String,
        /// 目标启用状态。
        enabled: bool,
    },
    /// 切换当前选中配置档中指定 Mod 的启用状态。
    ToggleModEnabled {
        /// 目标 Mod ID。
        mod_id: String,
    },
    /// 将指定 Mod 在加载顺序中上移一位（已在索引 0 时返回越界拦截错误）。
    MoveModUp {
        /// 目标 Mod ID。
        mod_id: String,
    },
    /// 将指定 Mod 在加载顺序中下移一位（已在末尾时返回越界拦截错误）。
    MoveModDown {
        /// 目标 Mod ID。
        mod_id: String,
    },
    /// 将指定 Mod 移动至目标加载顺序索引（越界时拦截报错）。
    ReorderMod {
        /// 目标 Mod ID。
        mod_id: String,
        /// 目标索引（`0..len`）。
        target_index: usize,
    },
    /// 按源索引与目标索引重排加载顺序（任意索引越界时拦截报错）。
    ReorderModByIndex {
        /// 源索引（`0..len`）。
        from_index: usize,
        /// 目标索引（`0..len`）。
        to_index: usize,
    },
    /// 更新严重度/差异类型/关键词过滤条件。
    SetFilter {
        /// 新过滤条件。
        filter: ModProfileEditorFilter,
    },
    /// 重置当前选中配置档尚未应用的启停与重排修改。
    ResetSelectedChanges,
    /// 请求应用当前选中配置档的修改（输出受控意图供宿主层持久化，绝不直接写盘）。
    RequestApplyChanges,
    /// 请求为当前选中配置档重新计算锁文件（输出受控意图供宿主层执行，绝不直接写盘）。
    RequestRecomputeLockfile,
}

/// 受控交互执行后输出的显式意图（供外层引擎/持久化层消费，UI 层绝不直接写盘）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModProfileEditorIntent {
    /// 选中配置档已切换。
    ProfileSelected {
        /// 切换前选中的配置档 ID。
        previous_profile_id: Option<String>,
        /// 切换后选中的配置档 ID。
        selected_profile_id: String,
    },
    /// 请求宿主激活目标配置档。
    ActivateProfile {
        /// 原激活配置档 ID。
        previous_active_profile_id: Option<String>,
        /// 目标激活配置档 ID。
        profile_id: String,
        /// 目标配置档当前状态指纹（供乐观并发校验）。
        profile_digest_blake3: [u8; 32],
    },
    /// 当前配置档中某个 Mod 的启用状态已变更。
    ModEnabledChanged {
        /// 配置档 ID。
        profile_id: String,
        /// 目标 Mod ID。
        mod_id: String,
        /// 变更后的启用状态。
        enabled: bool,
    },
    /// 当前配置档中某个 Mod 的加载顺序已变更。
    LoadOrderChanged {
        /// 配置档 ID。
        profile_id: String,
        /// 目标 Mod ID。
        mod_id: String,
        /// 变更前加载索引。
        from_index: usize,
        /// 变更后加载索引。
        to_index: usize,
    },
    /// 视图过滤条件已更新。
    FilterUpdated,
    /// 当前选中配置档的未应用修改已重置回基线。
    ChangesReset {
        /// 配置档 ID。
        profile_id: String,
    },
    /// 请求宿主应用当前选中配置档的启停与加载顺序变更。
    ApplyProfileChanges {
        /// 配置档 ID。
        profile_id: String,
        /// 当前完整有序 Mod ID 列表。
        ordered_mod_ids: Vec<String>,
        /// 当前有序已启用 Mod ID 列表。
        enabled_mod_ids: Vec<String>,
        /// 配置档当前状态指纹。
        profile_digest_blake3: [u8; 32],
        /// 当前锁文件差异数量。
        diff_count: u32,
    },
    /// 请求宿主为当前选中配置档重算并签发锁文件。
    RecomputeLockfile {
        /// 配置档 ID。
        profile_id: String,
        /// 当前有序已启用 Mod ID 列表。
        enabled_mod_ids: Vec<String>,
        /// 触发重算时的锁文件健康度。
        current_health: LockfileHealth,
        /// 触发重算时的锁文件差异数量。
        diff_count: u32,
        /// 配置档当前状态指纹。
        profile_digest_blake3: [u8; 32],
    },
}

/// 交互动作执行后的确定性回报（携带显式意图与最新视图投影）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileEditorActionOutcome {
    /// 产出的显式交互意图。
    pub intent: ModProfileEditorIntent,
    /// 操作完成后的最新确定性视图投影。
    pub view: ModProfileEditorView,
}

/// 配置档编辑器构建与交互过程中的结构化错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModProfileEditorError {
    /// 配置档 ID 为空。
    EmptyProfileId,
    /// 配置档 ID 重复。
    DuplicateProfileId {
        /// 重复的配置档 ID。
        profile_id: String,
    },
    /// Mod ID 为空。
    EmptyModId {
        /// 所属配置档 ID。
        profile_id: String,
    },
    /// 同一配置档内存在重复 Mod ID。
    DuplicateModId {
        /// 所属配置档 ID。
        profile_id: String,
        /// 重复的 Mod ID。
        mod_id: String,
    },
    /// 同一配置档的锁文件中存在重复 Mod ID。
    DuplicateLockfileModId {
        /// 所属配置档 ID。
        profile_id: String,
        /// 重复的 Mod ID。
        mod_id: String,
    },
    /// 当前未选中任何配置档。
    NoSelectedProfile,
    /// 目标配置档不存在。
    ProfileNotFound {
        /// 目标配置档 ID。
        profile_id: String,
    },
    /// 目标 Mod 不存在于当前选中配置档。
    ModNotFound {
        /// 所属配置档 ID。
        profile_id: String,
        /// 目标 Mod ID。
        mod_id: String,
    },
    /// 加载顺序重排或上移/下移命中越界或非法索引。
    IndexOutOfBounds {
        /// 请求的非法索引（上移越界以 `usize::MAX` 之外的饱和上下文区分，`attempted_index` 记录触发值）。
        index: usize,
        /// 当前列表长度。
        len: usize,
        /// 触发越界的操作说明码。
        diagnostic_code: &'static str,
    },
}

impl ModProfileEditorError {
    /// 返回稳定的机器可读错误诊断码。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptyProfileId => "E_UI_PROFILE_EMPTY_ID",
            Self::DuplicateProfileId { .. } => "E_UI_PROFILE_DUPLICATE_ID",
            Self::EmptyModId { .. } => "E_UI_PROFILE_EMPTY_MOD_ID",
            Self::DuplicateModId { .. } => "E_UI_PROFILE_DUPLICATE_MOD_ID",
            Self::DuplicateLockfileModId { .. } => "E_UI_PROFILE_DUPLICATE_LOCKFILE_MOD_ID",
            Self::NoSelectedProfile => "E_UI_PROFILE_NO_SELECTED_PROFILE",
            Self::ProfileNotFound { .. } => "E_UI_PROFILE_NOT_FOUND",
            Self::ModNotFound { .. } => "E_UI_PROFILE_MOD_NOT_FOUND",
            Self::IndexOutOfBounds {
                diagnostic_code, ..
            } => diagnostic_code,
        }
    }
}

impl fmt::Display for ModProfileEditorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyProfileId => f.write_str("E_UI_PROFILE_EMPTY_ID"),
            Self::DuplicateProfileId { profile_id } => {
                write!(f, "E_UI_PROFILE_DUPLICATE_ID(profile_id={profile_id})")
            }
            Self::EmptyModId { profile_id } => {
                write!(f, "E_UI_PROFILE_EMPTY_MOD_ID(profile_id={profile_id})")
            }
            Self::DuplicateModId { profile_id, mod_id } => write!(
                f,
                "E_UI_PROFILE_DUPLICATE_MOD_ID(profile_id={profile_id}, mod_id={mod_id})"
            ),
            Self::DuplicateLockfileModId { profile_id, mod_id } => write!(
                f,
                "E_UI_PROFILE_DUPLICATE_LOCKFILE_MOD_ID(profile_id={profile_id}, mod_id={mod_id})"
            ),
            Self::NoSelectedProfile => f.write_str("E_UI_PROFILE_NO_SELECTED_PROFILE"),
            Self::ProfileNotFound { profile_id } => {
                write!(f, "E_UI_PROFILE_NOT_FOUND(profile_id={profile_id})")
            }
            Self::ModNotFound { profile_id, mod_id } => write!(
                f,
                "E_UI_PROFILE_MOD_NOT_FOUND(profile_id={profile_id}, mod_id={mod_id})"
            ),
            Self::IndexOutOfBounds {
                index,
                len,
                diagnostic_code,
            } => write!(f, "{diagnostic_code}(index={index}, len={len})"),
        }
    }
}

impl Error for ModProfileEditorError {}

/// 严格 JSON / RON 编解码与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModProfileEditorCodecError {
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
    /// 检测到重复字段。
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
    /// BLAKE3 指纹校验失败。
    DigestMismatch {
        /// 上下文标识。
        context: &'static str,
        /// 载荷中声明的十六进制摘要。
        declared_hex: String,
        /// 重新计算的十六进制摘要。
        computed_hex: String,
    },
}

impl fmt::Display for ModProfileEditorCodecError {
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
                "E_UI_PROFILE_CODEC_UNKNOWN_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::DuplicateField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_PROFILE_CODEC_DUPLICATE_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::MissingField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_PROFILE_CODEC_MISSING_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::InvalidValue {
                format,
                field,
                value,
            } => write!(
                f,
                "E_UI_PROFILE_CODEC_INVALID_VALUE(format={format}, field={field}, value={value})"
            ),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "E_UI_PROFILE_CODEC_SCHEMA_VERSION(expected={expected}, actual={actual})"
            ),
            Self::DigestMismatch {
                context,
                declared_hex,
                computed_hex,
            } => write!(
                f,
                "E_UI_PROFILE_CODEC_DIGEST_MISMATCH(context={context}, declared={declared_hex}, computed={computed_hex})"
            ),
        }
    }
}

impl Error for ModProfileEditorCodecError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ModOrderSlot {
    mod_id: String,
    enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProfileState {
    profile_id: String,
    display_name: String,
    revision: u64,
    catalog: BTreeMap<String, ModProfileModInput>,
    baseline_order: Vec<ModOrderSlot>,
    current_order: Vec<ModOrderSlot>,
    lockfile: Option<BTreeMap<String, ModLockfileEntryInput>>,
}

impl ProfileState {
    fn from_input(input: &ModProfileInput) -> Result<Self, ModProfileEditorError> {
        let profile_id = input.profile_id.trim();
        if profile_id.is_empty() {
            return Err(ModProfileEditorError::EmptyProfileId);
        }

        let mut catalog = BTreeMap::new();
        for raw_mod in &input.mods {
            let mod_id = raw_mod.mod_id.trim();
            if mod_id.is_empty() {
                return Err(ModProfileEditorError::EmptyModId {
                    profile_id: profile_id.to_owned(),
                });
            }
            if catalog.contains_key(mod_id) {
                return Err(ModProfileEditorError::DuplicateModId {
                    profile_id: profile_id.to_owned(),
                    mod_id: mod_id.to_owned(),
                });
            }
            let mut normalized = raw_mod.clone();
            normalized.mod_id = mod_id.to_owned();
            catalog.insert(normalized.mod_id.clone(), normalized);
        }

        let mut ordered_mods: Vec<&ModProfileModInput> = catalog.values().collect();
        ordered_mods.sort_by(|a, b| {
            a.load_order
                .cmp(&b.load_order)
                .then_with(|| a.mod_id.cmp(&b.mod_id))
        });

        let baseline_order: Vec<ModOrderSlot> = ordered_mods
            .into_iter()
            .map(|entry| ModOrderSlot {
                mod_id: entry.mod_id.clone(),
                enabled: entry.enabled,
            })
            .collect();

        let lockfile = match &input.lockfile_entries {
            None => None,
            Some(entries) => {
                let mut map = BTreeMap::new();
                for entry in entries {
                    let mod_id = entry.mod_id.trim();
                    if mod_id.is_empty() {
                        return Err(ModProfileEditorError::EmptyModId {
                            profile_id: profile_id.to_owned(),
                        });
                    }
                    if map.contains_key(mod_id) {
                        return Err(ModProfileEditorError::DuplicateLockfileModId {
                            profile_id: profile_id.to_owned(),
                            mod_id: mod_id.to_owned(),
                        });
                    }
                    let mut normalized = entry.clone();
                    normalized.mod_id = mod_id.to_owned();
                    map.insert(normalized.mod_id.clone(), normalized);
                }
                Some(map)
            }
        };

        Ok(Self {
            profile_id: profile_id.to_owned(),
            display_name: input.display_name.clone(),
            revision: input.revision,
            catalog,
            current_order: baseline_order.clone(),
            baseline_order,
            lockfile,
        })
    }

    fn has_unapplied_changes(&self) -> bool {
        self.current_order != self.baseline_order
    }

    fn dirty_mod_ids(&self) -> BTreeSet<String> {
        let mut baseline_lookup: BTreeMap<&str, (usize, bool)> = BTreeMap::new();
        for (idx, slot) in self.baseline_order.iter().enumerate() {
            baseline_lookup.insert(slot.mod_id.as_str(), (idx, slot.enabled));
        }
        let mut dirty = BTreeSet::new();
        for (idx, slot) in self.current_order.iter().enumerate() {
            if let Some(&(base_idx, base_enabled)) = baseline_lookup.get(slot.mod_id.as_str())
                && (base_idx != idx || base_enabled != slot.enabled)
            {
                dirty.insert(slot.mod_id.clone());
            }
        }
        dirty
    }

    fn evaluate_lockfile_diffs(&self) -> (LockfileHealth, Vec<LockfileDiffItemView>) {
        let Some(lockfile) = &self.lockfile else {
            return (LockfileHealth::MissingLockfile, Vec::new());
        };

        let mut enabled_positions: BTreeMap<&str, (u32, &ModProfileModInput)> = BTreeMap::new();
        let mut enabled_load_index: u32 = 0;
        for slot in &self.current_order {
            if !slot.enabled {
                continue;
            }
            if let Some(desc) = self.catalog.get(&slot.mod_id) {
                enabled_positions.insert(slot.mod_id.as_str(), (enabled_load_index, desc));
                enabled_load_index = enabled_load_index.saturating_add(1);
            }
        }

        let mut diffs = Vec::new();

        for (mod_id, locked) in lockfile {
            match enabled_positions.get(mod_id.as_str()) {
                None => {
                    let current_desc = self.catalog.get(mod_id);
                    diffs.push(LockfileDiffItemView {
                        mod_id: mod_id.clone(),
                        kind: LockfileDiffKind::MissingInCurrent,
                        severity: LockfileDiffKind::MissingInCurrent.default_severity(),
                        diagnostic_code: LockfileDiffKind::MissingInCurrent.code().to_owned(),
                        locked_version: Some(locked.locked_version.clone()),
                        current_version: current_desc.map(|d| d.version.clone()),
                        locked_digest_hex: Some(locked.locked_digest_hex.clone()),
                        current_digest_hex: current_desc.map(|d| d.content_digest_hex.clone()),
                        locked_load_index: Some(locked.locked_load_index),
                        current_load_index: None,
                    });
                }
                Some(&(cur_idx, cur_desc)) => {
                    if cur_desc.version != locked.locked_version {
                        diffs.push(LockfileDiffItemView {
                            mod_id: mod_id.clone(),
                            kind: LockfileDiffKind::VersionMismatch,
                            severity: LockfileDiffKind::VersionMismatch.default_severity(),
                            diagnostic_code: LockfileDiffKind::VersionMismatch.code().to_owned(),
                            locked_version: Some(locked.locked_version.clone()),
                            current_version: Some(cur_desc.version.clone()),
                            locked_digest_hex: Some(locked.locked_digest_hex.clone()),
                            current_digest_hex: Some(cur_desc.content_digest_hex.clone()),
                            locked_load_index: Some(locked.locked_load_index),
                            current_load_index: Some(cur_idx),
                        });
                    }
                    if cur_desc.content_digest_hex != locked.locked_digest_hex {
                        diffs.push(LockfileDiffItemView {
                            mod_id: mod_id.clone(),
                            kind: LockfileDiffKind::DigestTampered,
                            severity: LockfileDiffKind::DigestTampered.default_severity(),
                            diagnostic_code: LockfileDiffKind::DigestTampered.code().to_owned(),
                            locked_version: Some(locked.locked_version.clone()),
                            current_version: Some(cur_desc.version.clone()),
                            locked_digest_hex: Some(locked.locked_digest_hex.clone()),
                            current_digest_hex: Some(cur_desc.content_digest_hex.clone()),
                            locked_load_index: Some(locked.locked_load_index),
                            current_load_index: Some(cur_idx),
                        });
                    }
                    if cur_idx != locked.locked_load_index {
                        diffs.push(LockfileDiffItemView {
                            mod_id: mod_id.clone(),
                            kind: LockfileDiffKind::LoadOrderDrift,
                            severity: LockfileDiffKind::LoadOrderDrift.default_severity(),
                            diagnostic_code: LockfileDiffKind::LoadOrderDrift.code().to_owned(),
                            locked_version: Some(locked.locked_version.clone()),
                            current_version: Some(cur_desc.version.clone()),
                            locked_digest_hex: Some(locked.locked_digest_hex.clone()),
                            current_digest_hex: Some(cur_desc.content_digest_hex.clone()),
                            locked_load_index: Some(locked.locked_load_index),
                            current_load_index: Some(cur_idx),
                        });
                    }
                }
            }
        }

        for (&mod_id, &(cur_idx, cur_desc)) in &enabled_positions {
            if !lockfile.contains_key(mod_id) {
                diffs.push(LockfileDiffItemView {
                    mod_id: mod_id.to_owned(),
                    kind: LockfileDiffKind::UnregisteredInLockfile,
                    severity: LockfileDiffKind::UnregisteredInLockfile.default_severity(),
                    diagnostic_code: LockfileDiffKind::UnregisteredInLockfile.code().to_owned(),
                    locked_version: None,
                    current_version: Some(cur_desc.version.clone()),
                    locked_digest_hex: None,
                    current_digest_hex: Some(cur_desc.content_digest_hex.clone()),
                    locked_load_index: None,
                    current_load_index: Some(cur_idx),
                });
            }
        }

        // 确定性排序：严重度降序 -> 差异类型判别值升序 -> mod_id 升序
        diffs.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.kind.discriminant().cmp(&b.kind.discriminant()))
                .then_with(|| a.mod_id.cmp(&b.mod_id))
        });

        let has_error = diffs
            .iter()
            .any(|item| matches!(item.severity, ModProfileDiffSeverity::Error));
        let health = if diffs.is_empty() {
            LockfileHealth::Clean
        } else if has_error {
            LockfileHealth::IntegrityError
        } else {
            LockfileHealth::DriftWarning
        };

        (health, diffs)
    }

    fn compute_profile_digest(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.write_str(MOD_PROFILE_EDITOR_PROFILE_DIGEST_DOMAIN);
        h.write_u32(MOD_PROFILE_EDITOR_VIEW_SCHEMA_VERSION);
        h.write_str(&self.profile_id);
        h.write_str(&self.display_name);
        h.write_u64(self.revision);

        h.write_u64(self.current_order.len() as u64);
        for slot in &self.current_order {
            h.write_str(&slot.mod_id);
            h.write_bool(slot.enabled);
            if let Some(desc) = self.catalog.get(&slot.mod_id) {
                h.write_str(&desc.display_name);
                h.write_str(&desc.version);
                h.write_str(&desc.content_digest_hex);
                write_str_set_hash(&mut h, &desc.dependencies);
                write_str_set_hash(&mut h, &desc.incompatibilities);
                write_str_set_hash(&mut h, &desc.tags);
            }
        }

        h.write_bool(self.has_unapplied_changes());
        match &self.lockfile {
            None => h.write_bool(false),
            Some(lock) => {
                h.write_bool(true);
                h.write_u64(lock.len() as u64);
                for entry in lock.values() {
                    h.write_str(&entry.mod_id);
                    h.write_str(&entry.locked_version);
                    h.write_str(&entry.locked_digest_hex);
                    h.write_u32(entry.locked_load_index);
                }
            }
        }
        h.finalize()
    }

    fn project_summary(&self, is_active: bool, is_selected: bool) -> ModProfileSummaryView {
        let (lockfile_health, diffs) = self.evaluate_lockfile_diffs();
        let total_mod_count = u32::try_from(self.current_order.len()).unwrap_or(u32::MAX);
        let enabled_mod_count = u32::try_from(
            self.current_order
                .iter()
                .filter(|slot| slot.enabled)
                .count(),
        )
        .unwrap_or(u32::MAX);
        let disabled_mod_count = total_mod_count.saturating_sub(enabled_mod_count);
        let drift_count = u32::try_from(diffs.len()).unwrap_or(u32::MAX);
        let error_diff_count = u32::try_from(
            diffs
                .iter()
                .filter(|d| matches!(d.severity, ModProfileDiffSeverity::Error))
                .count(),
        )
        .unwrap_or(u32::MAX);
        let warning_diff_count = u32::try_from(
            diffs
                .iter()
                .filter(|d| matches!(d.severity, ModProfileDiffSeverity::Warning))
                .count(),
        )
        .unwrap_or(u32::MAX);

        ModProfileSummaryView {
            profile_id: self.profile_id.clone(),
            display_name: self.display_name.clone(),
            is_active,
            is_selected,
            revision: self.revision,
            total_mod_count,
            enabled_mod_count,
            disabled_mod_count,
            lockfile_health,
            drift_count,
            error_diff_count,
            warning_diff_count,
            has_unapplied_changes: self.has_unapplied_changes(),
            profile_digest_blake3: self.compute_profile_digest(),
        }
    }

    fn project_entries(&self, diffs: &[LockfileDiffItemView]) -> Vec<ModProfileEntryView> {
        let dirty_ids = self.dirty_mod_ids();
        let mut index_and_enabled: BTreeMap<&str, (usize, bool)> = BTreeMap::new();
        for (idx, slot) in self.current_order.iter().enumerate() {
            index_and_enabled.insert(slot.mod_id.as_str(), (idx, slot.enabled));
        }

        let mut diffs_by_mod: BTreeMap<&str, Vec<&LockfileDiffItemView>> = BTreeMap::new();
        for diff in diffs {
            diffs_by_mod
                .entry(diff.mod_id.as_str())
                .or_default()
                .push(diff);
        }

        let mut entries = Vec::with_capacity(self.current_order.len());
        for (idx, slot) in self.current_order.iter().enumerate() {
            let Some(desc) = self.catalog.get(&slot.mod_id) else {
                continue;
            };
            let mut badges = Vec::new();

            if slot.enabled {
                for dep_id in &desc.dependencies {
                    match index_and_enabled.get(dep_id.as_str()) {
                        None => badges.push(ModProfileEntryBadge {
                            kind: ModProfileEntryBadgeKind::MissingDependency,
                            severity: ModProfileEntryBadgeKind::MissingDependency.severity(),
                            code: ModProfileEntryBadgeKind::MissingDependency
                                .code()
                                .to_owned(),
                            related_mod_id: Some(dep_id.clone()),
                        }),
                        Some(&(_, false)) => badges.push(ModProfileEntryBadge {
                            kind: ModProfileEntryBadgeKind::DisabledDependency,
                            severity: ModProfileEntryBadgeKind::DisabledDependency.severity(),
                            code: ModProfileEntryBadgeKind::DisabledDependency
                                .code()
                                .to_owned(),
                            related_mod_id: Some(dep_id.clone()),
                        }),
                        Some(&(dep_idx, true)) if dep_idx > idx => {
                            badges.push(ModProfileEntryBadge {
                                kind: ModProfileEntryBadgeKind::DependencyOrderViolation,
                                severity: ModProfileEntryBadgeKind::DependencyOrderViolation
                                    .severity(),
                                code: ModProfileEntryBadgeKind::DependencyOrderViolation
                                    .code()
                                    .to_owned(),
                                related_mod_id: Some(dep_id.clone()),
                            });
                        }
                        Some(_) => {}
                    }
                }

                for incompat_id in &desc.incompatibilities {
                    if incompat_id != &slot.mod_id
                        && matches!(
                            index_and_enabled.get(incompat_id.as_str()),
                            Some(&(_, true))
                        )
                    {
                        badges.push(ModProfileEntryBadge {
                            kind: ModProfileEntryBadgeKind::IncompatibleMod,
                            severity: ModProfileEntryBadgeKind::IncompatibleMod.severity(),
                            code: ModProfileEntryBadgeKind::IncompatibleMod.code().to_owned(),
                            related_mod_id: Some(incompat_id.clone()),
                        });
                    }
                }
            }

            if let Some(mod_diffs) = diffs_by_mod.get(slot.mod_id.as_str()) {
                let mut has_tampered = false;
                let mut has_drift = false;
                for diff in mod_diffs {
                    if matches!(diff.kind, LockfileDiffKind::DigestTampered) {
                        has_tampered = true;
                    } else {
                        has_drift = true;
                    }
                }
                if has_tampered {
                    badges.push(ModProfileEntryBadge {
                        kind: ModProfileEntryBadgeKind::LockfileTampered,
                        severity: ModProfileEntryBadgeKind::LockfileTampered.severity(),
                        code: ModProfileEntryBadgeKind::LockfileTampered.code().to_owned(),
                        related_mod_id: None,
                    });
                }
                if has_drift {
                    badges.push(ModProfileEntryBadge {
                        kind: ModProfileEntryBadgeKind::LockfileDrift,
                        severity: ModProfileEntryBadgeKind::LockfileDrift.severity(),
                        code: ModProfileEntryBadgeKind::LockfileDrift.code().to_owned(),
                        related_mod_id: None,
                    });
                }
            }

            badges.sort_by(|a, b| {
                b.severity
                    .cmp(&a.severity)
                    .then_with(|| a.kind.discriminant().cmp(&b.kind.discriminant()))
                    .then_with(|| a.related_mod_id.cmp(&b.related_mod_id))
                    .then_with(|| a.code.cmp(&b.code))
            });

            let max_severity = badges.iter().map(|b| b.severity).max();

            entries.push(ModProfileEntryView {
                mod_id: desc.mod_id.clone(),
                display_name: desc.display_name.clone(),
                version: desc.version.clone(),
                content_digest_hex: desc.content_digest_hex.clone(),
                enabled: slot.enabled,
                load_index: u32::try_from(idx).unwrap_or(u32::MAX),
                is_dirty: dirty_ids.contains(&slot.mod_id),
                dependencies: desc.dependencies.clone(),
                incompatibilities: desc.incompatibilities.clone(),
                tags: desc.tags.clone(),
                badges,
                max_severity,
            });
        }

        entries
    }
}

/// UI 层 Mod 配置档切换、加载顺序编排与锁文件差异视图模型。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModProfileEditorViewModel {
    profiles: BTreeMap<String, ProfileState>,
    active_profile_id: Option<String>,
    selected_profile_id: Option<String>,
    filter: ModProfileEditorFilter,
    view_revision: u64,
    pending_intents: Vec<ModProfileEditorIntent>,
}

impl ModProfileEditorViewModel {
    /// 创建空的配置档编辑器视图模型。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 从一组原始配置档输入构建规范化视图模型（跨输入顺序确定性）。
    pub fn from_profiles(inputs: &[ModProfileInput]) -> Result<Self, ModProfileEditorError> {
        let mut profiles = BTreeMap::new();
        let mut active_candidates = BTreeSet::new();

        for input in inputs {
            let state = ProfileState::from_input(input)?;
            if profiles.contains_key(&state.profile_id) {
                return Err(ModProfileEditorError::DuplicateProfileId {
                    profile_id: state.profile_id,
                });
            }
            if input.active {
                active_candidates.insert(state.profile_id.clone());
            }
            profiles.insert(state.profile_id.clone(), state);
        }

        let active_profile_id = active_candidates.into_iter().next();
        let selected_profile_id = active_profile_id
            .clone()
            .or_else(|| profiles.keys().next().cloned());

        Ok(Self {
            profiles,
            active_profile_id,
            selected_profile_id,
            filter: ModProfileEditorFilter::default(),
            view_revision: 0,
            pending_intents: Vec::new(),
        })
    }

    /// 返回配置档总数。
    #[must_use]
    pub fn profile_count(&self) -> usize {
        self.profiles.len()
    }

    /// 若无任何配置档，返回 `true`。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回当前激活配置档 ID。
    #[must_use]
    pub fn active_profile_id(&self) -> Option<&str> {
        self.active_profile_id.as_deref()
    }

    /// 返回当前选中编辑的配置档 ID。
    #[must_use]
    pub fn selected_profile_id(&self) -> Option<&str> {
        self.selected_profile_id.as_deref()
    }

    /// 返回当前激活的过滤条件。
    #[must_use]
    pub const fn filter(&self) -> &ModProfileEditorFilter {
        &self.filter
    }

    /// 返回当前待宿主消费的受控意图队列只读切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[ModProfileEditorIntent] {
        &self.pending_intents
    }

    /// 取出并清空待宿主消费的受控意图队列。
    pub fn drain_pending_intents(&mut self) -> Vec<ModProfileEditorIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 纯值不可变风格执行交互动作：返回迁移后的新状态实例与动作结果，不修改原实例。
    pub fn with_action(
        &self,
        action: ModProfileEditorAction,
    ) -> Result<(Self, ModProfileEditorActionOutcome), ModProfileEditorError> {
        let mut next = self.clone();
        let outcome = next.dispatch(action)?;
        Ok((next, outcome))
    }

    /// 执行受控交互动作，更新内存视图状态并返回显式意图与最新视图投影（绝不直接写盘）。
    pub fn dispatch(
        &mut self,
        action: ModProfileEditorAction,
    ) -> Result<ModProfileEditorActionOutcome, ModProfileEditorError> {
        let intent = match action {
            ModProfileEditorAction::SelectProfile { profile_id } => {
                if !self.profiles.contains_key(&profile_id) {
                    return Err(ModProfileEditorError::ProfileNotFound { profile_id });
                }
                let previous_profile_id = self.selected_profile_id.clone();
                if self.selected_profile_id.as_deref() != Some(profile_id.as_str()) {
                    self.selected_profile_id = Some(profile_id.clone());
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModProfileEditorIntent::ProfileSelected {
                    previous_profile_id,
                    selected_profile_id: profile_id,
                }
            }
            ModProfileEditorAction::ActivateProfile { profile_id } => {
                let profile_digest_blake3 = self
                    .profiles
                    .get(&profile_id)
                    .ok_or_else(|| ModProfileEditorError::ProfileNotFound {
                        profile_id: profile_id.clone(),
                    })?
                    .compute_profile_digest();
                let previous_active_profile_id = self.active_profile_id.clone();
                self.active_profile_id = Some(profile_id.clone());
                self.selected_profile_id = Some(profile_id.clone());
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = ModProfileEditorIntent::ActivateProfile {
                    previous_active_profile_id,
                    profile_id,
                    profile_digest_blake3,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            ModProfileEditorAction::SetModEnabled { mod_id, enabled } => {
                let profile_id = self.require_selected_profile_id()?.to_owned();
                let profile = self
                    .profiles
                    .get_mut(&profile_id)
                    .ok_or(ModProfileEditorError::NoSelectedProfile)?;
                let slot = profile
                    .current_order
                    .iter_mut()
                    .find(|item| item.mod_id == mod_id)
                    .ok_or_else(|| ModProfileEditorError::ModNotFound {
                        profile_id: profile_id.clone(),
                        mod_id: mod_id.clone(),
                    })?;
                if slot.enabled != enabled {
                    slot.enabled = enabled;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModProfileEditorIntent::ModEnabledChanged {
                    profile_id,
                    mod_id,
                    enabled,
                }
            }
            ModProfileEditorAction::ToggleModEnabled { mod_id } => {
                let profile_id = self.require_selected_profile_id()?.to_owned();
                let profile = self
                    .profiles
                    .get_mut(&profile_id)
                    .ok_or(ModProfileEditorError::NoSelectedProfile)?;
                let slot = profile
                    .current_order
                    .iter_mut()
                    .find(|item| item.mod_id == mod_id)
                    .ok_or_else(|| ModProfileEditorError::ModNotFound {
                        profile_id: profile_id.clone(),
                        mod_id: mod_id.clone(),
                    })?;
                slot.enabled = !slot.enabled;
                let enabled = slot.enabled;
                self.view_revision = self.view_revision.saturating_add(1);
                ModProfileEditorIntent::ModEnabledChanged {
                    profile_id,
                    mod_id,
                    enabled,
                }
            }
            ModProfileEditorAction::MoveModUp { mod_id } => {
                let profile_id = self.require_selected_profile_id()?.to_owned();
                let profile = self
                    .profiles
                    .get_mut(&profile_id)
                    .ok_or(ModProfileEditorError::NoSelectedProfile)?;
                let len = profile.current_order.len();
                let idx = profile
                    .current_order
                    .iter()
                    .position(|item| item.mod_id == mod_id)
                    .ok_or_else(|| ModProfileEditorError::ModNotFound {
                        profile_id: profile_id.clone(),
                        mod_id: mod_id.clone(),
                    })?;
                if idx == 0 {
                    return Err(ModProfileEditorError::IndexOutOfBounds {
                        index: 0,
                        len,
                        diagnostic_code: "E_UI_PROFILE_MOVE_UP_UNDERFLOW",
                    });
                }
                profile.current_order.swap(idx - 1, idx);
                self.view_revision = self.view_revision.saturating_add(1);
                ModProfileEditorIntent::LoadOrderChanged {
                    profile_id,
                    mod_id,
                    from_index: idx,
                    to_index: idx - 1,
                }
            }
            ModProfileEditorAction::MoveModDown { mod_id } => {
                let profile_id = self.require_selected_profile_id()?.to_owned();
                let profile = self
                    .profiles
                    .get_mut(&profile_id)
                    .ok_or(ModProfileEditorError::NoSelectedProfile)?;
                let len = profile.current_order.len();
                let idx = profile
                    .current_order
                    .iter()
                    .position(|item| item.mod_id == mod_id)
                    .ok_or_else(|| ModProfileEditorError::ModNotFound {
                        profile_id: profile_id.clone(),
                        mod_id: mod_id.clone(),
                    })?;
                if idx + 1 >= len {
                    return Err(ModProfileEditorError::IndexOutOfBounds {
                        index: idx + 1,
                        len,
                        diagnostic_code: "E_UI_PROFILE_MOVE_DOWN_OVERFLOW",
                    });
                }
                profile.current_order.swap(idx, idx + 1);
                self.view_revision = self.view_revision.saturating_add(1);
                ModProfileEditorIntent::LoadOrderChanged {
                    profile_id,
                    mod_id,
                    from_index: idx,
                    to_index: idx + 1,
                }
            }
            ModProfileEditorAction::ReorderMod {
                mod_id,
                target_index,
            } => {
                let profile_id = self.require_selected_profile_id()?.to_owned();
                let profile = self
                    .profiles
                    .get_mut(&profile_id)
                    .ok_or(ModProfileEditorError::NoSelectedProfile)?;
                let len = profile.current_order.len();
                if target_index >= len {
                    return Err(ModProfileEditorError::IndexOutOfBounds {
                        index: target_index,
                        len,
                        diagnostic_code: "E_UI_PROFILE_REORDER_OUT_OF_BOUNDS",
                    });
                }
                let idx = profile
                    .current_order
                    .iter()
                    .position(|item| item.mod_id == mod_id)
                    .ok_or_else(|| ModProfileEditorError::ModNotFound {
                        profile_id: profile_id.clone(),
                        mod_id: mod_id.clone(),
                    })?;
                if idx != target_index {
                    let item = profile.current_order.remove(idx);
                    profile.current_order.insert(target_index, item);
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModProfileEditorIntent::LoadOrderChanged {
                    profile_id,
                    mod_id,
                    from_index: idx,
                    to_index: target_index,
                }
            }
            ModProfileEditorAction::ReorderModByIndex {
                from_index,
                to_index,
            } => {
                let profile_id = self.require_selected_profile_id()?.to_owned();
                let profile = self
                    .profiles
                    .get_mut(&profile_id)
                    .ok_or(ModProfileEditorError::NoSelectedProfile)?;
                let len = profile.current_order.len();
                if from_index >= len {
                    return Err(ModProfileEditorError::IndexOutOfBounds {
                        index: from_index,
                        len,
                        diagnostic_code: "E_UI_PROFILE_REORDER_FROM_OUT_OF_BOUNDS",
                    });
                }
                if to_index >= len {
                    return Err(ModProfileEditorError::IndexOutOfBounds {
                        index: to_index,
                        len,
                        diagnostic_code: "E_UI_PROFILE_REORDER_TO_OUT_OF_BOUNDS",
                    });
                }
                let mod_id = profile.current_order[from_index].mod_id.clone();
                if from_index != to_index {
                    let item = profile.current_order.remove(from_index);
                    profile.current_order.insert(to_index, item);
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModProfileEditorIntent::LoadOrderChanged {
                    profile_id,
                    mod_id,
                    from_index,
                    to_index,
                }
            }
            ModProfileEditorAction::SetFilter { filter } => {
                if self.filter != filter {
                    self.filter = filter;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModProfileEditorIntent::FilterUpdated
            }
            ModProfileEditorAction::ResetSelectedChanges => {
                let profile_id = self.require_selected_profile_id()?.to_owned();
                let profile = self
                    .profiles
                    .get_mut(&profile_id)
                    .ok_or(ModProfileEditorError::NoSelectedProfile)?;
                if profile.has_unapplied_changes() {
                    profile.current_order = profile.baseline_order.clone();
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                ModProfileEditorIntent::ChangesReset { profile_id }
            }
            ModProfileEditorAction::RequestApplyChanges => {
                let profile_id = self.require_selected_profile_id()?.to_owned();
                let profile = self
                    .profiles
                    .get(&profile_id)
                    .ok_or(ModProfileEditorError::NoSelectedProfile)?;
                let (_, diffs) = profile.evaluate_lockfile_diffs();
                let ordered_mod_ids: Vec<String> = profile
                    .current_order
                    .iter()
                    .map(|s| s.mod_id.clone())
                    .collect();
                let enabled_mod_ids: Vec<String> = profile
                    .current_order
                    .iter()
                    .filter(|s| s.enabled)
                    .map(|s| s.mod_id.clone())
                    .collect();
                let intent = ModProfileEditorIntent::ApplyProfileChanges {
                    profile_id,
                    ordered_mod_ids,
                    enabled_mod_ids,
                    profile_digest_blake3: profile.compute_profile_digest(),
                    diff_count: u32::try_from(diffs.len()).unwrap_or(u32::MAX),
                };
                self.pending_intents.push(intent.clone());
                self.view_revision = self.view_revision.saturating_add(1);
                intent
            }
            ModProfileEditorAction::RequestRecomputeLockfile => {
                let profile_id = self.require_selected_profile_id()?.to_owned();
                let profile = self
                    .profiles
                    .get(&profile_id)
                    .ok_or(ModProfileEditorError::NoSelectedProfile)?;
                let (current_health, diffs) = profile.evaluate_lockfile_diffs();
                let enabled_mod_ids: Vec<String> = profile
                    .current_order
                    .iter()
                    .filter(|s| s.enabled)
                    .map(|s| s.mod_id.clone())
                    .collect();
                let intent = ModProfileEditorIntent::RecomputeLockfile {
                    profile_id,
                    enabled_mod_ids,
                    current_health,
                    diff_count: u32::try_from(diffs.len()).unwrap_or(u32::MAX),
                    profile_digest_blake3: profile.compute_profile_digest(),
                };
                self.pending_intents.push(intent.clone());
                self.view_revision = self.view_revision.saturating_add(1);
                intent
            }
        };

        let view = self.project_view();
        Ok(ModProfileEditorActionOutcome { intent, view })
    }

    /// 投影当前配置档编辑器的不可变确定性视图快照。
    #[must_use]
    pub fn project_view(&self) -> ModProfileEditorView {
        let mut profiles = Vec::with_capacity(self.profiles.len());
        for profile in self.profiles.values() {
            let is_active = self.active_profile_id.as_deref() == Some(profile.profile_id.as_str());
            let is_selected =
                self.selected_profile_id.as_deref() == Some(profile.profile_id.as_str());
            profiles.push(profile.project_summary(is_active, is_selected));
        }

        let keyword_lower = self.filter.keyword.trim().to_ascii_lowercase();
        let (
            selected_mods,
            selected_total_mod_count,
            lockfile_diffs,
            total_lockfile_diff_count,
            selected_lockfile_health,
            selected_has_unapplied_changes,
        ) = match self
            .selected_profile_id
            .as_deref()
            .and_then(|id| self.profiles.get(id))
        {
            None => (
                Vec::new(),
                0,
                Vec::new(),
                0,
                LockfileHealth::MissingLockfile,
                false,
            ),
            Some(selected) => {
                let (health, all_diffs) = selected.evaluate_lockfile_diffs();
                let all_entries = selected.project_entries(&all_diffs);
                let total_mods = u32::try_from(all_entries.len()).unwrap_or(u32::MAX);
                let total_diffs = u32::try_from(all_diffs.len()).unwrap_or(u32::MAX);

                let visible_entries: Vec<ModProfileEntryView> = all_entries
                    .into_iter()
                    .filter(|entry| mod_entry_matches_filter(entry, &self.filter, &keyword_lower))
                    .collect();

                let visible_diffs: Vec<LockfileDiffItemView> = all_diffs
                    .into_iter()
                    .filter(|diff| lockfile_diff_matches_filter(diff, &self.filter, &keyword_lower))
                    .collect();

                (
                    visible_entries,
                    total_mods,
                    visible_diffs,
                    total_diffs,
                    health,
                    selected.has_unapplied_changes(),
                )
            }
        };

        let selected_visible_mod_count = u32::try_from(selected_mods.len()).unwrap_or(u32::MAX);
        let visible_lockfile_diff_count = u32::try_from(lockfile_diffs.len()).unwrap_or(u32::MAX);

        let mut view = ModProfileEditorView {
            schema_version: MOD_PROFILE_EDITOR_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            active_profile_id: self.active_profile_id.clone(),
            selected_profile_id: self.selected_profile_id.clone(),
            filter: self.filter.clone(),
            profiles,
            selected_mods,
            selected_total_mod_count,
            selected_visible_mod_count,
            lockfile_diffs,
            total_lockfile_diff_count,
            visible_lockfile_diff_count,
            selected_lockfile_health,
            selected_has_unapplied_changes,
            digest_blake3: [0u8; 32],
        };
        view.digest_blake3 = compute_view_digest(&view);
        view
    }

    /// 计算内部状态的确定性域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn state_digest_blake3(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.write_str(MOD_PROFILE_EDITOR_STATE_DIGEST_DOMAIN);
        h.write_u32(MOD_PROFILE_EDITOR_VIEW_SCHEMA_VERSION);
        h.write_u64(self.view_revision);
        write_opt_str_hash(&mut h, self.active_profile_id.as_deref());
        write_opt_str_hash(&mut h, self.selected_profile_id.as_deref());
        write_filter_hash(&mut h, &self.filter);

        h.write_u64(self.profiles.len() as u64);
        for profile in self.profiles.values() {
            h.write_bytes(&profile.compute_profile_digest());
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

    fn require_selected_profile_id(&self) -> Result<&str, ModProfileEditorError> {
        self.selected_profile_id
            .as_deref()
            .ok_or(ModProfileEditorError::NoSelectedProfile)
    }
}

fn mod_entry_matches_filter(
    entry: &ModProfileEntryView,
    filter: &ModProfileEditorFilter,
    keyword_lower: &str,
) -> bool {
    if filter.enabled_only && !entry.enabled {
        return false;
    }
    if filter.dirty_only && !entry.is_dirty {
        return false;
    }
    if let Some(min_sev) = filter.min_severity {
        match entry.max_severity {
            Some(sev) if sev >= min_sev => {}
            _ => return false,
        }
    }
    if keyword_lower.is_empty() {
        return true;
    }
    entry.mod_id.to_ascii_lowercase().contains(keyword_lower)
        || entry
            .display_name
            .to_ascii_lowercase()
            .contains(keyword_lower)
        || entry.version.to_ascii_lowercase().contains(keyword_lower)
        || entry
            .tags
            .iter()
            .any(|tag| tag.to_ascii_lowercase().contains(keyword_lower))
        || entry
            .badges
            .iter()
            .any(|badge| badge.code.to_ascii_lowercase().contains(keyword_lower))
}

fn lockfile_diff_matches_filter(
    diff: &LockfileDiffItemView,
    filter: &ModProfileEditorFilter,
    keyword_lower: &str,
) -> bool {
    if let Some(min_sev) = filter.min_severity
        && diff.severity < min_sev
    {
        return false;
    }
    if let Some(kind) = filter.diff_kind
        && diff.kind != kind
    {
        return false;
    }
    if keyword_lower.is_empty() {
        return true;
    }
    diff.mod_id.to_ascii_lowercase().contains(keyword_lower)
        || diff
            .diagnostic_code
            .to_ascii_lowercase()
            .contains(keyword_lower)
        || diff
            .kind
            .as_str()
            .to_ascii_lowercase()
            .contains(keyword_lower)
        || diff
            .locked_version
            .as_deref()
            .is_some_and(|v| v.to_ascii_lowercase().contains(keyword_lower))
        || diff
            .current_version
            .as_deref()
            .is_some_and(|v| v.to_ascii_lowercase().contains(keyword_lower))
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

fn write_str_set_hash(h: &mut Blake3Hasher, values: &BTreeSet<String>) {
    h.write_u64(values.len() as u64);
    for value in values {
        h.write_str(value);
    }
}

fn write_str_slice_hash(h: &mut Blake3Hasher, values: &[String]) {
    h.write_u64(values.len() as u64);
    for value in values {
        h.write_str(value);
    }
}

fn write_filter_hash(h: &mut Blake3Hasher, filter: &ModProfileEditorFilter) {
    write_opt_u32_hash(
        h,
        filter
            .min_severity
            .map(ModProfileDiffSeverity::discriminant),
    );
    write_opt_u32_hash(h, filter.diff_kind.map(LockfileDiffKind::discriminant));
    h.write_bool(filter.enabled_only);
    h.write_bool(filter.dirty_only);
    h.write_str(&filter.keyword);
}

fn write_intent_hash(h: &mut Blake3Hasher, intent: &ModProfileEditorIntent) {
    match intent {
        ModProfileEditorIntent::ProfileSelected {
            previous_profile_id,
            selected_profile_id,
        } => {
            h.write_u32(1);
            write_opt_str_hash(h, previous_profile_id.as_deref());
            h.write_str(selected_profile_id);
        }
        ModProfileEditorIntent::ActivateProfile {
            previous_active_profile_id,
            profile_id,
            profile_digest_blake3,
        } => {
            h.write_u32(2);
            write_opt_str_hash(h, previous_active_profile_id.as_deref());
            h.write_str(profile_id);
            h.write_bytes(profile_digest_blake3);
        }
        ModProfileEditorIntent::ModEnabledChanged {
            profile_id,
            mod_id,
            enabled,
        } => {
            h.write_u32(3);
            h.write_str(profile_id);
            h.write_str(mod_id);
            h.write_bool(*enabled);
        }
        ModProfileEditorIntent::LoadOrderChanged {
            profile_id,
            mod_id,
            from_index,
            to_index,
        } => {
            h.write_u32(4);
            h.write_str(profile_id);
            h.write_str(mod_id);
            h.write_u64(*from_index as u64);
            h.write_u64(*to_index as u64);
        }
        ModProfileEditorIntent::FilterUpdated => {
            h.write_u32(5);
        }
        ModProfileEditorIntent::ChangesReset { profile_id } => {
            h.write_u32(6);
            h.write_str(profile_id);
        }
        ModProfileEditorIntent::ApplyProfileChanges {
            profile_id,
            ordered_mod_ids,
            enabled_mod_ids,
            profile_digest_blake3,
            diff_count,
        } => {
            h.write_u32(7);
            h.write_str(profile_id);
            write_str_slice_hash(h, ordered_mod_ids);
            write_str_slice_hash(h, enabled_mod_ids);
            h.write_bytes(profile_digest_blake3);
            h.write_u32(*diff_count);
        }
        ModProfileEditorIntent::RecomputeLockfile {
            profile_id,
            enabled_mod_ids,
            current_health,
            diff_count,
            profile_digest_blake3,
        } => {
            h.write_u32(8);
            h.write_str(profile_id);
            write_str_slice_hash(h, enabled_mod_ids);
            h.write_u32(current_health.discriminant());
            h.write_u32(*diff_count);
            h.write_bytes(profile_digest_blake3);
        }
    }
}

fn compute_view_digest(view: &ModProfileEditorView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(MOD_PROFILE_EDITOR_VIEW_DIGEST_DOMAIN);
    h.write_u32(view.schema_version);
    h.write_u64(view.view_revision);
    write_opt_str_hash(&mut h, view.active_profile_id.as_deref());
    write_opt_str_hash(&mut h, view.selected_profile_id.as_deref());
    write_filter_hash(&mut h, &view.filter);
    h.write_u32(view.selected_total_mod_count);
    h.write_u32(view.selected_visible_mod_count);
    h.write_u32(view.total_lockfile_diff_count);
    h.write_u32(view.visible_lockfile_diff_count);
    h.write_u32(view.selected_lockfile_health.discriminant());
    h.write_bool(view.selected_has_unapplied_changes);

    h.write_u64(view.profiles.len() as u64);
    for profile in &view.profiles {
        h.write_str(&profile.profile_id);
        h.write_str(&profile.display_name);
        h.write_bool(profile.is_active);
        h.write_bool(profile.is_selected);
        h.write_u64(profile.revision);
        h.write_u32(profile.total_mod_count);
        h.write_u32(profile.enabled_mod_count);
        h.write_u32(profile.disabled_mod_count);
        h.write_u32(profile.lockfile_health.discriminant());
        h.write_u32(profile.drift_count);
        h.write_u32(profile.error_diff_count);
        h.write_u32(profile.warning_diff_count);
        h.write_bool(profile.has_unapplied_changes);
        h.write_bytes(&profile.profile_digest_blake3);
    }

    h.write_u64(view.selected_mods.len() as u64);
    for entry in &view.selected_mods {
        h.write_str(&entry.mod_id);
        h.write_str(&entry.display_name);
        h.write_str(&entry.version);
        h.write_str(&entry.content_digest_hex);
        h.write_bool(entry.enabled);
        h.write_u32(entry.load_index);
        h.write_bool(entry.is_dirty);
        write_str_set_hash(&mut h, &entry.dependencies);
        write_str_set_hash(&mut h, &entry.incompatibilities);
        write_str_set_hash(&mut h, &entry.tags);
        write_opt_u32_hash(
            &mut h,
            entry.max_severity.map(ModProfileDiffSeverity::discriminant),
        );
        h.write_u64(entry.badges.len() as u64);
        for badge in &entry.badges {
            h.write_u32(badge.kind.discriminant());
            h.write_u32(badge.severity.discriminant());
            h.write_str(&badge.code);
            write_opt_str_hash(&mut h, badge.related_mod_id.as_deref());
        }
    }

    h.write_u64(view.lockfile_diffs.len() as u64);
    for diff in &view.lockfile_diffs {
        h.write_str(&diff.mod_id);
        h.write_u32(diff.kind.discriminant());
        h.write_u32(diff.severity.discriminant());
        h.write_str(&diff.diagnostic_code);
        write_opt_str_hash(&mut h, diff.locked_version.as_deref());
        write_opt_str_hash(&mut h, diff.current_version.as_deref());
        write_opt_str_hash(&mut h, diff.locked_digest_hex.as_deref());
        write_opt_str_hash(&mut h, diff.current_digest_hex.as_deref());
        write_opt_u32_hash(&mut h, diff.locked_load_index);
        write_opt_u32_hash(&mut h, diff.current_load_index);
    }

    h.finalize()
}

// ============================================================================
// 规范化 JSON 导出（含 *_into 复用缓冲版本）
// ============================================================================

/// 将 [`ModProfileEditorView`] 格式化为确定性 LF 换行规范 JSON 字符串。
#[must_use]
pub fn format_mod_profile_editor_view_json(view: &ModProfileEditorView) -> String {
    let mut out = String::new();
    format_mod_profile_editor_view_json_into(view, &mut out);
    out
}

/// 将 [`ModProfileEditorView`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_mod_profile_editor_view_json_into(view: &ModProfileEditorView, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_u32_into(out, view.schema_version);
    out.push_str(",\n");

    out.push_str("  \"view_revision\": ");
    push_u64_into(out, view.view_revision);
    out.push_str(",\n");

    out.push_str("  \"active_profile_id\": ");
    push_json_opt_str(out, view.active_profile_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"selected_profile_id\": ");
    push_json_opt_str(out, view.selected_profile_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"selected_total_mod_count\": ");
    push_u32_into(out, view.selected_total_mod_count);
    out.push_str(",\n");

    out.push_str("  \"selected_visible_mod_count\": ");
    push_u32_into(out, view.selected_visible_mod_count);
    out.push_str(",\n");

    out.push_str("  \"total_lockfile_diff_count\": ");
    push_u32_into(out, view.total_lockfile_diff_count);
    out.push_str(",\n");

    out.push_str("  \"visible_lockfile_diff_count\": ");
    push_u32_into(out, view.visible_lockfile_diff_count);
    out.push_str(",\n");

    out.push_str("  \"selected_lockfile_health\": ");
    push_json_str(out, view.selected_lockfile_health.as_str());
    out.push_str(",\n");

    out.push_str("  \"selected_has_unapplied_changes\": ");
    push_bool_into(out, view.selected_has_unapplied_changes);
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_str(out, &view.digest_hex());
    out.push_str(",\n");

    out.push_str("  \"filter\": {\n");
    out.push_str("    \"min_severity\": ");
    push_json_opt_str(
        out,
        view.filter.min_severity.map(ModProfileDiffSeverity::as_str),
    );
    out.push_str(",\n");
    out.push_str("    \"diff_kind\": ");
    push_json_opt_str(out, view.filter.diff_kind.map(LockfileDiffKind::as_str));
    out.push_str(",\n");
    out.push_str("    \"enabled_only\": ");
    push_bool_into(out, view.filter.enabled_only);
    out.push_str(",\n");
    out.push_str("    \"dirty_only\": ");
    push_bool_into(out, view.filter.dirty_only);
    out.push_str(",\n");
    out.push_str("    \"keyword\": ");
    push_json_str(out, &view.filter.keyword);
    out.push_str("\n  },\n");

    out.push_str("  \"profiles\": [");
    if !view.profiles.is_empty() {
        out.push('\n');
        for (idx, profile) in view.profiles.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"profile_id\": ");
            push_json_str(out, &profile.profile_id);
            out.push_str(",\n");
            out.push_str("      \"display_name\": ");
            push_json_str(out, &profile.display_name);
            out.push_str(",\n");
            out.push_str("      \"is_active\": ");
            push_bool_into(out, profile.is_active);
            out.push_str(",\n");
            out.push_str("      \"is_selected\": ");
            push_bool_into(out, profile.is_selected);
            out.push_str(",\n");
            out.push_str("      \"revision\": ");
            push_u64_into(out, profile.revision);
            out.push_str(",\n");
            out.push_str("      \"total_mod_count\": ");
            push_u32_into(out, profile.total_mod_count);
            out.push_str(",\n");
            out.push_str("      \"enabled_mod_count\": ");
            push_u32_into(out, profile.enabled_mod_count);
            out.push_str(",\n");
            out.push_str("      \"disabled_mod_count\": ");
            push_u32_into(out, profile.disabled_mod_count);
            out.push_str(",\n");
            out.push_str("      \"lockfile_health\": ");
            push_json_str(out, profile.lockfile_health.as_str());
            out.push_str(",\n");
            out.push_str("      \"drift_count\": ");
            push_u32_into(out, profile.drift_count);
            out.push_str(",\n");
            out.push_str("      \"error_diff_count\": ");
            push_u32_into(out, profile.error_diff_count);
            out.push_str(",\n");
            out.push_str("      \"warning_diff_count\": ");
            push_u32_into(out, profile.warning_diff_count);
            out.push_str(",\n");
            out.push_str("      \"has_unapplied_changes\": ");
            push_bool_into(out, profile.has_unapplied_changes);
            out.push_str(",\n");
            out.push_str("      \"profile_digest_blake3\": ");
            push_json_str(out, &profile.profile_digest_hex());
            out.push_str("\n    }");
            if idx + 1 < view.profiles.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"selected_mods\": [");
    if !view.selected_mods.is_empty() {
        out.push('\n');
        for (idx, entry) in view.selected_mods.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"mod_id\": ");
            push_json_str(out, &entry.mod_id);
            out.push_str(",\n");
            out.push_str("      \"display_name\": ");
            push_json_str(out, &entry.display_name);
            out.push_str(",\n");
            out.push_str("      \"version\": ");
            push_json_str(out, &entry.version);
            out.push_str(",\n");
            out.push_str("      \"content_digest_hex\": ");
            push_json_str(out, &entry.content_digest_hex);
            out.push_str(",\n");
            out.push_str("      \"enabled\": ");
            push_bool_into(out, entry.enabled);
            out.push_str(",\n");
            out.push_str("      \"load_index\": ");
            push_u32_into(out, entry.load_index);
            out.push_str(",\n");
            out.push_str("      \"is_dirty\": ");
            push_bool_into(out, entry.is_dirty);
            out.push_str(",\n");
            out.push_str("      \"dependencies\": ");
            push_str_set_json(out, &entry.dependencies);
            out.push_str(",\n");
            out.push_str("      \"incompatibilities\": ");
            push_str_set_json(out, &entry.incompatibilities);
            out.push_str(",\n");
            out.push_str("      \"tags\": ");
            push_str_set_json(out, &entry.tags);
            out.push_str(",\n");
            out.push_str("      \"max_severity\": ");
            push_json_opt_str(out, entry.max_severity.map(ModProfileDiffSeverity::as_str));
            out.push_str(",\n");
            out.push_str("      \"badges\": [");
            if !entry.badges.is_empty() {
                out.push('\n');
                for (b_idx, badge) in entry.badges.iter().enumerate() {
                    out.push_str("        {\n");
                    out.push_str("          \"kind\": ");
                    push_json_str(out, badge.kind.as_str());
                    out.push_str(",\n");
                    out.push_str("          \"severity\": ");
                    push_json_str(out, badge.severity.as_str());
                    out.push_str(",\n");
                    out.push_str("          \"code\": ");
                    push_json_str(out, &badge.code);
                    out.push_str(",\n");
                    out.push_str("          \"related_mod_id\": ");
                    push_json_opt_str(out, badge.related_mod_id.as_deref());
                    out.push_str("\n        }");
                    if b_idx + 1 < entry.badges.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("      ");
            }
            out.push_str("]\n    }");
            if idx + 1 < view.selected_mods.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"lockfile_diffs\": [");
    if !view.lockfile_diffs.is_empty() {
        out.push('\n');
        for (idx, diff) in view.lockfile_diffs.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"mod_id\": ");
            push_json_str(out, &diff.mod_id);
            out.push_str(",\n");
            out.push_str("      \"kind\": ");
            push_json_str(out, diff.kind.as_str());
            out.push_str(",\n");
            out.push_str("      \"severity\": ");
            push_json_str(out, diff.severity.as_str());
            out.push_str(",\n");
            out.push_str("      \"diagnostic_code\": ");
            push_json_str(out, &diff.diagnostic_code);
            out.push_str(",\n");
            out.push_str("      \"locked_version\": ");
            push_json_opt_str(out, diff.locked_version.as_deref());
            out.push_str(",\n");
            out.push_str("      \"current_version\": ");
            push_json_opt_str(out, diff.current_version.as_deref());
            out.push_str(",\n");
            out.push_str("      \"locked_digest_hex\": ");
            push_json_opt_str(out, diff.locked_digest_hex.as_deref());
            out.push_str(",\n");
            out.push_str("      \"current_digest_hex\": ");
            push_json_opt_str(out, diff.current_digest_hex.as_deref());
            out.push_str(",\n");
            out.push_str("      \"locked_load_index\": ");
            push_json_opt_u32(out, diff.locked_load_index);
            out.push_str(",\n");
            out.push_str("      \"current_load_index\": ");
            push_json_opt_u32(out, diff.current_load_index);
            out.push_str("\n    }");
            if idx + 1 < view.lockfile_diffs.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

// ============================================================================
// 规范化 RON 导出（含 *_into 复用缓冲版本）
// ============================================================================

/// 将 [`ModProfileEditorView`] 格式化为确定性 LF 换行规范 RON 字符串。
#[must_use]
pub fn format_mod_profile_editor_view_ron(view: &ModProfileEditorView) -> String {
    let mut out = String::new();
    format_mod_profile_editor_view_ron_into(view, &mut out);
    out
}

/// 将 [`ModProfileEditorView`] 写入复用缓冲区 `out`（清空后输出确定性 LF RON）。
pub fn format_mod_profile_editor_view_ron_into(view: &ModProfileEditorView, out: &mut String) {
    out.clear();
    out.push_str("ModProfileEditorView(\n");

    out.push_str("    schema_version: ");
    push_u32_into(out, view.schema_version);
    out.push_str(",\n");

    out.push_str("    view_revision: ");
    push_u64_into(out, view.view_revision);
    out.push_str(",\n");

    out.push_str("    active_profile_id: ");
    push_ron_opt_str(out, view.active_profile_id.as_deref());
    out.push_str(",\n");

    out.push_str("    selected_profile_id: ");
    push_ron_opt_str(out, view.selected_profile_id.as_deref());
    out.push_str(",\n");

    out.push_str("    selected_total_mod_count: ");
    push_u32_into(out, view.selected_total_mod_count);
    out.push_str(",\n");

    out.push_str("    selected_visible_mod_count: ");
    push_u32_into(out, view.selected_visible_mod_count);
    out.push_str(",\n");

    out.push_str("    total_lockfile_diff_count: ");
    push_u32_into(out, view.total_lockfile_diff_count);
    out.push_str(",\n");

    out.push_str("    visible_lockfile_diff_count: ");
    push_u32_into(out, view.visible_lockfile_diff_count);
    out.push_str(",\n");

    out.push_str("    selected_lockfile_health: ");
    push_ron_str(out, view.selected_lockfile_health.as_str());
    out.push_str(",\n");

    out.push_str("    selected_has_unapplied_changes: ");
    push_bool_into(out, view.selected_has_unapplied_changes);
    out.push_str(",\n");

    out.push_str("    digest_blake3: ");
    push_ron_str(out, &view.digest_hex());
    out.push_str(",\n");

    out.push_str("    filter: ModProfileEditorFilter(\n");
    out.push_str("        min_severity: ");
    push_ron_opt_str(
        out,
        view.filter.min_severity.map(ModProfileDiffSeverity::as_str),
    );
    out.push_str(",\n");
    out.push_str("        diff_kind: ");
    push_ron_opt_str(out, view.filter.diff_kind.map(LockfileDiffKind::as_str));
    out.push_str(",\n");
    out.push_str("        enabled_only: ");
    push_bool_into(out, view.filter.enabled_only);
    out.push_str(",\n");
    out.push_str("        dirty_only: ");
    push_bool_into(out, view.filter.dirty_only);
    out.push_str(",\n");
    out.push_str("        keyword: ");
    push_ron_str(out, &view.filter.keyword);
    out.push_str(",\n    ),\n");

    out.push_str("    profiles: [");
    if !view.profiles.is_empty() {
        out.push('\n');
        for profile in &view.profiles {
            out.push_str("        ModProfileSummaryView(\n");
            out.push_str("            profile_id: ");
            push_ron_str(out, &profile.profile_id);
            out.push_str(",\n");
            out.push_str("            display_name: ");
            push_ron_str(out, &profile.display_name);
            out.push_str(",\n");
            out.push_str("            is_active: ");
            push_bool_into(out, profile.is_active);
            out.push_str(",\n");
            out.push_str("            is_selected: ");
            push_bool_into(out, profile.is_selected);
            out.push_str(",\n");
            out.push_str("            revision: ");
            push_u64_into(out, profile.revision);
            out.push_str(",\n");
            out.push_str("            total_mod_count: ");
            push_u32_into(out, profile.total_mod_count);
            out.push_str(",\n");
            out.push_str("            enabled_mod_count: ");
            push_u32_into(out, profile.enabled_mod_count);
            out.push_str(",\n");
            out.push_str("            disabled_mod_count: ");
            push_u32_into(out, profile.disabled_mod_count);
            out.push_str(",\n");
            out.push_str("            lockfile_health: ");
            push_ron_str(out, profile.lockfile_health.as_str());
            out.push_str(",\n");
            out.push_str("            drift_count: ");
            push_u32_into(out, profile.drift_count);
            out.push_str(",\n");
            out.push_str("            error_diff_count: ");
            push_u32_into(out, profile.error_diff_count);
            out.push_str(",\n");
            out.push_str("            warning_diff_count: ");
            push_u32_into(out, profile.warning_diff_count);
            out.push_str(",\n");
            out.push_str("            has_unapplied_changes: ");
            push_bool_into(out, profile.has_unapplied_changes);
            out.push_str(",\n");
            out.push_str("            profile_digest_blake3: ");
            push_ron_str(out, &profile.profile_digest_hex());
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n");

    out.push_str("    selected_mods: [");
    if !view.selected_mods.is_empty() {
        out.push('\n');
        for entry in &view.selected_mods {
            out.push_str("        ModProfileEntryView(\n");
            out.push_str("            mod_id: ");
            push_ron_str(out, &entry.mod_id);
            out.push_str(",\n");
            out.push_str("            display_name: ");
            push_ron_str(out, &entry.display_name);
            out.push_str(",\n");
            out.push_str("            version: ");
            push_ron_str(out, &entry.version);
            out.push_str(",\n");
            out.push_str("            content_digest_hex: ");
            push_ron_str(out, &entry.content_digest_hex);
            out.push_str(",\n");
            out.push_str("            enabled: ");
            push_bool_into(out, entry.enabled);
            out.push_str(",\n");
            out.push_str("            load_index: ");
            push_u32_into(out, entry.load_index);
            out.push_str(",\n");
            out.push_str("            is_dirty: ");
            push_bool_into(out, entry.is_dirty);
            out.push_str(",\n");
            out.push_str("            dependencies: ");
            push_str_set_ron(out, &entry.dependencies);
            out.push_str(",\n");
            out.push_str("            incompatibilities: ");
            push_str_set_ron(out, &entry.incompatibilities);
            out.push_str(",\n");
            out.push_str("            tags: ");
            push_str_set_ron(out, &entry.tags);
            out.push_str(",\n");
            out.push_str("            max_severity: ");
            push_ron_opt_str(out, entry.max_severity.map(ModProfileDiffSeverity::as_str));
            out.push_str(",\n");
            out.push_str("            badges: [");
            if !entry.badges.is_empty() {
                out.push('\n');
                for badge in &entry.badges {
                    out.push_str("                ModProfileEntryBadge(\n");
                    out.push_str("                    kind: ");
                    push_ron_str(out, badge.kind.as_str());
                    out.push_str(",\n");
                    out.push_str("                    severity: ");
                    push_ron_str(out, badge.severity.as_str());
                    out.push_str(",\n");
                    out.push_str("                    code: ");
                    push_ron_str(out, &badge.code);
                    out.push_str(",\n");
                    out.push_str("                    related_mod_id: ");
                    push_ron_opt_str(out, badge.related_mod_id.as_deref());
                    out.push_str(",\n                ),\n");
                }
                out.push_str("            ");
            }
            out.push_str("],\n        ),\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n");

    out.push_str("    lockfile_diffs: [");
    if !view.lockfile_diffs.is_empty() {
        out.push('\n');
        for diff in &view.lockfile_diffs {
            out.push_str("        LockfileDiffItemView(\n");
            out.push_str("            mod_id: ");
            push_ron_str(out, &diff.mod_id);
            out.push_str(",\n");
            out.push_str("            kind: ");
            push_ron_str(out, diff.kind.as_str());
            out.push_str(",\n");
            out.push_str("            severity: ");
            push_ron_str(out, diff.severity.as_str());
            out.push_str(",\n");
            out.push_str("            diagnostic_code: ");
            push_ron_str(out, &diff.diagnostic_code);
            out.push_str(",\n");
            out.push_str("            locked_version: ");
            push_ron_opt_str(out, diff.locked_version.as_deref());
            out.push_str(",\n");
            out.push_str("            current_version: ");
            push_ron_opt_str(out, diff.current_version.as_deref());
            out.push_str(",\n");
            out.push_str("            locked_digest_hex: ");
            push_ron_opt_str(out, diff.locked_digest_hex.as_deref());
            out.push_str(",\n");
            out.push_str("            current_digest_hex: ");
            push_ron_opt_str(out, diff.current_digest_hex.as_deref());
            out.push_str(",\n");
            out.push_str("            locked_load_index: ");
            push_ron_opt_u32(out, diff.locked_load_index);
            out.push_str(",\n");
            out.push_str("            current_load_index: ");
            push_ron_opt_u32(out, diff.current_load_index);
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n)\n");
}

// ============================================================================
// 严格 JSON / RON 解析与往返校验（等价于 #[serde(deny_unknown_fields)]）
// ============================================================================

/// 严格解析规范 JSON 为 [`ModProfileEditorView`] 并校验模式版本、未知字段与 BLAKE3 指纹。
pub fn parse_mod_profile_editor_view_json_strict(
    source: &str,
) -> Result<ModProfileEditorView, ModProfileEditorCodecError> {
    let mut parser = JsonParser::new(source);
    let root = parser.parse_value("ModProfileEditorView")?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(ModProfileEditorCodecError::SyntaxError {
            format: "json",
            offset: parser.pos,
            code: "E_UI_PROFILE_JSON_TRAILING_TOKENS",
        });
    }
    decode_view_value("json", root)
}

/// 严格解析规范 RON 为 [`ModProfileEditorView`] 并校验模式版本、未知字段与 BLAKE3 指纹。
pub fn parse_mod_profile_editor_view_ron_strict(
    source: &str,
) -> Result<ModProfileEditorView, ModProfileEditorCodecError> {
    let mut parser = RonParser::new(source);
    let root = parser.parse_value("ModProfileEditorView")?;
    parser.skip_ws_and_comments();
    if !parser.is_eof() {
        return Err(ModProfileEditorCodecError::SyntaxError {
            format: "ron",
            offset: parser.pos,
            code: "E_UI_PROFILE_RON_TRAILING_TOKENS",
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
) -> Result<ModProfileEditorView, ModProfileEditorCodecError> {
    const CTX: &str = "ModProfileEditorView";
    let mut fields = expect_map(format, CTX, root)?;

    let schema_version = take_u32(format, CTX, &mut fields, "schema_version")?;
    if schema_version != MOD_PROFILE_EDITOR_VIEW_SCHEMA_VERSION {
        return Err(ModProfileEditorCodecError::UnsupportedSchemaVersion {
            expected: MOD_PROFILE_EDITOR_VIEW_SCHEMA_VERSION,
            actual: schema_version,
        });
    }
    let view_revision = take_u64(format, CTX, &mut fields, "view_revision")?;
    let active_profile_id = take_opt_str(format, CTX, &mut fields, "active_profile_id")?;
    let selected_profile_id = take_opt_str(format, CTX, &mut fields, "selected_profile_id")?;
    let selected_total_mod_count = take_u32(format, CTX, &mut fields, "selected_total_mod_count")?;
    let selected_visible_mod_count =
        take_u32(format, CTX, &mut fields, "selected_visible_mod_count")?;
    let total_lockfile_diff_count =
        take_u32(format, CTX, &mut fields, "total_lockfile_diff_count")?;
    let visible_lockfile_diff_count =
        take_u32(format, CTX, &mut fields, "visible_lockfile_diff_count")?;

    let health_raw = take_str(format, CTX, &mut fields, "selected_lockfile_health")?;
    let selected_lockfile_health =
        LockfileHealth::from_str_strict(&health_raw).ok_or_else(|| {
            ModProfileEditorCodecError::InvalidValue {
                format,
                field: "selected_lockfile_health",
                value: health_raw,
            }
        })?;

    let selected_has_unapplied_changes =
        take_bool(format, CTX, &mut fields, "selected_has_unapplied_changes")?;

    let digest_hex = take_str(format, CTX, &mut fields, "digest_blake3")?;
    let digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| ModProfileEditorCodecError::InvalidValue {
            format,
            field: "digest_blake3",
            value: digest_hex,
        })?;

    let filter = decode_filter(format, take_field(format, CTX, &mut fields, "filter")?)?;

    let profiles_raw = expect_list(
        format,
        "profiles",
        take_field(format, CTX, &mut fields, "profiles")?,
    )?;
    let mut profiles = Vec::with_capacity(profiles_raw.len());
    for item in profiles_raw {
        profiles.push(decode_profile_summary(format, item)?);
    }

    let mods_raw = expect_list(
        format,
        "selected_mods",
        take_field(format, CTX, &mut fields, "selected_mods")?,
    )?;
    let mut selected_mods = Vec::with_capacity(mods_raw.len());
    for item in mods_raw {
        selected_mods.push(decode_mod_entry(format, item)?);
    }

    let diffs_raw = expect_list(
        format,
        "lockfile_diffs",
        take_field(format, CTX, &mut fields, "lockfile_diffs")?,
    )?;
    let mut lockfile_diffs = Vec::with_capacity(diffs_raw.len());
    for item in diffs_raw {
        lockfile_diffs.push(decode_lockfile_diff(format, item)?);
    }

    reject_unknown_fields(format, CTX, &fields)?;

    let view = ModProfileEditorView {
        schema_version,
        view_revision,
        active_profile_id,
        selected_profile_id,
        filter,
        profiles,
        selected_mods,
        selected_total_mod_count,
        selected_visible_mod_count,
        lockfile_diffs,
        total_lockfile_diff_count,
        visible_lockfile_diff_count,
        selected_lockfile_health,
        selected_has_unapplied_changes,
        digest_blake3,
    };

    let computed = view.compute_digest_blake3();
    if computed != view.digest_blake3 {
        return Err(ModProfileEditorCodecError::DigestMismatch {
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
) -> Result<ModProfileEditorFilter, ModProfileEditorCodecError> {
    const CTX: &str = "ModProfileEditorFilter";
    let mut fields = expect_map(format, CTX, val)?;
    let min_severity = match take_opt_str(format, CTX, &mut fields, "min_severity")? {
        Some(raw) => Some(
            ModProfileDiffSeverity::from_str_strict(&raw).ok_or_else(|| {
                ModProfileEditorCodecError::InvalidValue {
                    format,
                    field: "min_severity",
                    value: raw,
                }
            })?,
        ),
        None => None,
    };
    let diff_kind = match take_opt_str(format, CTX, &mut fields, "diff_kind")? {
        Some(raw) => Some(LockfileDiffKind::from_str_strict(&raw).ok_or_else(|| {
            ModProfileEditorCodecError::InvalidValue {
                format,
                field: "diff_kind",
                value: raw,
            }
        })?),
        None => None,
    };
    let enabled_only = take_bool(format, CTX, &mut fields, "enabled_only")?;
    let dirty_only = take_bool(format, CTX, &mut fields, "dirty_only")?;
    let keyword = take_str(format, CTX, &mut fields, "keyword")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(ModProfileEditorFilter {
        min_severity,
        diff_kind,
        enabled_only,
        dirty_only,
        keyword,
    })
}

fn decode_profile_summary(
    format: &'static str,
    val: WireValue,
) -> Result<ModProfileSummaryView, ModProfileEditorCodecError> {
    const CTX: &str = "ModProfileSummaryView";
    let mut fields = expect_map(format, CTX, val)?;
    let profile_id = take_str(format, CTX, &mut fields, "profile_id")?;
    let display_name = take_str(format, CTX, &mut fields, "display_name")?;
    let is_active = take_bool(format, CTX, &mut fields, "is_active")?;
    let is_selected = take_bool(format, CTX, &mut fields, "is_selected")?;
    let revision = take_u64(format, CTX, &mut fields, "revision")?;
    let total_mod_count = take_u32(format, CTX, &mut fields, "total_mod_count")?;
    let enabled_mod_count = take_u32(format, CTX, &mut fields, "enabled_mod_count")?;
    let disabled_mod_count = take_u32(format, CTX, &mut fields, "disabled_mod_count")?;
    let health_raw = take_str(format, CTX, &mut fields, "lockfile_health")?;
    let lockfile_health = LockfileHealth::from_str_strict(&health_raw).ok_or_else(|| {
        ModProfileEditorCodecError::InvalidValue {
            format,
            field: "lockfile_health",
            value: health_raw,
        }
    })?;
    let drift_count = take_u32(format, CTX, &mut fields, "drift_count")?;
    let error_diff_count = take_u32(format, CTX, &mut fields, "error_diff_count")?;
    let warning_diff_count = take_u32(format, CTX, &mut fields, "warning_diff_count")?;
    let has_unapplied_changes = take_bool(format, CTX, &mut fields, "has_unapplied_changes")?;
    let digest_hex = take_str(format, CTX, &mut fields, "profile_digest_blake3")?;
    let profile_digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| ModProfileEditorCodecError::InvalidValue {
            format,
            field: "profile_digest_blake3",
            value: digest_hex,
        })?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(ModProfileSummaryView {
        profile_id,
        display_name,
        is_active,
        is_selected,
        revision,
        total_mod_count,
        enabled_mod_count,
        disabled_mod_count,
        lockfile_health,
        drift_count,
        error_diff_count,
        warning_diff_count,
        has_unapplied_changes,
        profile_digest_blake3,
    })
}

fn decode_mod_entry(
    format: &'static str,
    val: WireValue,
) -> Result<ModProfileEntryView, ModProfileEditorCodecError> {
    const CTX: &str = "ModProfileEntryView";
    let mut fields = expect_map(format, CTX, val)?;
    let mod_id = take_str(format, CTX, &mut fields, "mod_id")?;
    let display_name = take_str(format, CTX, &mut fields, "display_name")?;
    let version = take_str(format, CTX, &mut fields, "version")?;
    let content_digest_hex = take_str(format, CTX, &mut fields, "content_digest_hex")?;
    let enabled = take_bool(format, CTX, &mut fields, "enabled")?;
    let load_index = take_u32(format, CTX, &mut fields, "load_index")?;
    let is_dirty = take_bool(format, CTX, &mut fields, "is_dirty")?;
    let dependencies = decode_str_set(
        format,
        "dependencies",
        take_field(format, CTX, &mut fields, "dependencies")?,
    )?;
    let incompatibilities = decode_str_set(
        format,
        "incompatibilities",
        take_field(format, CTX, &mut fields, "incompatibilities")?,
    )?;
    let tags = decode_str_set(
        format,
        "tags",
        take_field(format, CTX, &mut fields, "tags")?,
    )?;
    let max_severity = match take_opt_str(format, CTX, &mut fields, "max_severity")? {
        Some(raw) => Some(
            ModProfileDiffSeverity::from_str_strict(&raw).ok_or_else(|| {
                ModProfileEditorCodecError::InvalidValue {
                    format,
                    field: "max_severity",
                    value: raw,
                }
            })?,
        ),
        None => None,
    };
    let badges_raw = expect_list(
        format,
        "badges",
        take_field(format, CTX, &mut fields, "badges")?,
    )?;
    let mut badges = Vec::with_capacity(badges_raw.len());
    for item in badges_raw {
        badges.push(decode_entry_badge(format, item)?);
    }
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(ModProfileEntryView {
        mod_id,
        display_name,
        version,
        content_digest_hex,
        enabled,
        load_index,
        is_dirty,
        dependencies,
        incompatibilities,
        tags,
        badges,
        max_severity,
    })
}

fn decode_entry_badge(
    format: &'static str,
    val: WireValue,
) -> Result<ModProfileEntryBadge, ModProfileEditorCodecError> {
    const CTX: &str = "ModProfileEntryBadge";
    let mut fields = expect_map(format, CTX, val)?;
    let kind_raw = take_str(format, CTX, &mut fields, "kind")?;
    let kind = ModProfileEntryBadgeKind::from_str_strict(&kind_raw).ok_or_else(|| {
        ModProfileEditorCodecError::InvalidValue {
            format,
            field: "kind",
            value: kind_raw,
        }
    })?;
    let sev_raw = take_str(format, CTX, &mut fields, "severity")?;
    let severity = ModProfileDiffSeverity::from_str_strict(&sev_raw).ok_or_else(|| {
        ModProfileEditorCodecError::InvalidValue {
            format,
            field: "severity",
            value: sev_raw,
        }
    })?;
    let code = take_str(format, CTX, &mut fields, "code")?;
    let related_mod_id = take_opt_str(format, CTX, &mut fields, "related_mod_id")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(ModProfileEntryBadge {
        kind,
        severity,
        code,
        related_mod_id,
    })
}

fn decode_lockfile_diff(
    format: &'static str,
    val: WireValue,
) -> Result<LockfileDiffItemView, ModProfileEditorCodecError> {
    const CTX: &str = "LockfileDiffItemView";
    let mut fields = expect_map(format, CTX, val)?;
    let mod_id = take_str(format, CTX, &mut fields, "mod_id")?;
    let kind_raw = take_str(format, CTX, &mut fields, "kind")?;
    let kind = LockfileDiffKind::from_str_strict(&kind_raw).ok_or_else(|| {
        ModProfileEditorCodecError::InvalidValue {
            format,
            field: "kind",
            value: kind_raw,
        }
    })?;
    let sev_raw = take_str(format, CTX, &mut fields, "severity")?;
    let severity = ModProfileDiffSeverity::from_str_strict(&sev_raw).ok_or_else(|| {
        ModProfileEditorCodecError::InvalidValue {
            format,
            field: "severity",
            value: sev_raw,
        }
    })?;
    let diagnostic_code = take_str(format, CTX, &mut fields, "diagnostic_code")?;
    let locked_version = take_opt_str(format, CTX, &mut fields, "locked_version")?;
    let current_version = take_opt_str(format, CTX, &mut fields, "current_version")?;
    let locked_digest_hex = take_opt_str(format, CTX, &mut fields, "locked_digest_hex")?;
    let current_digest_hex = take_opt_str(format, CTX, &mut fields, "current_digest_hex")?;
    let locked_load_index = take_opt_u32(format, CTX, &mut fields, "locked_load_index")?;
    let current_load_index = take_opt_u32(format, CTX, &mut fields, "current_load_index")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(LockfileDiffItemView {
        mod_id,
        kind,
        severity,
        diagnostic_code,
        locked_version,
        current_version,
        locked_digest_hex,
        current_digest_hex,
        locked_load_index,
        current_load_index,
    })
}

fn decode_str_set(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<BTreeSet<String>, ModProfileEditorCodecError> {
    let list = expect_list(format, field, val)?;
    let mut set = BTreeSet::new();
    for item in list {
        set.insert(expect_str(format, field, item)?);
    }
    Ok(set)
}

fn reject_unknown_fields(
    format: &'static str,
    context: &'static str,
    fields: &BTreeMap<String, WireValue>,
) -> Result<(), ModProfileEditorCodecError> {
    if let Some(extra) = fields.keys().next() {
        return Err(ModProfileEditorCodecError::UnknownField {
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
) -> Result<WireValue, ModProfileEditorCodecError> {
    fields
        .remove(name)
        .ok_or(ModProfileEditorCodecError::MissingField {
            format,
            context,
            field: name,
        })
}

fn expect_map(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<BTreeMap<String, WireValue>, ModProfileEditorCodecError> {
    match val {
        WireValue::Map(map) => Ok(map),
        other => Err(ModProfileEditorCodecError::InvalidValue {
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
) -> Result<Vec<WireValue>, ModProfileEditorCodecError> {
    match val {
        WireValue::List(list) => Ok(list),
        other => Err(ModProfileEditorCodecError::InvalidValue {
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
) -> Result<String, ModProfileEditorCodecError> {
    match val {
        WireValue::Str(text) => Ok(text),
        other => Err(ModProfileEditorCodecError::InvalidValue {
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
) -> Result<u32, ModProfileEditorCodecError> {
    match val {
        WireValue::UInt(num) => {
            u32::try_from(num).map_err(|_| ModProfileEditorCodecError::InvalidValue {
                format,
                field,
                value: num.to_string(),
            })
        }
        other => Err(ModProfileEditorCodecError::InvalidValue {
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
) -> Result<String, ModProfileEditorCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_str(format, name, val)
}

fn take_opt_str(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Option<String>, ModProfileEditorCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Null => Ok(None),
        WireValue::Str(text) => Ok(Some(text)),
        other => Err(ModProfileEditorCodecError::InvalidValue {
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
) -> Result<u32, ModProfileEditorCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_u32(format, name, val)
}

fn take_opt_u32(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Option<u32>, ModProfileEditorCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Null => Ok(None),
        other => expect_u32(format, name, other).map(Some),
    }
}

fn take_u64(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<u64, ModProfileEditorCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::UInt(num) => Ok(num),
        other => Err(ModProfileEditorCodecError::InvalidValue {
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
) -> Result<bool, ModProfileEditorCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Bool(flag) => Ok(flag),
        other => Err(ModProfileEditorCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

// ============================================================================
// 零依赖严格 JSON / RON 解析器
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
    ) -> Result<WireValue, ModProfileEditorCodecError> {
        self.skip_ws();
        let Some(ch) = self.peek() else {
            return Err(ModProfileEditorCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_PROFILE_JSON_UNEXPECTED_EOF",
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
            _ => Err(ModProfileEditorCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_PROFILE_JSON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: WireValue,
    ) -> Result<WireValue, ModProfileEditorCodecError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(ModProfileEditorCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_PROFILE_JSON_INVALID_LITERAL",
            })
        }
    }

    fn parse_uint(&mut self) -> Result<u64, ModProfileEditorCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModProfileEditorCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_PROFILE_JSON_INVALID_NUMBER",
            }
        })?;
        slice
            .parse::<u64>()
            .map_err(|_| ModProfileEditorCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_PROFILE_JSON_NUMBER_OVERFLOW",
            })
    }

    fn parse_string(&mut self) -> Result<String, ModProfileEditorCodecError> {
        if self.peek() != Some(b'"') {
            return Err(ModProfileEditorCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_PROFILE_JSON_EXPECTED_STRING",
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
                        return Err(ModProfileEditorCodecError::SyntaxError {
                            format: "json",
                            offset: self.pos,
                            code: "E_UI_PROFILE_JSON_UNTERMINATED_ESCAPE",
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
                                ModProfileEditorCodecError::SyntaxError {
                                    format: "json",
                                    offset: self.pos,
                                    code: "E_UI_PROFILE_JSON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(ModProfileEditorCodecError::SyntaxError {
                                format: "json",
                                offset: self.pos,
                                code: "E_UI_PROFILE_JSON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(ModProfileEditorCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_PROFILE_JSON_UNESCAPED_CONTROL",
                    });
                }
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        ModProfileEditorCodecError::SyntaxError {
                            format: "json",
                            offset: start,
                            code: "E_UI_PROFILE_JSON_INVALID_UTF8",
                        }
                    })?;
                    let ch =
                        rest.chars()
                            .next()
                            .ok_or(ModProfileEditorCodecError::SyntaxError {
                                format: "json",
                                offset: start,
                                code: "E_UI_PROFILE_JSON_INVALID_UTF8",
                            })?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(ModProfileEditorCodecError::SyntaxError {
            format: "json",
            offset: self.pos,
            code: "E_UI_PROFILE_JSON_UNTERMINATED_STRING",
        })
    }

    fn parse_hex4(&mut self) -> Result<u16, ModProfileEditorCodecError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(ModProfileEditorCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_PROFILE_JSON_SHORT_UNICODE",
            });
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| {
            ModProfileEditorCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_PROFILE_JSON_INVALID_UNICODE",
            }
        })?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| ModProfileEditorCodecError::SyntaxError {
            format: "json",
            offset: self.pos,
            code: "E_UI_PROFILE_JSON_INVALID_UNICODE",
        })
    }

    fn parse_array(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModProfileEditorCodecError> {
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
                    return Err(ModProfileEditorCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_PROFILE_JSON_EXPECTED_ARRAY_DELIM",
                    });
                }
            }
        }
    }

    fn parse_object(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModProfileEditorCodecError> {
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
                return Err(ModProfileEditorCodecError::SyntaxError {
                    format: "json",
                    offset: self.pos,
                    code: "E_UI_PROFILE_JSON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModProfileEditorCodecError::DuplicateField {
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
                    return Err(ModProfileEditorCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_PROFILE_JSON_EXPECTED_OBJECT_DELIM",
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
    ) -> Result<WireValue, ModProfileEditorCodecError> {
        self.skip_ws_and_comments();
        let Some(ch) = self.peek() else {
            return Err(ModProfileEditorCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_PROFILE_RON_UNEXPECTED_EOF",
            });
        };
        match ch {
            b'(' => self.parse_struct_body(context),
            b'[' => self.parse_list(context),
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
                            return Err(ModProfileEditorCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_PROFILE_RON_EXPECTED_SOME_LPAREN",
                            });
                        }
                        self.pos += 1;
                        let inner = self.parse_value(context)?;
                        self.skip_ws_and_comments();
                        if self.peek() != Some(b')') {
                            return Err(ModProfileEditorCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_PROFILE_RON_EXPECTED_SOME_RPAREN",
                            });
                        }
                        self.pos += 1;
                        Ok(inner)
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct_body(context)
                        } else {
                            Err(ModProfileEditorCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_PROFILE_RON_UNEXPECTED_IDENT",
                            })
                        }
                    }
                }
            }
            _ => Err(ModProfileEditorCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_PROFILE_RON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, ModProfileEditorCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModProfileEditorCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_PROFILE_RON_EXPECTED_IDENT",
            });
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| ModProfileEditorCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_PROFILE_RON_INVALID_UTF8",
            })
    }

    fn parse_uint(&mut self) -> Result<u64, ModProfileEditorCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModProfileEditorCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_PROFILE_RON_INVALID_NUMBER",
            }
        })?;
        slice
            .parse::<u64>()
            .map_err(|_| ModProfileEditorCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_PROFILE_RON_NUMBER_OVERFLOW",
            })
    }

    fn parse_string(&mut self) -> Result<String, ModProfileEditorCodecError> {
        if self.peek() != Some(b'"') {
            return Err(ModProfileEditorCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_PROFILE_RON_EXPECTED_STRING",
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
                        return Err(ModProfileEditorCodecError::SyntaxError {
                            format: "ron",
                            offset: self.pos,
                            code: "E_UI_PROFILE_RON_UNTERMINATED_ESCAPE",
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
                                return Err(ModProfileEditorCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_PROFILE_RON_INVALID_UNICODE",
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
                                return Err(ModProfileEditorCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_PROFILE_RON_INVALID_UNICODE",
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                                .map_err(|_| ModProfileEditorCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_PROFILE_RON_INVALID_UNICODE",
                                })?;
                            self.pos += 1;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                ModProfileEditorCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_PROFILE_RON_INVALID_UNICODE",
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or(
                                ModProfileEditorCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_PROFILE_RON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(ModProfileEditorCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_PROFILE_RON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        ModProfileEditorCodecError::SyntaxError {
                            format: "ron",
                            offset: start,
                            code: "E_UI_PROFILE_RON_INVALID_UTF8",
                        }
                    })?;
                    let ch =
                        rest.chars()
                            .next()
                            .ok_or(ModProfileEditorCodecError::SyntaxError {
                                format: "ron",
                                offset: start,
                                code: "E_UI_PROFILE_RON_INVALID_UTF8",
                            })?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(ModProfileEditorCodecError::SyntaxError {
            format: "ron",
            offset: self.pos,
            code: "E_UI_PROFILE_RON_UNTERMINATED_STRING",
        })
    }

    fn parse_list(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModProfileEditorCodecError> {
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
                    return Err(ModProfileEditorCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_PROFILE_RON_EXPECTED_LIST_DELIM",
                    });
                }
            }
        }
    }

    fn parse_struct_body(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModProfileEditorCodecError> {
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
                return Err(ModProfileEditorCodecError::SyntaxError {
                    format: "ron",
                    offset: self.pos,
                    code: "E_UI_PROFILE_RON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(field.clone(), value).is_some() {
                return Err(ModProfileEditorCodecError::DuplicateField {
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
                    return Err(ModProfileEditorCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_PROFILE_RON_EXPECTED_STRUCT_DELIM",
                    });
                }
            }
        }
    }
}

// ============================================================================
// 格式化辅助函数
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

fn push_json_opt_u32(out: &mut String, value: Option<u32>) {
    match value {
        Some(num) => push_u32_into(out, num),
        None => out.push_str("null"),
    }
}

fn push_str_set_json(out: &mut String, values: &BTreeSet<String>) {
    out.push('[');
    for (idx, value) in values.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, value);
    }
    out.push(']');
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

fn push_ron_opt_u32(out: &mut String, value: Option<u32>) {
    match value {
        Some(num) => {
            out.push_str("Some(");
            push_u32_into(out, num);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn push_str_set_ron(out: &mut String, values: &BTreeSet<String>) {
    out.push('[');
    for (idx, value) in values.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, value);
    }
    out.push(']');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profiles() -> Vec<ModProfileInput> {
        vec![
            ModProfileInput::new("profile_default", "Default Campaign")
                .with_active(true)
                .with_revision(3)
                .with_mod(
                    ModProfileModInput::new("core.base", "Core Base", "1.0.0", "aaaa1111")
                        .with_load_order(10)
                        .with_tag("core"),
                )
                .with_mod(
                    ModProfileModInput::new("ui.hud", "Tactical HUD", "2.0.0", "bbbb2222")
                        .with_load_order(20)
                        .with_dependency("core.base")
                        .with_tag("ui"),
                )
                .with_lockfile_entries(vec![
                    ModLockfileEntryInput::new("core.base", "1.0.0", "aaaa1111", 0),
                    ModLockfileEntryInput::new("ui.hud", "2.0.0", "bbbb2222", 1),
                ]),
            ModProfileInput::new("profile_hardcore", "Hardcore Overhaul")
                .with_revision(5)
                .with_mod(
                    ModProfileModInput::new("core.base", "Core Base", "1.1.0", "deadbeef")
                        .with_load_order(20)
                        .with_tag("core"),
                )
                .with_mod(
                    ModProfileModInput::new("combat.ai", "Smarter AI", "0.9.0", "cccc3333")
                        .with_load_order(10)
                        .with_dependency("core.base")
                        .with_tag("combat"),
                )
                .with_lockfile_entries(vec![
                    ModLockfileEntryInput::new("core.base", "1.0.0", "aaaa1111", 0),
                    ModLockfileEntryInput::new("removed.pack", "1.0.0", "eeee5555", 1),
                ]),
        ]
    }

    #[test]
    fn profile_switch_and_lockfile_diff_projection_work() {
        let mut vm = ModProfileEditorViewModel::from_profiles(&sample_profiles()).expect("build");
        let view = vm.project_view();
        assert_eq!(view.active_profile_id.as_deref(), Some("profile_default"));
        assert_eq!(view.selected_profile_id.as_deref(), Some("profile_default"));
        assert_eq!(view.selected_lockfile_health, LockfileHealth::Clean);
        assert_eq!(view.total_lockfile_diff_count, 0);

        let switched = vm
            .dispatch(ModProfileEditorAction::SelectProfile {
                profile_id: "profile_hardcore".to_owned(),
            })
            .expect("select hardcore");
        assert_eq!(
            switched.view.selected_lockfile_health,
            LockfileHealth::IntegrityError
        );
        assert!(
            switched
                .view
                .lockfile_diffs
                .iter()
                .any(|d| d.kind == LockfileDiffKind::DigestTampered)
        );
        assert!(
            switched
                .view
                .lockfile_diffs
                .iter()
                .any(|d| d.kind == LockfileDiffKind::MissingInCurrent)
        );
        assert!(
            switched
                .view
                .lockfile_diffs
                .iter()
                .any(|d| d.kind == LockfileDiffKind::UnregisteredInLockfile)
        );
    }

    #[test]
    fn reorder_bounds_and_roundtrip_are_enforced() {
        let mut vm = ModProfileEditorViewModel::from_profiles(&sample_profiles()).expect("build");
        assert!(matches!(
            vm.dispatch(ModProfileEditorAction::MoveModUp {
                mod_id: "core.base".to_owned(),
            }),
            Err(ModProfileEditorError::IndexOutOfBounds {
                diagnostic_code: "E_UI_PROFILE_MOVE_UP_UNDERFLOW",
                ..
            })
        ));
        assert!(matches!(
            vm.dispatch(ModProfileEditorAction::ReorderMod {
                mod_id: "core.base".to_owned(),
                target_index: 9,
            }),
            Err(ModProfileEditorError::IndexOutOfBounds {
                diagnostic_code: "E_UI_PROFILE_REORDER_OUT_OF_BOUNDS",
                ..
            })
        ));

        let view = vm.project_view();
        let json = view.to_json();
        let ron = view.to_ron();
        assert_eq!(
            parse_mod_profile_editor_view_json_strict(&json).expect("json roundtrip"),
            view
        );
        assert_eq!(
            parse_mod_profile_editor_view_ron_strict(&ron).expect("ron roundtrip"),
            view
        );
    }
}

//! 确定性 UI 层 Mod 加载顺序管理、冲突标记聚合与草稿事务视图模型。
//!
//! 面向 Spec #293（Mod 生态与交互管理）的非渲染视图状态层，提供纯整数、跨平台确定性的状态与事务管理：
//! - 确定性 Mod 列表视图状态：支持启用/禁用切换、上移/下移/置顶/置底/指定索引重排，以及按状态、冲突级别与关键词筛选；
//! - 冲突标记与徽章聚合：自动识别依赖缺失、依赖被禁用、依赖加载顺序倒置、自依赖、声明不兼容以及启用 Mod 间的资源覆写冲突；
//! - 草稿编辑与事务提交/回滚模型：`begin_draft` / `apply_edit` / `diff_against_committed` / `commit` / `discard`，产出规范变更集与热重载/重启需求；
//! - 域隔离 BLAKE3 状态指纹与复用缓冲区（`*_into`）规范 LF JSON 导出，确保跨输入顺序与缓冲复用逐字节一致。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::Blake3Hasher;

/// Mod 管理视图快照与草稿差分导出 JSON 的模式版本号。
pub const MOD_MANAGER_VIEW_SCHEMA_VERSION: u32 = 1;

/// [`ModManagerViewState`] 状态哈希的 BLAKE3 域隔离前缀。
pub const MOD_MANAGER_STATE_DIGEST_DOMAIN: &str = "unbound-engine-ui.mod-manager-state.v1";

/// [`ModManagerViewSnapshot`] 视图快照指纹的 BLAKE3 域隔离前缀。
pub const MOD_MANAGER_SNAPSHOT_DIGEST_DOMAIN: &str = "unbound-engine-ui.mod-manager-snapshot.v1";

/// [`ModDraftDiff`] 草稿差分指纹的 BLAKE3 域隔离前缀。
pub const MOD_MANAGER_DIFF_DIGEST_DOMAIN: &str = "unbound-engine-ui.mod-manager-diff.v1";

/// Mod 变更生效所需的运行时重载级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModReloadPolicy {
    /// 仅元数据变更，无需运行时重载或重启。
    None,
    /// 支持运行时热重载（如 UI、资源表、脚本覆写）。
    #[default]
    HotReload,
    /// 涉及核心结构或原生扩展，必须重启引擎后生效。
    FullRestart,
}

impl ModReloadPolicy {
    /// 返回用于 JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::HotReload => "hot_reload",
            Self::FullRestart => "full_restart",
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::None => 0,
            Self::HotReload => 1,
            Self::FullRestart => 2,
        }
    }

    /// 合并两个重载需求，取更严格的级别。
    #[must_use]
    pub const fn max_requirement(self, other: Self) -> Self {
        if self.discriminant() >= other.discriminant() {
            self
        } else {
            other
        }
    }
}

/// Mod 冲突徽章与标记的严重级别（按 `None < Info < Warning < Error` 递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModConflictSeverity {
    /// 无冲突。
    #[default]
    None,
    /// 提示级信息。
    Info,
    /// 告警级冲突（例如加载顺序倒置或资源键覆写冲突）。
    Warning,
    /// 阻断级错误（例如缺失依赖、依赖未启用、自依赖或不兼容 Mod 同时启用）。
    Error,
}

impl ModConflictSeverity {
    /// 返回小写级别字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }
}

/// Mod 冲突标记分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModConflictKind {
    /// 声明的必选依赖未安装。
    MissingDependency,
    /// 声明的必选依赖已安装但处于禁用状态。
    DisabledDependency,
    /// 声明的必选依赖已启用，但排在当前 Mod 之后加载。
    LoadOrderDependencyViolation,
    /// 多个已启用 Mod 覆写了相同的资源或配置键。
    OverrideConflict,
    /// 与另一个已启用 Mod 存在不兼容声明。
    IncompatibleMod,
    /// Mod 将自身列为依赖。
    SelfDependency,
}

impl ModConflictKind {
    /// 按规范顺序排列的全部冲突分类列表。
    pub const ALL: [Self; 6] = [
        Self::MissingDependency,
        Self::DisabledDependency,
        Self::LoadOrderDependencyViolation,
        Self::OverrideConflict,
        Self::IncompatibleMod,
        Self::SelfDependency,
    ];

    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingDependency => "E_UI_MOD_MISSING_DEPENDENCY",
            Self::DisabledDependency => "E_UI_MOD_DISABLED_DEPENDENCY",
            Self::LoadOrderDependencyViolation => "W_UI_MOD_DEPENDENCY_ORDER",
            Self::OverrideConflict => "W_UI_MOD_OVERRIDE_CONFLICT",
            Self::IncompatibleMod => "E_UI_MOD_INCOMPATIBLE",
            Self::SelfDependency => "E_UI_MOD_SELF_DEPENDENCY",
        }
    }

    /// 返回用于 JSON 导出的小写蛇形名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingDependency => "missing_dependency",
            Self::DisabledDependency => "disabled_dependency",
            Self::LoadOrderDependencyViolation => "load_order_dependency_violation",
            Self::OverrideConflict => "override_conflict",
            Self::IncompatibleMod => "incompatible_mod",
            Self::SelfDependency => "self_dependency",
        }
    }

    /// 返回该冲突分类对应的默认严重级别。
    #[must_use]
    pub const fn severity(self) -> ModConflictSeverity {
        match self {
            Self::MissingDependency
            | Self::DisabledDependency
            | Self::IncompatibleMod
            | Self::SelfDependency => ModConflictSeverity::Error,
            Self::LoadOrderDependencyViolation | Self::OverrideConflict => {
                ModConflictSeverity::Warning
            }
        }
    }

    /// 返回用于 BLAKE3 哈希与规范排序的稳定判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::MissingDependency => 1,
            Self::DisabledDependency => 2,
            Self::LoadOrderDependencyViolation => 3,
            Self::OverrideConflict => 4,
            Self::IncompatibleMod => 5,
            Self::SelfDependency => 6,
        }
    }
}

/// 按启用与脏状态筛选 Mod 列表的条件。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModStatusFilter {
    /// 显示全部 Mod。
    #[default]
    All,
    /// 仅显示已启用的 Mod。
    EnabledOnly,
    /// 仅显示已禁用的 Mod。
    DisabledOnly,
    /// 仅显示草稿中相对已提交状态发生变化的 Mod。
    DirtyOnly,
}

impl ModStatusFilter {
    /// 返回小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::EnabledOnly => "enabled_only",
            Self::DisabledOnly => "disabled_only",
            Self::DirtyOnly => "dirty_only",
        }
    }

    /// 返回稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::All => 0,
            Self::EnabledOnly => 1,
            Self::DisabledOnly => 2,
            Self::DirtyOnly => 3,
        }
    }
}

/// 按冲突严重级别筛选 Mod 列表的条件。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModConflictLevelFilter {
    /// 不限冲突状态。
    #[default]
    Any,
    /// 仅显示无冲突的 Mod。
    CleanOnly,
    /// 仅显示存在任意冲突（`Info` 及以上）的 Mod。
    AnyConflict,
    /// 仅显示存在 `Warning` 及以上冲突的 Mod。
    WarningOrHigher,
    /// 仅显示存在 `Error` 级冲突的 Mod。
    ErrorOnly,
}

impl ModConflictLevelFilter {
    /// 返回小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::CleanOnly => "clean_only",
            Self::AnyConflict => "any_conflict",
            Self::WarningOrHigher => "warning_or_higher",
            Self::ErrorOnly => "error_only",
        }
    }

    /// 返回稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Any => 0,
            Self::CleanOnly => 1,
            Self::AnyConflict => 2,
            Self::WarningOrHigher => 3,
            Self::ErrorOnly => 4,
        }
    }

    /// 判断给定的最高冲突严重级别是否满足当前筛选条件。
    #[must_use]
    pub const fn matches(self, severity: ModConflictSeverity) -> bool {
        match self {
            Self::Any => true,
            Self::CleanOnly => matches!(severity, ModConflictSeverity::None),
            Self::AnyConflict => !matches!(severity, ModConflictSeverity::None),
            Self::WarningOrHigher => {
                matches!(
                    severity,
                    ModConflictSeverity::Warning | ModConflictSeverity::Error
                )
            }
            Self::ErrorOnly => matches!(severity, ModConflictSeverity::Error),
        }
    }
}

/// Mod 列表筛选条件组合。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModListFilter {
    /// 启用/禁用/脏状态筛选条件。
    pub status: ModStatusFilter,
    /// 冲突级别筛选条件。
    pub conflict_level: ModConflictLevelFilter,
    /// 关键词筛选（不区分大小写匹配 `mod_id`、`display_name`、`author`、`version` 与 `tags`）。
    pub keyword: String,
}

impl ModListFilter {
    /// 创建默认筛选器（不过滤任何条目）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置状态筛选条件。
    #[must_use]
    pub const fn with_status(mut self, status: ModStatusFilter) -> Self {
        self.status = status;
        self
    }

    /// 设置冲突级别筛选条件。
    #[must_use]
    pub const fn with_conflict_level(mut self, conflict_level: ModConflictLevelFilter) -> Self {
        self.conflict_level = conflict_level;
        self
    }

    /// 设置关键词筛选条件。
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.keyword = keyword.into();
        self
    }
}

/// 单个 Mod 的静态元数据与初始配置描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModEntryDescriptor {
    /// Mod 全局唯一标识符。
    pub mod_id: String,
    /// 面向 UI 展示的 Mod 名称。
    pub display_name: String,
    /// 语义化版本号字符串。
    pub version: String,
    /// 作者名称。
    pub author: String,
    /// 初始启用状态。
    pub enabled: bool,
    /// 初始加载顺序提示值（越小越靠前，用于规范化无序输入）。
    pub load_order_hint: u32,
    /// 该 Mod 发生变更时的默认重载需求策略。
    pub reload_policy: ModReloadPolicy,
    /// 声明的必选依赖 `mod_id` 集合。
    pub dependencies: BTreeSet<String>,
    /// 声明的不兼容 `mod_id` 集合。
    pub incompatibilities: BTreeSet<String>,
    /// 声明覆写的资源/配置键集合。
    pub override_keys: BTreeSet<String>,
    /// 分类与检索标签集合。
    pub tags: BTreeSet<String>,
}

impl ModEntryDescriptor {
    /// 创建基础 Mod 描述符（默认启用、`HotReload` 策略、`load_order_hint = 0`）。
    #[must_use]
    pub fn new(
        mod_id: impl Into<String>,
        display_name: impl Into<String>,
        version: impl Into<String>,
    ) -> Self {
        Self {
            mod_id: mod_id.into(),
            display_name: display_name.into(),
            version: version.into(),
            author: String::new(),
            enabled: true,
            load_order_hint: 0,
            reload_policy: ModReloadPolicy::HotReload,
            dependencies: BTreeSet::new(),
            incompatibilities: BTreeSet::new(),
            override_keys: BTreeSet::new(),
            tags: BTreeSet::new(),
        }
    }

    /// 设置作者名称。
    #[must_use]
    pub fn with_author(mut self, author: impl Into<String>) -> Self {
        self.author = author.into();
        self
    }

    /// 设置初始启用状态。
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// 设置初始加载顺序提示值。
    #[must_use]
    pub const fn with_load_order_hint(mut self, load_order_hint: u32) -> Self {
        self.load_order_hint = load_order_hint;
        self
    }

    /// 设置重载策略。
    #[must_use]
    pub const fn with_reload_policy(mut self, reload_policy: ModReloadPolicy) -> Self {
        self.reload_policy = reload_policy;
        self
    }

    /// 添加单个必选依赖。
    #[must_use]
    pub fn with_dependency(mut self, dep_id: impl Into<String>) -> Self {
        self.dependencies.insert(dep_id.into());
        self
    }

    /// 批量添加必选依赖。
    #[must_use]
    pub fn with_dependencies<I, S>(mut self, deps: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for dep in deps {
            self.dependencies.insert(dep.into());
        }
        self
    }

    /// 添加单个不兼容 Mod 声明。
    #[must_use]
    pub fn with_incompatibility(mut self, mod_id: impl Into<String>) -> Self {
        self.incompatibilities.insert(mod_id.into());
        self
    }

    /// 批量添加不兼容 Mod 声明。
    #[must_use]
    pub fn with_incompatibilities<I, S>(mut self, mods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for item in mods {
            self.incompatibilities.insert(item.into());
        }
        self
    }

    /// 添加单个覆写资源/配置键。
    #[must_use]
    pub fn with_override_key(mut self, key: impl Into<String>) -> Self {
        self.override_keys.insert(key.into());
        self
    }

    /// 批量添加覆写资源/配置键。
    #[must_use]
    pub fn with_override_keys<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for key in keys {
            self.override_keys.insert(key.into());
        }
        self
    }

    /// 添加单个检索标签。
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }

    /// 批量添加检索标签。
    #[must_use]
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for tag in tags {
            self.tags.insert(tag.into());
        }
        self
    }
}

/// 草稿模式下支持的 Mod 列表编辑指令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModEditOp {
    /// 显式设置目标 Mod 的启用状态。
    SetEnabled { mod_id: String, enabled: bool },
    /// 切换目标 Mod 的启用状态。
    ToggleEnabled { mod_id: String },
    /// 将目标 Mod 在加载顺序中上移一位（索引减 1）。
    MoveUp { mod_id: String },
    /// 将目标 Mod 在加载顺序中下移一位（索引加 1）。
    MoveDown { mod_id: String },
    /// 将目标 Mod 置顶（移动至索引 0）。
    MoveToTop { mod_id: String },
    /// 将目标 Mod 置底（移动至末尾）。
    MoveToBottom { mod_id: String },
    /// 将目标 Mod 移动至指定索引位置。
    MoveToIndex { mod_id: String, target_index: usize },
}

/// 草稿编辑或事务提交时可能返回的错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModEditError {
    /// 当前未开启草稿事务（需先调用 `begin_draft`）。
    NoActiveDraft,
    /// 目标 Mod 不存在于视图目录中。
    ModNotFound(String),
    /// 目标重排索引越界。
    IndexOutOfBounds { index: usize, len: usize },
}

impl fmt::Display for ModEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoActiveDraft => write!(f, "no active mod manager draft transaction"),
            Self::ModNotFound(mod_id) => write!(f, "mod not found in view state: {mod_id}"),
            Self::IndexOutOfBounds { index, len } => {
                write!(f, "target load index {index} out of bounds for len {len}")
            }
        }
    }
}

impl std::error::Error for ModEditError {}

/// 单条 Mod 冲突诊断标记。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModConflictMarker {
    /// 产生该冲突标记的 Mod ID。
    pub mod_id: String,
    /// 冲突分类。
    pub kind: ModConflictKind,
    /// 冲突严重级别。
    pub severity: ModConflictSeverity,
    /// 关联的对端或依赖 Mod ID（若适用）。
    pub related_mod_id: Option<String>,
    /// 冲突的资源或配置键（覆写冲突时提供）。
    pub resource_key: Option<String>,
    /// 确定性可读说明。
    pub detail: String,
}

impl ModConflictMarker {
    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

/// 单个 Mod 条目的冲突徽章聚合结果。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModConflictBadge {
    /// 最高冲突严重级别。
    pub max_severity: ModConflictSeverity,
    /// 该 Mod 关联的冲突标记总数。
    pub total_count: usize,
    /// `Error` 级冲突数量。
    pub error_count: usize,
    /// `Warning` 级冲突数量。
    pub warning_count: usize,
    /// `Info` 级冲突数量。
    pub info_count: usize,
    /// 按冲突分类统计的计数映射。
    pub counts_by_kind: BTreeMap<ModConflictKind, usize>,
}

impl ModConflictBadge {
    /// 若该 Mod 没有任何冲突标记，返回 `true`。
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.total_count == 0
    }
}

/// 全局 Mod 列表的冲突汇总信息。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModConflictSummary {
    /// 全局最高冲突严重级别。
    pub max_severity: ModConflictSeverity,
    /// 全局冲突标记总数。
    pub total_markers: usize,
    /// 全局 `Error` 级冲突数量。
    pub error_count: usize,
    /// 全局 `Warning` 级冲突数量。
    pub warning_count: usize,
    /// 全局 `Info` 级冲突数量。
    pub info_count: usize,
    /// 受影响的 Mod 数量（至少存在 1 条冲突标记）。
    pub affected_mod_count: usize,
    /// 按冲突分类统计的全局计数映射。
    pub counts_by_kind: BTreeMap<ModConflictKind, usize>,
}

impl ModConflictSummary {
    /// 若全局不存在任何冲突标记，返回 `true`。
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.total_markers == 0
    }
}

/// 视图快照中的单个 Mod 渲染/展示条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModViewItem {
    /// Mod 全局唯一标识符。
    pub mod_id: String,
    /// 展示名称。
    pub display_name: String,
    /// 版本号。
    pub version: String,
    /// 作者。
    pub author: String,
    /// 当前加载顺序索引（从 0 开始）。
    pub load_index: usize,
    /// 当前启用状态。
    pub enabled: bool,
    /// 重载需求策略。
    pub reload_policy: ModReloadPolicy,
    /// 相对已提交状态是否发生变更。
    pub is_dirty: bool,
    /// 该 Mod 的冲突徽章聚合结果。
    pub badge: ModConflictBadge,
    /// 该 Mod 的完整冲突标记列表（已按规范顺序排序）。
    pub conflicts: Vec<ModConflictMarker>,
    /// 声明的必选依赖集合。
    pub dependencies: BTreeSet<String>,
    /// 声明的不兼容集合。
    pub incompatibilities: BTreeSet<String>,
    /// 声明的覆写键集合。
    pub override_keys: BTreeSet<String>,
    /// 检索标签集合。
    pub tags: BTreeSet<String>,
}

/// 经筛选与冲突聚合后的确定性 Mod 管理视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManagerViewSnapshot {
    /// JSON 导出模式版本号。
    pub schema_version: u32,
    /// 当前已提交状态修订号。
    pub committed_revision: u64,
    /// 当前是否处于草稿编辑模式。
    pub has_active_draft: bool,
    /// 草稿相对已提交状态是否存在未提交差异。
    pub is_dirty: bool,
    /// 生成此快照时使用的筛选条件。
    pub filter: ModListFilter,
    /// 目录中的 Mod 总数。
    pub total_mod_count: usize,
    /// 当前已启用的 Mod 数量。
    pub enabled_mod_count: usize,
    /// 当前已禁用的 Mod 数量。
    pub disabled_mod_count: usize,
    /// 通过筛选后可见的 Mod 数量。
    pub visible_mod_count: usize,
    /// 全局冲突汇总（基于完整活动列表计算，不受筛选折叠影响）。
    pub conflict_summary: ModConflictSummary,
    /// 若立即提交当前草稿，所需的最高重载级别。
    pub pending_reload_requirement: ModReloadPolicy,
    /// 可见 Mod 条目列表（按当前加载顺序排列）。
    pub items: Vec<ModViewItem>,
    /// 域隔离 BLAKE3 快照指纹。
    pub digest_blake3: [u8; 32],
}

impl ModManagerViewSnapshot {
    /// 返回 [`Self::digest_blake3`] 的 64 位小写十六进制字符串。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.digest_blake3)
    }

    /// 复用缓冲区 `out` 写入 64 位小写十六进制快照指纹。
    pub fn digest_hex_into(&self, out: &mut String) {
        write_hex_32_into(out, &self.digest_blake3);
    }

    /// 导出确定性 LF 换行 JSON 字符串。
    #[must_use]
    pub fn to_json(&self) -> String {
        format_mod_manager_snapshot_json(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行 JSON。
    pub fn to_json_into(&self, out: &mut String) {
        format_mod_manager_snapshot_json_into(self, out);
    }

    fn compute_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(MOD_MANAGER_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.committed_revision);
        hasher.write_bool(self.has_active_draft);
        hasher.write_bool(self.is_dirty);
        hasher.write_u32(self.filter.status.discriminant());
        hasher.write_u32(self.filter.conflict_level.discriminant());
        hasher.write_str(&self.filter.keyword);
        hasher.write_u64(self.total_mod_count as u64);
        hasher.write_u64(self.enabled_mod_count as u64);
        hasher.write_u64(self.disabled_mod_count as u64);
        hasher.write_u64(self.visible_mod_count as u64);
        write_conflict_summary_hash(&mut hasher, &self.conflict_summary);
        hasher.write_u32(self.pending_reload_requirement.discriminant());

        hasher.write_u64(self.items.len() as u64);
        for item in &self.items {
            hasher.write_str(&item.mod_id);
            hasher.write_str(&item.display_name);
            hasher.write_str(&item.version);
            hasher.write_str(&item.author);
            hasher.write_u64(item.load_index as u64);
            hasher.write_bool(item.enabled);
            hasher.write_u32(item.reload_policy.discriminant());
            hasher.write_bool(item.is_dirty);
            write_conflict_badge_hash(&mut hasher, &item.badge);
            hasher.write_u64(item.conflicts.len() as u64);
            for marker in &item.conflicts {
                write_conflict_marker_hash(&mut hasher, marker);
            }
            write_str_set_hash(&mut hasher, &item.dependencies);
            write_str_set_hash(&mut hasher, &item.incompatibilities);
            write_str_set_hash(&mut hasher, &item.override_keys);
            write_str_set_hash(&mut hasher, &item.tags);
        }

        self.digest_blake3 = hasher.finalize();
    }
}

/// 单个 Mod 相对已提交状态的变更类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModChangeKind {
    /// 从禁用变为启用（加载位置不变）。
    Enabled,
    /// 从启用变为禁用（加载位置不变）。
    Disabled,
    /// 启用状态不变，但加载顺序索引发生变化。
    Reordered,
    /// 同时变为启用且加载顺序索引发生变化。
    EnabledAndReordered,
    /// 同时变为禁用且加载顺序索引发生变化。
    DisabledAndReordered,
}

impl ModChangeKind {
    /// 返回小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Reordered => "reordered",
            Self::EnabledAndReordered => "enabled_and_reordered",
            Self::DisabledAndReordered => "disabled_and_reordered",
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Enabled => 1,
            Self::Disabled => 2,
            Self::Reordered => 3,
            Self::EnabledAndReordered => 4,
            Self::DisabledAndReordered => 5,
        }
    }
}

/// 草稿与已提交状态之间的单条 Mod 变更记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModChangeEntry {
    /// 发生变更的 Mod ID。
    pub mod_id: String,
    /// 变更类别。
    pub kind: ModChangeKind,
    /// 已提交状态下的启用标记。
    pub committed_enabled: bool,
    /// 草稿状态下的启用标记。
    pub draft_enabled: bool,
    /// 已提交状态下的加载顺序索引。
    pub committed_index: usize,
    /// 草稿状态下的加载顺序索引。
    pub draft_index: usize,
    /// 该 Mod 对应的重载需求策略。
    pub reload_policy: ModReloadPolicy,
}

/// 草稿相对已提交状态的确定性差分结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDraftDiff {
    /// JSON 导出模式版本号。
    pub schema_version: u32,
    /// 基准已提交修订号。
    pub committed_revision: u64,
    /// 当前是否处于草稿编辑中。
    pub has_active_draft: bool,
    /// 是否存在任意变更。
    pub has_changes: bool,
    /// 聚合后的最高运行时重载需求级别。
    pub reload_requirement: ModReloadPolicy,
    /// 是否仅需热重载即可生效（`reload_requirement == ModReloadPolicy::HotReload`）。
    pub requires_hot_reload: bool,
    /// 是否必须重启引擎才可生效（`reload_requirement == ModReloadPolicy::FullRestart`）。
    pub requires_restart: bool,
    /// 按规范顺序排列的变更条目列表（按 `(draft_index, mod_id)` 排序）。
    pub changes: Vec<ModChangeEntry>,
    /// 域隔离 BLAKE3 差分指纹。
    pub digest_blake3: [u8; 32],
}

impl ModDraftDiff {
    /// 若草稿与已提交状态完全一致，返回 `true`。
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        !self.has_changes
    }

    /// 返回 [`Self::digest_blake3`] 的 64 位小写十六进制字符串。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.digest_blake3)
    }

    /// 复用缓冲区 `out` 写入 64 位小写十六进制差分指纹。
    pub fn digest_hex_into(&self, out: &mut String) {
        write_hex_32_into(out, &self.digest_blake3);
    }

    /// 导出确定性 LF 换行 JSON 字符串。
    #[must_use]
    pub fn to_json(&self) -> String {
        format_mod_draft_diff_json(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行 JSON。
    pub fn to_json_into(&self, out: &mut String) {
        format_mod_draft_diff_json_into(self, out);
    }

    fn compute_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(MOD_MANAGER_DIFF_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.committed_revision);
        hasher.write_bool(self.has_active_draft);
        hasher.write_bool(self.has_changes);
        hasher.write_u32(self.reload_requirement.discriminant());
        hasher.write_bool(self.requires_hot_reload);
        hasher.write_bool(self.requires_restart);
        hasher.write_u64(self.changes.len() as u64);
        for change in &self.changes {
            hasher.write_str(&change.mod_id);
            hasher.write_u32(change.kind.discriminant());
            hasher.write_bool(change.committed_enabled);
            hasher.write_bool(change.draft_enabled);
            hasher.write_u64(change.committed_index as u64);
            hasher.write_u64(change.draft_index as u64);
            hasher.write_u32(change.reload_policy.discriminant());
        }
        self.digest_blake3 = hasher.finalize();
    }
}

/// 草稿事务提交后的确定性结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCommitOutcome {
    /// 提交前的已提交修订号。
    pub previous_revision: u64,
    /// 提交后的已提交修订号（有变更时递增 1，无变更时保持不变）。
    pub new_revision: u64,
    /// 本次提交是否实际应用了状态变更。
    pub applied_changes: bool,
    /// 本次提交对应的确定性变更集与重载需求。
    pub diff: ModDraftDiff,
    /// 提交完成后视图状态的 BLAKE3 指纹。
    pub state_hash_blake3: [u8; 32],
}

impl ModCommitOutcome {
    /// 返回提交后状态指纹的 64 位小写十六进制字符串。
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.state_hash_blake3)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ModOrderEntry {
    mod_id: String,
    enabled: bool,
}

/// UI 层 Mod 加载顺序、冲突聚合与草稿事务视图状态机。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManagerViewState {
    catalog: BTreeMap<String, ModEntryDescriptor>,
    committed: Vec<ModOrderEntry>,
    committed_revision: u64,
    draft: Option<Vec<ModOrderEntry>>,
}

impl ModManagerViewState {
    /// 从无序描述符切片构建视图状态，按 `(load_order_hint, mod_id)` 规范化初始加载顺序。
    ///
    /// 若输入切片中存在重复 `mod_id`，按规范字典序规则去重（相同 `mod_id` 仅保留一份，
    /// 其集合字段并入并覆盖标量元数据，确保跨输入顺序构建结果一致）。
    #[must_use]
    pub fn from_descriptors(descriptors: &[ModEntryDescriptor]) -> Self {
        let mut catalog: BTreeMap<String, ModEntryDescriptor> = BTreeMap::new();
        for desc in descriptors {
            catalog.insert(desc.mod_id.clone(), desc.clone());
        }

        let mut ordered: Vec<&ModEntryDescriptor> = catalog.values().collect();
        ordered.sort_by(|a, b| {
            a.load_order_hint
                .cmp(&b.load_order_hint)
                .then_with(|| a.mod_id.cmp(&b.mod_id))
        });

        let committed = ordered
            .into_iter()
            .map(|desc| ModOrderEntry {
                mod_id: desc.mod_id.clone(),
                enabled: desc.enabled,
            })
            .collect();

        Self {
            catalog,
            committed,
            committed_revision: 0,
            draft: None,
        }
    }

    /// 按输入切片的显式顺序构建视图状态（忽略 `load_order_hint` 排序，重复 `mod_id` 仅保留首次出现位置）。
    #[must_use]
    pub fn from_ordered_descriptors(descriptors: &[ModEntryDescriptor]) -> Self {
        let mut catalog: BTreeMap<String, ModEntryDescriptor> = BTreeMap::new();
        let mut committed = Vec::with_capacity(descriptors.len());

        for desc in descriptors {
            if !catalog.contains_key(&desc.mod_id) {
                committed.push(ModOrderEntry {
                    mod_id: desc.mod_id.clone(),
                    enabled: desc.enabled,
                });
            } else if let Some(slot) = committed.iter_mut().find(|e| e.mod_id == desc.mod_id) {
                slot.enabled = desc.enabled;
            }
            catalog.insert(desc.mod_id.clone(), desc.clone());
        }

        Self {
            catalog,
            committed,
            committed_revision: 0,
            draft: None,
        }
    }

    /// 返回当前已提交状态的修订号。
    #[must_use]
    pub const fn committed_revision(&self) -> u64 {
        self.committed_revision
    }

    /// 返回当前是否已开启草稿事务。
    #[must_use]
    pub const fn has_active_draft(&self) -> bool {
        self.draft.is_some()
    }

    /// 返回当前目录中的 Mod 总数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.catalog.len()
    }

    /// 若目录为空，返回 `true`。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.catalog.is_empty()
    }

    /// 返回当前活动视图（若存在草稿则为草稿，否则为已提交状态）的加载顺序 ID 列表。
    #[must_use]
    pub fn active_order(&self) -> Vec<String> {
        self.active_entries()
            .iter()
            .map(|entry| entry.mod_id.clone())
            .collect()
    }

    /// 返回已提交状态的加载顺序 ID 列表。
    #[must_use]
    pub fn committed_order(&self) -> Vec<String> {
        self.committed
            .iter()
            .map(|entry| entry.mod_id.clone())
            .collect()
    }

    /// 开启草稿编辑事务。
    ///
    /// 若当前尚未开启草稿，则克隆已提交状态为草稿并返回 `true`；若草稿已存在则保持不变并返回 `false`。
    pub fn begin_draft(&mut self) -> bool {
        if self.draft.is_some() {
            return false;
        }
        self.draft = Some(self.committed.clone());
        true
    }

    /// 在当前草稿上执行单条编辑操作。
    ///
    /// 成功且实际改变草稿状态时返回 `Ok(true)`；若操作为无害空操作（例如首项上移或设为相同启用态）返回 `Ok(false)`。
    pub fn apply_edit(&mut self, op: ModEditOp) -> Result<bool, ModEditError> {
        let draft = self.draft.as_mut().ok_or(ModEditError::NoActiveDraft)?;
        match op {
            ModEditOp::SetEnabled { mod_id, enabled } => {
                let entry = draft
                    .iter_mut()
                    .find(|item| item.mod_id == mod_id)
                    .ok_or(ModEditError::ModNotFound(mod_id))?;
                if entry.enabled == enabled {
                    Ok(false)
                } else {
                    entry.enabled = enabled;
                    Ok(true)
                }
            }
            ModEditOp::ToggleEnabled { mod_id } => {
                let entry = draft
                    .iter_mut()
                    .find(|item| item.mod_id == mod_id)
                    .ok_or(ModEditError::ModNotFound(mod_id))?;
                entry.enabled = !entry.enabled;
                Ok(true)
            }
            ModEditOp::MoveUp { mod_id } => {
                let idx = draft
                    .iter()
                    .position(|item| item.mod_id == mod_id)
                    .ok_or(ModEditError::ModNotFound(mod_id))?;
                if idx == 0 {
                    Ok(false)
                } else {
                    draft.swap(idx - 1, idx);
                    Ok(true)
                }
            }
            ModEditOp::MoveDown { mod_id } => {
                let idx = draft
                    .iter()
                    .position(|item| item.mod_id == mod_id)
                    .ok_or(ModEditError::ModNotFound(mod_id))?;
                if idx + 1 >= draft.len() {
                    Ok(false)
                } else {
                    draft.swap(idx, idx + 1);
                    Ok(true)
                }
            }
            ModEditOp::MoveToTop { mod_id } => {
                let idx = draft
                    .iter()
                    .position(|item| item.mod_id == mod_id)
                    .ok_or(ModEditError::ModNotFound(mod_id))?;
                if idx == 0 {
                    Ok(false)
                } else {
                    let item = draft.remove(idx);
                    draft.insert(0, item);
                    Ok(true)
                }
            }
            ModEditOp::MoveToBottom { mod_id } => {
                let idx = draft
                    .iter()
                    .position(|item| item.mod_id == mod_id)
                    .ok_or(ModEditError::ModNotFound(mod_id))?;
                if idx + 1 >= draft.len() {
                    Ok(false)
                } else {
                    let item = draft.remove(idx);
                    draft.push(item);
                    Ok(true)
                }
            }
            ModEditOp::MoveToIndex {
                mod_id,
                target_index,
            } => {
                let len = draft.len();
                if target_index >= len {
                    return Err(ModEditError::IndexOutOfBounds {
                        index: target_index,
                        len,
                    });
                }
                let idx = draft
                    .iter()
                    .position(|item| item.mod_id == mod_id)
                    .ok_or(ModEditError::ModNotFound(mod_id))?;
                if idx == target_index {
                    Ok(false)
                } else {
                    let item = draft.remove(idx);
                    draft.insert(target_index, item);
                    Ok(true)
                }
            }
        }
    }

    /// 计算当前活动状态（草稿或已提交状态）相对已提交状态的确定性差分与重载需求。
    #[must_use]
    pub fn diff_against_committed(&self) -> ModDraftDiff {
        let mut committed_lookup: BTreeMap<&str, (usize, bool)> = BTreeMap::new();
        for (idx, entry) in self.committed.iter().enumerate() {
            committed_lookup.insert(entry.mod_id.as_str(), (idx, entry.enabled));
        }

        let active = self.active_entries();
        let mut changes = Vec::new();
        let mut reload_requirement = ModReloadPolicy::None;

        for (draft_idx, entry) in active.iter().enumerate() {
            if let Some(&(committed_idx, committed_enabled)) =
                committed_lookup.get(entry.mod_id.as_str())
            {
                let enabled_changed = committed_enabled != entry.enabled;
                let order_changed = committed_idx != draft_idx;
                if enabled_changed || order_changed {
                    let kind = match (enabled_changed, entry.enabled, order_changed) {
                        (true, true, false) => ModChangeKind::Enabled,
                        (true, false, false) => ModChangeKind::Disabled,
                        (false, _, true) => ModChangeKind::Reordered,
                        (true, true, true) => ModChangeKind::EnabledAndReordered,
                        (true, false, true) => ModChangeKind::DisabledAndReordered,
                        (false, _, false) => continue,
                    };
                    let reload_policy = self
                        .catalog
                        .get(&entry.mod_id)
                        .map_or(ModReloadPolicy::HotReload, |desc| desc.reload_policy);
                    reload_requirement = reload_requirement.max_requirement(reload_policy);
                    changes.push(ModChangeEntry {
                        mod_id: entry.mod_id.clone(),
                        kind,
                        committed_enabled,
                        draft_enabled: entry.enabled,
                        committed_index: committed_idx,
                        draft_index: draft_idx,
                        reload_policy,
                    });
                }
            }
        }

        changes.sort_by(|a, b| {
            a.draft_index
                .cmp(&b.draft_index)
                .then_with(|| a.mod_id.cmp(&b.mod_id))
        });

        let has_changes = !changes.is_empty();
        let mut diff = ModDraftDiff {
            schema_version: MOD_MANAGER_VIEW_SCHEMA_VERSION,
            committed_revision: self.committed_revision,
            has_active_draft: self.draft.is_some(),
            has_changes,
            reload_requirement,
            requires_hot_reload: matches!(reload_requirement, ModReloadPolicy::HotReload),
            requires_restart: matches!(reload_requirement, ModReloadPolicy::FullRestart),
            changes,
            digest_blake3: [0_u8; 32],
        };
        diff.compute_digest();
        diff
    }

    /// 提交当前草稿事务为新的已提交状态，返回确定性变更集与修订号结果。
    pub fn commit(&mut self) -> Result<ModCommitOutcome, ModEditError> {
        if self.draft.is_none() {
            return Err(ModEditError::NoActiveDraft);
        }
        let diff = self.diff_against_committed();
        let previous_revision = self.committed_revision;
        let applied_changes = diff.has_changes;

        if let Some(draft) = self.draft.take() {
            self.committed = draft;
        }
        if applied_changes {
            self.committed_revision = self.committed_revision.saturating_add(1);
        }

        let state_hash_blake3 = self.state_hash();
        Ok(ModCommitOutcome {
            previous_revision,
            new_revision: self.committed_revision,
            applied_changes,
            diff,
            state_hash_blake3,
        })
    }

    /// 丢弃当前草稿并回滚至已提交状态。若存在活动草稿则返回 `true`，否则返回 `false`。
    pub fn discard(&mut self) -> bool {
        self.draft.take().is_some()
    }

    /// 计算当前活动列表的全局冲突汇总。
    #[must_use]
    pub fn conflict_summary(&self) -> ModConflictSummary {
        let (_, summary) = self.evaluate_conflicts();
        summary
    }

    /// 生成经筛选与冲突聚合后的确定性视图快照。
    #[must_use]
    pub fn view_snapshot(&self, filter: &ModListFilter) -> ModManagerViewSnapshot {
        let diff = self.diff_against_committed();
        let dirty_ids: BTreeSet<&str> = diff
            .changes
            .iter()
            .map(|change| change.mod_id.as_str())
            .collect();

        let (markers_by_mod, conflict_summary) = self.evaluate_conflicts();
        let active = self.active_entries();
        let keyword_lower = filter.keyword.trim().to_lowercase();

        let total_mod_count = active.len();
        let mut enabled_mod_count = 0_usize;
        let mut disabled_mod_count = 0_usize;
        let mut items = Vec::new();

        for (load_index, entry) in active.iter().enumerate() {
            if entry.enabled {
                enabled_mod_count += 1;
            } else {
                disabled_mod_count += 1;
            }

            let Some(desc) = self.catalog.get(&entry.mod_id) else {
                continue;
            };
            let is_dirty = dirty_ids.contains(entry.mod_id.as_str());
            let conflicts = markers_by_mod
                .get(&entry.mod_id)
                .cloned()
                .unwrap_or_default();
            let badge = build_conflict_badge(&conflicts);

            let status_ok = match filter.status {
                ModStatusFilter::All => true,
                ModStatusFilter::EnabledOnly => entry.enabled,
                ModStatusFilter::DisabledOnly => !entry.enabled,
                ModStatusFilter::DirtyOnly => is_dirty,
            };
            if !status_ok {
                continue;
            }
            if !filter.conflict_level.matches(badge.max_severity) {
                continue;
            }
            if !keyword_lower.is_empty() && !matches_keyword(desc, &keyword_lower) {
                continue;
            }

            items.push(ModViewItem {
                mod_id: desc.mod_id.clone(),
                display_name: desc.display_name.clone(),
                version: desc.version.clone(),
                author: desc.author.clone(),
                load_index,
                enabled: entry.enabled,
                reload_policy: desc.reload_policy,
                is_dirty,
                badge,
                conflicts,
                dependencies: desc.dependencies.clone(),
                incompatibilities: desc.incompatibilities.clone(),
                override_keys: desc.override_keys.clone(),
                tags: desc.tags.clone(),
            });
        }

        let visible_mod_count = items.len();
        let mut snapshot = ModManagerViewSnapshot {
            schema_version: MOD_MANAGER_VIEW_SCHEMA_VERSION,
            committed_revision: self.committed_revision,
            has_active_draft: self.draft.is_some(),
            is_dirty: diff.has_changes,
            filter: filter.clone(),
            total_mod_count,
            enabled_mod_count,
            disabled_mod_count,
            visible_mod_count,
            conflict_summary,
            pending_reload_requirement: diff.reload_requirement,
            items,
            digest_blake3: [0_u8; 32],
        };
        snapshot.compute_digest();
        snapshot
    }

    /// 计算当前完整视图状态（含目录元数据、已提交顺序与草稿状态）的域隔离 BLAKE3 哈希。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(MOD_MANAGER_STATE_DIGEST_DOMAIN);
        hasher.write_u32(MOD_MANAGER_VIEW_SCHEMA_VERSION);
        hasher.write_u64(self.committed_revision);

        hasher.write_u64(self.catalog.len() as u64);
        for desc in self.catalog.values() {
            hasher.write_str(&desc.mod_id);
            hasher.write_str(&desc.display_name);
            hasher.write_str(&desc.version);
            hasher.write_str(&desc.author);
            hasher.write_u32(desc.load_order_hint);
            hasher.write_u32(desc.reload_policy.discriminant());
            write_str_set_hash(&mut hasher, &desc.dependencies);
            write_str_set_hash(&mut hasher, &desc.incompatibilities);
            write_str_set_hash(&mut hasher, &desc.override_keys);
            write_str_set_hash(&mut hasher, &desc.tags);
        }

        write_order_slice_hash(&mut hasher, &self.committed);
        hasher.write_bool(self.draft.is_some());
        if let Some(draft) = &self.draft {
            write_order_slice_hash(&mut hasher, draft);
        }

        hasher.finalize()
    }

    /// 返回 [`Self::state_hash`] 的 64 位小写十六进制字符串。
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.state_hash())
    }

    /// 复用缓冲区 `out` 写入 [`Self::state_hash`] 的 64 位小写十六进制字符串。
    pub fn state_hash_hex_into(&self, out: &mut String) {
        let digest = self.state_hash();
        write_hex_32_into(out, &digest);
    }

    fn active_entries(&self) -> &[ModOrderEntry] {
        self.draft.as_deref().unwrap_or(&self.committed)
    }

    fn evaluate_conflicts(&self) -> (BTreeMap<String, Vec<ModConflictMarker>>, ModConflictSummary) {
        let active = self.active_entries();
        let mut index_and_enabled: BTreeMap<&str, (usize, bool)> = BTreeMap::new();
        for (idx, entry) in active.iter().enumerate() {
            index_and_enabled.insert(entry.mod_id.as_str(), (idx, entry.enabled));
        }

        let mut markers_by_mod: BTreeMap<String, Vec<ModConflictMarker>> = BTreeMap::new();
        let mut override_providers: BTreeMap<&str, Vec<(usize, &str)>> = BTreeMap::new();

        for (idx, entry) in active.iter().enumerate() {
            if !entry.enabled {
                continue;
            }
            let Some(desc) = self.catalog.get(&entry.mod_id) else {
                continue;
            };

            for dep_id in &desc.dependencies {
                if dep_id == &entry.mod_id {
                    push_marker(
                        &mut markers_by_mod,
                        ModConflictMarker {
                            mod_id: entry.mod_id.clone(),
                            kind: ModConflictKind::SelfDependency,
                            severity: ModConflictKind::SelfDependency.severity(),
                            related_mod_id: Some(dep_id.clone()),
                            resource_key: None,
                            detail: format!("mod '{}' declares dependency on itself", entry.mod_id),
                        },
                    );
                    continue;
                }

                match index_and_enabled.get(dep_id.as_str()) {
                    None => push_marker(
                        &mut markers_by_mod,
                        ModConflictMarker {
                            mod_id: entry.mod_id.clone(),
                            kind: ModConflictKind::MissingDependency,
                            severity: ModConflictKind::MissingDependency.severity(),
                            related_mod_id: Some(dep_id.clone()),
                            resource_key: None,
                            detail: format!("required dependency '{dep_id}' is not installed"),
                        },
                    ),
                    Some(&(_, false)) => push_marker(
                        &mut markers_by_mod,
                        ModConflictMarker {
                            mod_id: entry.mod_id.clone(),
                            kind: ModConflictKind::DisabledDependency,
                            severity: ModConflictKind::DisabledDependency.severity(),
                            related_mod_id: Some(dep_id.clone()),
                            resource_key: None,
                            detail: format!("required dependency '{dep_id}' is disabled"),
                        },
                    ),
                    Some(&(dep_idx, true)) if dep_idx > idx => push_marker(
                        &mut markers_by_mod,
                        ModConflictMarker {
                            mod_id: entry.mod_id.clone(),
                            kind: ModConflictKind::LoadOrderDependencyViolation,
                            severity: ModConflictKind::LoadOrderDependencyViolation.severity(),
                            related_mod_id: Some(dep_id.clone()),
                            resource_key: None,
                            detail: format!(
                                "dependency '{dep_id}' loads at index {dep_idx} after '{}' at index {idx}",
                                entry.mod_id
                            ),
                        },
                    ),
                    Some(_) => {}
                }
            }

            for incompat_id in &desc.incompatibilities {
                if incompat_id != &entry.mod_id
                    && matches!(
                        index_and_enabled.get(incompat_id.as_str()),
                        Some(&(_, true))
                    )
                {
                    push_marker(
                        &mut markers_by_mod,
                        ModConflictMarker {
                            mod_id: entry.mod_id.clone(),
                            kind: ModConflictKind::IncompatibleMod,
                            severity: ModConflictKind::IncompatibleMod.severity(),
                            related_mod_id: Some(incompat_id.clone()),
                            resource_key: None,
                            detail: format!("incompatible with enabled mod '{incompat_id}'"),
                        },
                    );
                }
            }

            for key in &desc.override_keys {
                override_providers
                    .entry(key.as_str())
                    .or_default()
                    .push((idx, entry.mod_id.as_str()));
            }
        }

        for (resource_key, providers) in override_providers {
            if providers.len() < 2 {
                continue;
            }
            let &(winner_idx, winner_id) = providers
                .last()
                .expect("providers has at least 2 entries when checking override conflicts");
            for &(idx, mod_id) in &providers {
                for &(peer_idx, peer_id) in &providers {
                    if peer_id == mod_id {
                        continue;
                    }
                    let detail = if idx < peer_idx {
                        format!(
                            "override key '{resource_key}' is overridden by later mod '{peer_id}' (winner: '{winner_id}' at index {winner_idx})"
                        )
                    } else {
                        format!(
                            "override key '{resource_key}' overrides earlier mod '{peer_id}' (winner: '{winner_id}' at index {winner_idx})"
                        )
                    };
                    push_marker(
                        &mut markers_by_mod,
                        ModConflictMarker {
                            mod_id: mod_id.to_owned(),
                            kind: ModConflictKind::OverrideConflict,
                            severity: ModConflictKind::OverrideConflict.severity(),
                            related_mod_id: Some(peer_id.to_owned()),
                            resource_key: Some(resource_key.to_owned()),
                            detail,
                        },
                    );
                }
            }
        }

        let mut summary = ModConflictSummary::default();
        for markers in markers_by_mod.values_mut() {
            markers.sort_by(|a, b| {
                a.kind
                    .discriminant()
                    .cmp(&b.kind.discriminant())
                    .then_with(|| a.resource_key.cmp(&b.resource_key))
                    .then_with(|| a.related_mod_id.cmp(&b.related_mod_id))
                    .then_with(|| a.detail.cmp(&b.detail))
            });
            if !markers.is_empty() {
                summary.affected_mod_count += 1;
            }
            for marker in markers.iter() {
                summary.total_markers += 1;
                if marker.severity > summary.max_severity {
                    summary.max_severity = marker.severity;
                }
                match marker.severity {
                    ModConflictSeverity::Error => summary.error_count += 1,
                    ModConflictSeverity::Warning => summary.warning_count += 1,
                    ModConflictSeverity::Info => summary.info_count += 1,
                    ModConflictSeverity::None => {}
                }
                *summary.counts_by_kind.entry(marker.kind).or_insert(0) += 1;
            }
        }

        (markers_by_mod, summary)
    }
}

/// 将 [`ModManagerViewSnapshot`] 格式化为确定性 LF 换行 JSON 字符串。
#[must_use]
pub fn format_mod_manager_snapshot_json(snapshot: &ModManagerViewSnapshot) -> String {
    let mut out = String::new();
    format_mod_manager_snapshot_json_into(snapshot, &mut out);
    out
}

/// 将 [`ModManagerViewSnapshot`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_mod_manager_snapshot_json_into(snapshot: &ModManagerViewSnapshot, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_u32_into(out, snapshot.schema_version);
    out.push_str(",\n");

    out.push_str("  \"committed_revision\": ");
    push_u64_into(out, snapshot.committed_revision);
    out.push_str(",\n");

    out.push_str("  \"has_active_draft\": ");
    push_bool_into(out, snapshot.has_active_draft);
    out.push_str(",\n");

    out.push_str("  \"is_dirty\": ");
    push_bool_into(out, snapshot.is_dirty);
    out.push_str(",\n");

    out.push_str("  \"pending_reload_requirement\": ");
    push_json_str(out, snapshot.pending_reload_requirement.as_str());
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_hex_32(out, &snapshot.digest_blake3);
    out.push_str(",\n");

    out.push_str("  \"filter\": {\n");
    out.push_str("    \"status\": ");
    push_json_str(out, snapshot.filter.status.as_str());
    out.push_str(",\n");
    out.push_str("    \"conflict_level\": ");
    push_json_str(out, snapshot.filter.conflict_level.as_str());
    out.push_str(",\n");
    out.push_str("    \"keyword\": ");
    push_json_str(out, &snapshot.filter.keyword);
    out.push_str("\n  },\n");

    out.push_str("  \"counts\": {\n");
    out.push_str("    \"total\": ");
    push_usize_into(out, snapshot.total_mod_count);
    out.push_str(",\n");
    out.push_str("    \"enabled\": ");
    push_usize_into(out, snapshot.enabled_mod_count);
    out.push_str(",\n");
    out.push_str("    \"disabled\": ");
    push_usize_into(out, snapshot.disabled_mod_count);
    out.push_str(",\n");
    out.push_str("    \"visible\": ");
    push_usize_into(out, snapshot.visible_mod_count);
    out.push_str("\n  },\n");

    out.push_str("  \"conflict_summary\": {\n");
    out.push_str("    \"is_clean\": ");
    push_bool_into(out, snapshot.conflict_summary.is_clean());
    out.push_str(",\n");
    out.push_str("    \"max_severity\": ");
    push_json_str(out, snapshot.conflict_summary.max_severity.as_str());
    out.push_str(",\n");
    out.push_str("    \"total_markers\": ");
    push_usize_into(out, snapshot.conflict_summary.total_markers);
    out.push_str(",\n");
    out.push_str("    \"error_count\": ");
    push_usize_into(out, snapshot.conflict_summary.error_count);
    out.push_str(",\n");
    out.push_str("    \"warning_count\": ");
    push_usize_into(out, snapshot.conflict_summary.warning_count);
    out.push_str(",\n");
    out.push_str("    \"info_count\": ");
    push_usize_into(out, snapshot.conflict_summary.info_count);
    out.push_str(",\n");
    out.push_str("    \"affected_mod_count\": ");
    push_usize_into(out, snapshot.conflict_summary.affected_mod_count);
    out.push_str(",\n");
    out.push_str("    \"counts_by_kind\": ");
    push_counts_by_kind_json(out, &snapshot.conflict_summary.counts_by_kind, 4);
    out.push_str("\n  },\n");

    out.push_str("  \"items\": [");
    if !snapshot.items.is_empty() {
        out.push('\n');
        for (idx, item) in snapshot.items.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"mod_id\": ");
            push_json_str(out, &item.mod_id);
            out.push_str(",\n");
            out.push_str("      \"display_name\": ");
            push_json_str(out, &item.display_name);
            out.push_str(",\n");
            out.push_str("      \"version\": ");
            push_json_str(out, &item.version);
            out.push_str(",\n");
            out.push_str("      \"author\": ");
            push_json_str(out, &item.author);
            out.push_str(",\n");
            out.push_str("      \"load_index\": ");
            push_usize_into(out, item.load_index);
            out.push_str(",\n");
            out.push_str("      \"enabled\": ");
            push_bool_into(out, item.enabled);
            out.push_str(",\n");
            out.push_str("      \"reload_policy\": ");
            push_json_str(out, item.reload_policy.as_str());
            out.push_str(",\n");
            out.push_str("      \"is_dirty\": ");
            push_bool_into(out, item.is_dirty);
            out.push_str(",\n");

            out.push_str("      \"badge\": {\n");
            out.push_str("        \"is_clean\": ");
            push_bool_into(out, item.badge.is_clean());
            out.push_str(",\n");
            out.push_str("        \"max_severity\": ");
            push_json_str(out, item.badge.max_severity.as_str());
            out.push_str(",\n");
            out.push_str("        \"total_count\": ");
            push_usize_into(out, item.badge.total_count);
            out.push_str(",\n");
            out.push_str("        \"error_count\": ");
            push_usize_into(out, item.badge.error_count);
            out.push_str(",\n");
            out.push_str("        \"warning_count\": ");
            push_usize_into(out, item.badge.warning_count);
            out.push_str(",\n");
            out.push_str("        \"info_count\": ");
            push_usize_into(out, item.badge.info_count);
            out.push_str(",\n");
            out.push_str("        \"counts_by_kind\": ");
            push_counts_by_kind_json(out, &item.badge.counts_by_kind, 8);
            out.push_str("\n      },\n");

            out.push_str("      \"dependencies\": ");
            push_str_set_json_inline(out, &item.dependencies);
            out.push_str(",\n");
            out.push_str("      \"incompatibilities\": ");
            push_str_set_json_inline(out, &item.incompatibilities);
            out.push_str(",\n");
            out.push_str("      \"override_keys\": ");
            push_str_set_json_inline(out, &item.override_keys);
            out.push_str(",\n");
            out.push_str("      \"tags\": ");
            push_str_set_json_inline(out, &item.tags);
            out.push_str(",\n");

            out.push_str("      \"conflicts\": [");
            if !item.conflicts.is_empty() {
                out.push('\n');
                for (c_idx, marker) in item.conflicts.iter().enumerate() {
                    out.push_str("        {\n");
                    out.push_str("          \"code\": ");
                    push_json_str(out, marker.code());
                    out.push_str(",\n");
                    out.push_str("          \"kind\": ");
                    push_json_str(out, marker.kind.as_str());
                    out.push_str(",\n");
                    out.push_str("          \"severity\": ");
                    push_json_str(out, marker.severity.as_str());
                    out.push_str(",\n");
                    out.push_str("          \"related_mod_id\": ");
                    push_json_opt_str(out, marker.related_mod_id.as_deref());
                    out.push_str(",\n");
                    out.push_str("          \"resource_key\": ");
                    push_json_opt_str(out, marker.resource_key.as_deref());
                    out.push_str(",\n");
                    out.push_str("          \"detail\": ");
                    push_json_str(out, &marker.detail);
                    out.push_str("\n        }");
                    if c_idx + 1 < item.conflicts.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("      ");
            }
            out.push_str("]\n    }");
            if idx + 1 < snapshot.items.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

/// 将 [`ModDraftDiff`] 格式化为确定性 LF 换行 JSON 字符串。
#[must_use]
pub fn format_mod_draft_diff_json(diff: &ModDraftDiff) -> String {
    let mut out = String::new();
    format_mod_draft_diff_json_into(diff, &mut out);
    out
}

/// 将 [`ModDraftDiff`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_mod_draft_diff_json_into(diff: &ModDraftDiff, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_u32_into(out, diff.schema_version);
    out.push_str(",\n");

    out.push_str("  \"committed_revision\": ");
    push_u64_into(out, diff.committed_revision);
    out.push_str(",\n");

    out.push_str("  \"has_active_draft\": ");
    push_bool_into(out, diff.has_active_draft);
    out.push_str(",\n");

    out.push_str("  \"has_changes\": ");
    push_bool_into(out, diff.has_changes);
    out.push_str(",\n");

    out.push_str("  \"reload_requirement\": ");
    push_json_str(out, diff.reload_requirement.as_str());
    out.push_str(",\n");

    out.push_str("  \"requires_hot_reload\": ");
    push_bool_into(out, diff.requires_hot_reload);
    out.push_str(",\n");

    out.push_str("  \"requires_restart\": ");
    push_bool_into(out, diff.requires_restart);
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_hex_32(out, &diff.digest_blake3);
    out.push_str(",\n");

    out.push_str("  \"changes\": [");
    if !diff.changes.is_empty() {
        out.push('\n');
        for (idx, change) in diff.changes.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"mod_id\": ");
            push_json_str(out, &change.mod_id);
            out.push_str(",\n");
            out.push_str("      \"kind\": ");
            push_json_str(out, change.kind.as_str());
            out.push_str(",\n");
            out.push_str("      \"committed_enabled\": ");
            push_bool_into(out, change.committed_enabled);
            out.push_str(",\n");
            out.push_str("      \"draft_enabled\": ");
            push_bool_into(out, change.draft_enabled);
            out.push_str(",\n");
            out.push_str("      \"committed_index\": ");
            push_usize_into(out, change.committed_index);
            out.push_str(",\n");
            out.push_str("      \"draft_index\": ");
            push_usize_into(out, change.draft_index);
            out.push_str(",\n");
            out.push_str("      \"reload_policy\": ");
            push_json_str(out, change.reload_policy.as_str());
            out.push_str("\n    }");
            if idx + 1 < diff.changes.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

fn push_marker(map: &mut BTreeMap<String, Vec<ModConflictMarker>>, marker: ModConflictMarker) {
    map.entry(marker.mod_id.clone()).or_default().push(marker);
}

fn build_conflict_badge(markers: &[ModConflictMarker]) -> ModConflictBadge {
    let mut badge = ModConflictBadge::default();
    for marker in markers {
        badge.total_count += 1;
        if marker.severity > badge.max_severity {
            badge.max_severity = marker.severity;
        }
        match marker.severity {
            ModConflictSeverity::Error => badge.error_count += 1,
            ModConflictSeverity::Warning => badge.warning_count += 1,
            ModConflictSeverity::Info => badge.info_count += 1,
            ModConflictSeverity::None => {}
        }
        *badge.counts_by_kind.entry(marker.kind).or_insert(0) += 1;
    }
    badge
}

fn matches_keyword(desc: &ModEntryDescriptor, keyword_lower: &str) -> bool {
    desc.mod_id.to_lowercase().contains(keyword_lower)
        || desc.display_name.to_lowercase().contains(keyword_lower)
        || desc.author.to_lowercase().contains(keyword_lower)
        || desc.version.to_lowercase().contains(keyword_lower)
        || desc
            .tags
            .iter()
            .any(|tag| tag.to_lowercase().contains(keyword_lower))
}

fn write_order_slice_hash(hasher: &mut Blake3Hasher, entries: &[ModOrderEntry]) {
    hasher.write_u64(entries.len() as u64);
    for entry in entries {
        hasher.write_str(&entry.mod_id);
        hasher.write_bool(entry.enabled);
    }
}

fn write_str_set_hash(hasher: &mut Blake3Hasher, values: &BTreeSet<String>) {
    hasher.write_u64(values.len() as u64);
    for value in values {
        hasher.write_str(value);
    }
}

fn write_opt_str_hash(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.write_bool(true);
            hasher.write_str(text);
        }
        None => hasher.write_bool(false),
    }
}

fn write_conflict_marker_hash(hasher: &mut Blake3Hasher, marker: &ModConflictMarker) {
    hasher.write_str(&marker.mod_id);
    hasher.write_u32(marker.kind.discriminant());
    hasher.write_u32(marker.severity.discriminant());
    write_opt_str_hash(hasher, marker.related_mod_id.as_deref());
    write_opt_str_hash(hasher, marker.resource_key.as_deref());
    hasher.write_str(&marker.detail);
}

fn write_conflict_badge_hash(hasher: &mut Blake3Hasher, badge: &ModConflictBadge) {
    hasher.write_u32(badge.max_severity.discriminant());
    hasher.write_u64(badge.total_count as u64);
    hasher.write_u64(badge.error_count as u64);
    hasher.write_u64(badge.warning_count as u64);
    hasher.write_u64(badge.info_count as u64);
    hasher.write_u64(badge.counts_by_kind.len() as u64);
    for (kind, count) in &badge.counts_by_kind {
        hasher.write_u32(kind.discriminant());
        hasher.write_u64(*count as u64);
    }
}

fn write_conflict_summary_hash(hasher: &mut Blake3Hasher, summary: &ModConflictSummary) {
    hasher.write_u32(summary.max_severity.discriminant());
    hasher.write_u64(summary.total_markers as u64);
    hasher.write_u64(summary.error_count as u64);
    hasher.write_u64(summary.warning_count as u64);
    hasher.write_u64(summary.info_count as u64);
    hasher.write_u64(summary.affected_mod_count as u64);
    hasher.write_u64(summary.counts_by_kind.len() as u64);
    for (kind, count) in &summary.counts_by_kind {
        hasher.write_u32(kind.discriminant());
        hasher.write_u64(*count as u64);
    }
}

fn write_hex_32_into(out: &mut String, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.clear();
    out.reserve(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
}

fn push_bool_into(out: &mut String, value: bool) {
    out.push_str(if value { "true" } else { "false" });
}

fn push_u32_into(out: &mut String, value: u32) {
    let _ = write!(out, "{value}");
}

fn push_u64_into(out: &mut String, value: u64) {
    let _ = write!(out, "{value}");
}

fn push_usize_into(out: &mut String, value: usize) {
    let _ = write!(out, "{value}");
}

fn push_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => push_json_str(out, text),
        None => out.push_str("null"),
    }
}

fn push_str_set_json_inline(out: &mut String, values: &BTreeSet<String>) {
    out.push('[');
    for (idx, value) in values.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, value);
    }
    out.push(']');
}

fn push_counts_by_kind_json(
    out: &mut String,
    counts: &BTreeMap<ModConflictKind, usize>,
    indent: usize,
) {
    if counts.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let inner_indent = indent + 2;
    let total = counts.len();
    for (idx, (kind, count)) in counts.iter().enumerate() {
        for _ in 0..inner_indent {
            out.push(' ');
        }
        push_json_str(out, kind.as_str());
        out.push_str(": ");
        push_usize_into(out, *count);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    for _ in 0..indent {
        out.push(' ');
    }
    out.push('}');
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(hex[((code >> 4) & 0xF) as usize] as char);
                out.push(hex[(code & 0xF) as usize] as char);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

fn push_json_hex_32(out: &mut String, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::{
        ModChangeKind, ModConflictKind, ModConflictLevelFilter, ModConflictSeverity, ModEditError,
        ModEditOp, ModEntryDescriptor, ModListFilter, ModManagerViewState, ModReloadPolicy,
        ModStatusFilter, format_mod_draft_diff_json, format_mod_draft_diff_json_into,
        format_mod_manager_snapshot_json, format_mod_manager_snapshot_json_into,
    };

    fn sample_descriptors() -> Vec<ModEntryDescriptor> {
        vec![
            ModEntryDescriptor::new("core.base", "Base Framework", "1.0.0")
                .with_author("Unbound Studio")
                .with_load_order_hint(10)
                .with_reload_policy(ModReloadPolicy::FullRestart)
                .with_tag("core"),
            ModEntryDescriptor::new("ui.theme.dark", "Dark HUD Theme", "2.1.0")
                .with_author("Alice")
                .with_load_order_hint(20)
                .with_reload_policy(ModReloadPolicy::HotReload)
                .with_dependency("core.base")
                .with_override_key("ui/hud/panel.style")
                .with_tag("hud"),
            ModEntryDescriptor::new("ui.theme.neon", "Neon HUD Theme", "1.4.0")
                .with_author("Bob")
                .with_load_order_hint(30)
                .with_reload_policy(ModReloadPolicy::HotReload)
                .with_dependency("core.base")
                .with_override_key("ui/hud/panel.style")
                .with_tag("hud"),
        ]
    }

    #[test]
    fn canonical_initial_order_is_independent_of_input_permutation() {
        let forward = sample_descriptors();
        let mut reversed = forward.clone();
        reversed.reverse();

        let state_a = ModManagerViewState::from_descriptors(&forward);
        let state_b = ModManagerViewState::from_descriptors(&reversed);

        assert_eq!(state_a.committed_order(), state_b.committed_order());
        assert_eq!(state_a.state_hash(), state_b.state_hash());

        let snap_a = state_a.view_snapshot(&ModListFilter::new());
        let snap_b = state_b.view_snapshot(&ModListFilter::new());
        assert_eq!(snap_a.digest_blake3, snap_b.digest_blake3);
        assert_eq!(snap_a.to_json(), snap_b.to_json());
    }

    #[test]
    fn draft_reorder_toggle_diff_commit_and_discard_work_deterministically() {
        let mut state = ModManagerViewState::from_descriptors(&sample_descriptors());

        assert_eq!(
            state.apply_edit(ModEditOp::MoveToTop {
                mod_id: "ui.theme.neon".to_owned(),
            }),
            Err(ModEditError::NoActiveDraft)
        );
        assert!(!state.discard());

        assert!(state.begin_draft());
        assert!(!state.begin_draft());

        assert_eq!(
            state.apply_edit(ModEditOp::MoveToTop {
                mod_id: "ui.theme.neon".to_owned(),
            }),
            Ok(true)
        );
        assert_eq!(
            state.apply_edit(ModEditOp::ToggleEnabled {
                mod_id: "ui.theme.dark".to_owned(),
            }),
            Ok(true)
        );

        let diff = state.diff_against_committed();
        assert!(diff.has_changes);
        assert_eq!(diff.reload_requirement, ModReloadPolicy::FullRestart);
        assert!(diff.requires_restart);
        assert!(!diff.requires_hot_reload);
        assert_eq!(diff.changes.len(), 3);
        assert_eq!(diff.changes[0].mod_id, "ui.theme.neon");
        assert_eq!(diff.changes[0].kind, ModChangeKind::Reordered);
        assert_eq!(diff.changes[2].mod_id, "ui.theme.dark");
        assert_eq!(diff.changes[2].kind, ModChangeKind::DisabledAndReordered);

        // 丢弃草稿回滚至初始状态
        assert!(state.discard());
        assert!(!state.has_active_draft());
        assert!(state.diff_against_committed().is_empty());

        // 开启新草稿仅禁用热重载 Mod 并提交
        assert!(state.begin_draft());
        assert_eq!(
            state.apply_edit(ModEditOp::SetEnabled {
                mod_id: "ui.theme.neon".to_owned(),
                enabled: false,
            }),
            Ok(true)
        );
        let outcome = state.commit().expect("commit active draft");
        assert!(outcome.applied_changes);
        assert_eq!(outcome.previous_revision, 0);
        assert_eq!(outcome.new_revision, 1);
        assert!(outcome.diff.requires_hot_reload);
        assert!(!outcome.diff.requires_restart);
        assert!(!state.has_active_draft());
        assert_eq!(state.committed_revision(), 1);
    }

    #[test]
    fn conflict_badges_and_filters_aggregate_missing_order_and_override_conflicts() {
        let descriptors = vec![
            ModEntryDescriptor::new("dep.a", "Dep A", "1.0.0")
                .with_load_order_hint(20)
                .with_override_key("ui/font.ttf"),
            ModEntryDescriptor::new("mod.b", "Mod B", "1.0.0")
                .with_load_order_hint(10)
                .with_dependency("dep.a")
                .with_dependency("missing.core")
                .with_override_key("ui/font.ttf"),
        ];
        let state = ModManagerViewState::from_descriptors(&descriptors);
        let summary = state.conflict_summary();

        assert_eq!(summary.max_severity, ModConflictSeverity::Error);
        assert_eq!(
            summary
                .counts_by_kind
                .get(&ModConflictKind::MissingDependency),
            Some(&1)
        );
        assert_eq!(
            summary
                .counts_by_kind
                .get(&ModConflictKind::LoadOrderDependencyViolation),
            Some(&1)
        );
        assert_eq!(
            summary
                .counts_by_kind
                .get(&ModConflictKind::OverrideConflict),
            Some(&2)
        );

        let err_only = state.view_snapshot(
            &ModListFilter::new()
                .with_status(ModStatusFilter::EnabledOnly)
                .with_conflict_level(ModConflictLevelFilter::ErrorOnly),
        );
        assert_eq!(err_only.visible_mod_count, 1);
        assert_eq!(err_only.items[0].mod_id, "mod.b");
    }

    #[test]
    fn into_buffer_reuse_exports_are_byte_identical() {
        let mut state = ModManagerViewState::from_descriptors(&sample_descriptors());
        state.begin_draft();
        let _ = state.apply_edit(ModEditOp::MoveUp {
            mod_id: "ui.theme.neon".to_owned(),
        });

        let snap = state.view_snapshot(&ModListFilter::new());
        let diff = state.diff_against_committed();

        let mut reuse_hex = String::from("dirty-prefix-12345");
        state.state_hash_hex_into(&mut reuse_hex);
        assert_eq!(reuse_hex, state.state_hash_hex());

        let mut reuse_snap_json = String::from("garbage-buffer-content");
        format_mod_manager_snapshot_json_into(&snap, &mut reuse_snap_json);
        let fresh_snap_json = format_mod_manager_snapshot_json(&snap);
        assert_eq!(reuse_snap_json, fresh_snap_json);
        assert!(!reuse_snap_json.contains('\r'));

        let mut reuse_diff_json = String::from("garbage-diff-content");
        format_mod_draft_diff_json_into(&diff, &mut reuse_diff_json);
        let fresh_diff_json = format_mod_draft_diff_json(&diff);
        assert_eq!(reuse_diff_json, fresh_diff_json);
        assert!(!reuse_diff_json.contains('\r'));
    }
}

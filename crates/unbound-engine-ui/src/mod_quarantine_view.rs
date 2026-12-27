//! 确定性 UI 层 Mod 存档隔离仓与兼容性诊断视图模型。
//!
//! 面向 Spec #293（Mod 生态与交互管理）的非渲染视图状态层，提供纯整数、跨平台确定性的
//! 隔离仓诊断投影、只读恢复预览、二次确认门禁与规范化 RON/JSON 导出：
//! - 隔离仓条目投影（[`QuarantinedSaveEntryView`]）：覆盖缺失 Mod、版本漂移、加载顺序错位、
//!   完整性哈希不匹配与存档 Schema 不兼容五类隔离原因，自动推导风险等级与可恢复性；
//! - 确定性过滤与排序（[`ModQuarantineFilter`]、[`QuarantineSortOrder`]）：全 `BTreeMap`/`BTreeSet`，
//!   零墙钟，跨输入顺序逐字节一致；
//! - 只读预览与受控意图命令（[`ModQuarantineAction`]）：支持条目选择、筛选/排序、无副作用
//!   恢复差异预览、安全恢复意图与强制显式二次确认令牌的永久丢弃门禁；
//! - 零裸自然语言文案：全部展示文本均使用 `LocKey` 键与结构化诊断码；
//! - 域隔离 BLAKE3 指纹与规范化 RON / JSON 导出（含 `*_into(&mut String)` 缓冲复用版本）及
//!   严格往返解析校验（拒绝未知字段、重复字段、缺失字段、版本不匹配与指纹篡改）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

use crate::quest::validate_loc_key;

/// Mod 存档隔离仓视图快照的模式版本号。
pub const MOD_QUARANTINE_VIEW_SCHEMA_VERSION: u32 = 1;

/// [`ModQuarantineViewModel`] 内部状态哈希的 BLAKE3 域隔离前缀。
pub const MOD_QUARANTINE_STATE_DIGEST_DOMAIN: &str = "unbound-engine-ui.mod-quarantine-state.v1";

/// [`QuarantinedSaveEntryView`] 单条目哈希的 BLAKE3 域隔离前缀。
pub const MOD_QUARANTINE_ENTRY_DIGEST_DOMAIN: &str = "unbound-engine-ui.mod-quarantine-entry.v1";

/// [`ModQuarantineViewSnapshot`] 视图快照指纹的 BLAKE3 域隔离前缀。
pub const MOD_QUARANTINE_SNAPSHOT_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.mod-quarantine-snapshot.v1";

/// [`QuarantineRecoveryPreview`] 恢复差异预览指纹的 BLAKE3 域隔离前缀。
pub const MOD_QUARANTINE_PREVIEW_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.mod-quarantine-preview.v1";

/// 永久丢弃二次确认令牌派生的 BLAKE3 域隔离前缀。
pub const MOD_QUARANTINE_DISCARD_TOKEN_DOMAIN: &str =
    "unbound-engine-ui.mod-quarantine-discard-token.v1";

/// 存档进入隔离仓的结构化原因分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuarantineReason {
    /// 存档依赖的 Mod 未安装或已被移除。
    MissingMod,
    /// 已安装 Mod 的版本与存档记录不匹配。
    VersionDrift,
    /// 已启用 Mod 的加载顺序与存档快照不一致。
    LoadOrderMismatch,
    /// 存档或 Mod 清单的完整性哈希校验失败。
    IntegrityHashMismatch,
    /// 存档 Schema 版本与当前引擎/Mod 运行时不兼容。
    SchemaIncompatible,
}

impl QuarantineReason {
    /// 按规范顺序排列的全部隔离原因列表。
    pub const ALL: [Self; 5] = [
        Self::MissingMod,
        Self::VersionDrift,
        Self::LoadOrderMismatch,
        Self::IntegrityHashMismatch,
        Self::SchemaIncompatible,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingMod => "missing_mod",
            Self::VersionDrift => "version_drift",
            Self::LoadOrderMismatch => "load_order_mismatch",
            Self::IntegrityHashMismatch => "integrity_hash_mismatch",
            Self::SchemaIncompatible => "schema_incompatible",
        }
    }

    /// 严格从规范小写蛇形标识符解析隔离原因。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "missing_mod" => Some(Self::MissingMod),
            "version_drift" => Some(Self::VersionDrift),
            "load_order_mismatch" => Some(Self::LoadOrderMismatch),
            "integrity_hash_mismatch" => Some(Self::IntegrityHashMismatch),
            "schema_incompatible" => Some(Self::SchemaIncompatible),
            _ => None,
        }
    }

    /// 返回稳定的机器可读诊断码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingMod => "E_UI_QUARANTINE_MISSING_MOD",
            Self::VersionDrift => "W_UI_QUARANTINE_VERSION_DRIFT",
            Self::LoadOrderMismatch => "W_UI_QUARANTINE_LOAD_ORDER_MISMATCH",
            Self::IntegrityHashMismatch => "E_UI_QUARANTINE_INTEGRITY_HASH_MISMATCH",
            Self::SchemaIncompatible => "E_UI_QUARANTINE_SCHEMA_INCOMPATIBLE",
        }
    }

    /// 返回对应的本地化键（`LocKey`）。
    #[must_use]
    pub const fn loc_key(self) -> &'static str {
        match self {
            Self::MissingMod => "ui.mod_quarantine.reason.missing_mod",
            Self::VersionDrift => "ui.mod_quarantine.reason.version_drift",
            Self::LoadOrderMismatch => "ui.mod_quarantine.reason.load_order_mismatch",
            Self::IntegrityHashMismatch => "ui.mod_quarantine.reason.integrity_hash_mismatch",
            Self::SchemaIncompatible => "ui.mod_quarantine.reason.schema_incompatible",
        }
    }

    /// 返回对应的恢复差异操作本地化键（`LocKey`）。
    #[must_use]
    pub const fn recovery_diff_loc_key(self) -> &'static str {
        match self {
            Self::MissingMod => "ui.mod_quarantine.diff.strip_missing_mod",
            Self::VersionDrift => "ui.mod_quarantine.diff.migrate_mod_version",
            Self::LoadOrderMismatch => "ui.mod_quarantine.diff.align_load_order",
            Self::IntegrityHashMismatch => "ui.mod_quarantine.diff.verify_integrity_manual",
            Self::SchemaIncompatible => "ui.mod_quarantine.diff.schema_incompatible_blocked",
        }
    }

    /// 返回该原因对应的默认风险等级。
    #[must_use]
    pub const fn default_risk_level(self) -> QuarantineRiskLevel {
        match self {
            Self::LoadOrderMismatch => QuarantineRiskLevel::Low,
            Self::VersionDrift => QuarantineRiskLevel::Medium,
            Self::MissingMod => QuarantineRiskLevel::High,
            Self::IntegrityHashMismatch | Self::SchemaIncompatible => QuarantineRiskLevel::Critical,
        }
    }

    /// 返回用于 BLAKE3 哈希与规范排序的稳定判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::MissingMod => 1,
            Self::VersionDrift => 2,
            Self::LoadOrderMismatch => 3,
            Self::IntegrityHashMismatch => 4,
            Self::SchemaIncompatible => 5,
        }
    }
}

/// 隔离仓存档的风险等级（按 `Low < Medium < High < Critical` 递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum QuarantineRiskLevel {
    /// 低风险（如仅加载顺序偏差，可自动对齐）。
    #[default]
    Low,
    /// 中风险（如 Mod 版本漂移，建议预览后迁移）。
    Medium,
    /// 高风险（如缺失 Mod，恢复将剥离相关状态）。
    High,
    /// 严重风险（如完整性校验失败或 Schema 不兼容）。
    Critical,
}

impl QuarantineRiskLevel {
    /// 按规范顺序排列的全部风险等级列表。
    pub const ALL: [Self; 4] = [Self::Low, Self::Medium, Self::High, Self::Critical];

    /// 返回小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// 严格从规范小写标识符解析风险等级。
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

    /// 返回对应的本地化键（`LocKey`）。
    #[must_use]
    pub const fn loc_key(self) -> &'static str {
        match self {
            Self::Low => "ui.mod_quarantine.risk.low",
            Self::Medium => "ui.mod_quarantine.risk.medium",
            Self::High => "ui.mod_quarantine.risk.high",
            Self::Critical => "ui.mod_quarantine.risk.critical",
        }
    }

    /// 返回稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
}

/// 隔离仓存档的可恢复性评估级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecoveryReadiness {
    /// 可安全自动恢复（无需破坏性剥离）。
    AutoRecoverable,
    /// 需玩家/编辑器预览恢复差异后执行安全迁移。
    MigratableWithReview,
    /// 需人工修复（例如补齐必选 Mod 或修复损坏清单），禁止直接安全恢复。
    ManualRepairRequired,
    /// 不可恢复（例如主 Schema 版本不兼容），仅允许只读检查或二次确认丢弃。
    Unrecoverable,
}

impl RecoveryReadiness {
    /// 按规范顺序排列的全部可恢复性级别。
    pub const ALL: [Self; 4] = [
        Self::AutoRecoverable,
        Self::MigratableWithReview,
        Self::ManualRepairRequired,
        Self::Unrecoverable,
    ];

    /// 返回小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AutoRecoverable => "auto_recoverable",
            Self::MigratableWithReview => "migratable_with_review",
            Self::ManualRepairRequired => "manual_repair_required",
            Self::Unrecoverable => "unrecoverable",
        }
    }

    /// 严格从规范小写蛇形标识符解析可恢复性级别。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "auto_recoverable" => Some(Self::AutoRecoverable),
            "migratable_with_review" => Some(Self::MigratableWithReview),
            "manual_repair_required" => Some(Self::ManualRepairRequired),
            "unrecoverable" => Some(Self::Unrecoverable),
            _ => None,
        }
    }

    /// 返回对应的本地化键（`LocKey`）。
    #[must_use]
    pub const fn loc_key(self) -> &'static str {
        match self {
            Self::AutoRecoverable => "ui.mod_quarantine.readiness.auto_recoverable",
            Self::MigratableWithReview => "ui.mod_quarantine.readiness.migratable_with_review",
            Self::ManualRepairRequired => "ui.mod_quarantine.readiness.manual_repair_required",
            Self::Unrecoverable => "ui.mod_quarantine.readiness.unrecoverable",
        }
    }

    /// 判断当前可恢复性是否允许发出安全恢复/迁移意图。
    #[must_use]
    pub const fn allows_safe_recover(self) -> bool {
        matches!(self, Self::AutoRecoverable | Self::MigratableWithReview)
    }

    /// 判断恢复前是否默认建议创建备份快照。
    #[must_use]
    pub const fn requires_backup_by_default(self) -> bool {
        !matches!(self, Self::AutoRecoverable)
    }

    /// 返回稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::AutoRecoverable => 1,
            Self::MigratableWithReview => 2,
            Self::ManualRepairRequired => 3,
            Self::Unrecoverable => 4,
        }
    }
}

/// 隔离仓列表的确定性排序规则。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum QuarantineSortOrder {
    /// 默认：风险等级降序 -> 隔离逻辑刻降序 -> 槽位 ID 升序。
    #[default]
    RiskDescThenSlotAsc,
    /// 按槽位 ID 字典序升序。
    SlotIdAsc,
    /// 按可恢复性优先（可自动恢复优先） -> 风险等级降序 -> 槽位 ID 升序。
    ReadinessThenRiskDesc,
    /// 按隔离逻辑刻降序 -> 槽位 ID 升序。
    TickDescThenSlotAsc,
}

impl QuarantineSortOrder {
    /// 返回小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskDescThenSlotAsc => "risk_desc_then_slot_asc",
            Self::SlotIdAsc => "slot_id_asc",
            Self::ReadinessThenRiskDesc => "readiness_then_risk_desc",
            Self::TickDescThenSlotAsc => "tick_desc_then_slot_asc",
        }
    }

    /// 严格从规范小写蛇形标识符解析排序规则。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "risk_desc_then_slot_asc" => Some(Self::RiskDescThenSlotAsc),
            "slot_id_asc" => Some(Self::SlotIdAsc),
            "readiness_then_risk_desc" => Some(Self::ReadinessThenRiskDesc),
            "tick_desc_then_slot_asc" => Some(Self::TickDescThenSlotAsc),
            _ => None,
        }
    }

    /// 返回稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::RiskDescThenSlotAsc => 1,
            Self::SlotIdAsc => 2,
            Self::ReadinessThenRiskDesc => 3,
            Self::TickDescThenSlotAsc => 4,
        }
    }
}

/// 单个隔离条目关联的缺失或冲突 Mod 明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCompatibilityIssue {
    /// 关联的 Mod 全局唯一标识。
    pub mod_id: String,
    /// 触发该明细的隔离原因。
    pub reason: QuarantineReason,
    /// 机器可读诊断码。
    pub diagnostic_code: String,
    /// 供 UI 本地化渲染的 `LocKey`。
    pub loc_key: String,
    /// 存档记录的期望版本号（如适用）。
    pub expected_version: Option<String>,
    /// 当前运行环境的实际版本号（如适用）。
    pub actual_version: Option<String>,
    /// 存档记录的期望加载顺序索引（如适用）。
    pub expected_load_index: Option<u32>,
    /// 当前运行环境的实际加载顺序索引（如适用）。
    pub actual_load_index: Option<u32>,
    /// 该 Mod 是否为存档强依赖（为 `true` 且缺失时阻断自动/半自动恢复）。
    pub required_for_save: bool,
}

impl ModCompatibilityIssue {
    /// 使用默认诊断码与 `LocKey` 创建一条 Mod 兼容性明细。
    #[must_use]
    pub fn new(mod_id: impl Into<String>, reason: QuarantineReason) -> Self {
        Self {
            mod_id: mod_id.into(),
            reason,
            diagnostic_code: reason.code().to_owned(),
            loc_key: reason.loc_key().to_owned(),
            expected_version: None,
            actual_version: None,
            expected_load_index: None,
            actual_load_index: None,
            required_for_save: false,
        }
    }

    /// 设置期望与实际版本号。
    #[must_use]
    pub fn with_versions(
        mut self,
        expected_version: Option<impl Into<String>>,
        actual_version: Option<impl Into<String>>,
    ) -> Self {
        self.expected_version = expected_version.map(Into::into);
        self.actual_version = actual_version.map(Into::into);
        self
    }

    /// 设置期望与实际加载顺序索引。
    #[must_use]
    pub const fn with_load_indices(
        mut self,
        expected_load_index: Option<u32>,
        actual_load_index: Option<u32>,
    ) -> Self {
        self.expected_load_index = expected_load_index;
        self.actual_load_index = actual_load_index;
        self
    }

    /// 标记该 Mod 是否为存档强依赖。
    #[must_use]
    pub const fn with_required_for_save(mut self, required_for_save: bool) -> Self {
        self.required_for_save = required_for_save;
        self
    }

    /// 覆写本地化键（构建视图时将按 `LocKey` 规范严格校验）。
    #[must_use]
    pub fn with_loc_key(mut self, loc_key: impl Into<String>) -> Self {
        self.loc_key = loc_key.into();
        self
    }

    /// 覆写诊断码。
    #[must_use]
    pub fn with_diagnostic_code(mut self, diagnostic_code: impl Into<String>) -> Self {
        self.diagnostic_code = diagnostic_code.into();
        self
    }

    fn canonical_sort_key(
        &self,
    ) -> (
        &str,
        u32,
        Option<&str>,
        Option<&str>,
        Option<u32>,
        Option<u32>,
        bool,
        &str,
        &str,
    ) {
        (
            self.mod_id.as_str(),
            self.reason.discriminant(),
            self.expected_version.as_deref(),
            self.actual_version.as_deref(),
            self.expected_load_index,
            self.actual_load_index,
            self.required_for_save,
            self.diagnostic_code.as_str(),
            self.loc_key.as_str(),
        )
    }
}

/// 构建 [`ModQuarantineViewModel`] 的原始隔离存档输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedSaveInput {
    /// 存档槽位唯一 ID。
    pub slot_id: String,
    /// 存档唯一标识。
    pub save_id: String,
    /// 存档标题本地化键（必须满足 `LocKey` 规范，严禁裸自然语言文案）。
    pub title_loc_key: String,
    /// 存档修订号。
    pub save_revision: u64,
    /// 触发隔离时的确定性逻辑刻（零墙钟）。
    pub quarantined_tick: u64,
    /// 显式声明的隔离原因集合（构建时会自动并入所有 `issues` 的原因）。
    pub reasons: BTreeSet<QuarantineReason>,
    /// 关联的缺失/冲突 Mod 明细列表（构建时自动规范化排序与去重）。
    pub issues: Vec<ModCompatibilityIssue>,
    /// 可选的风险等级下限覆写（最终风险取推导风险与该覆写的最大值）。
    pub explicit_risk_override: Option<QuarantineRiskLevel>,
}

impl QuarantinedSaveInput {
    /// 创建一条隔离存档输入描述。
    #[must_use]
    pub fn new(
        slot_id: impl Into<String>,
        save_id: impl Into<String>,
        title_loc_key: impl Into<String>,
    ) -> Self {
        Self {
            slot_id: slot_id.into(),
            save_id: save_id.into(),
            title_loc_key: title_loc_key.into(),
            save_revision: 1,
            quarantined_tick: 0,
            reasons: BTreeSet::new(),
            issues: Vec::new(),
            explicit_risk_override: None,
        }
    }

    /// 设置存档修订号。
    #[must_use]
    pub const fn with_save_revision(mut self, save_revision: u64) -> Self {
        self.save_revision = save_revision;
        self
    }

    /// 设置隔离逻辑刻。
    #[must_use]
    pub const fn with_quarantined_tick(mut self, quarantined_tick: u64) -> Self {
        self.quarantined_tick = quarantined_tick;
        self
    }

    /// 添加一个隔离原因。
    #[must_use]
    pub fn with_reason(mut self, reason: QuarantineReason) -> Self {
        self.reasons.insert(reason);
        self
    }

    /// 批量添加隔离原因。
    #[must_use]
    pub fn with_reasons(mut self, reasons: impl IntoIterator<Item = QuarantineReason>) -> Self {
        self.reasons.extend(reasons);
        self
    }

    /// 添加一条 Mod 兼容性明细。
    #[must_use]
    pub fn with_issue(mut self, issue: ModCompatibilityIssue) -> Self {
        self.issues.push(issue);
        self
    }

    /// 批量添加 Mod 兼容性明细。
    #[must_use]
    pub fn with_issues(mut self, issues: impl IntoIterator<Item = ModCompatibilityIssue>) -> Self {
        self.issues.extend(issues);
        self
    }

    /// 设置风险等级下限覆写。
    #[must_use]
    pub const fn with_risk_override(mut self, risk_level: QuarantineRiskLevel) -> Self {
        self.explicit_risk_override = Some(risk_level);
        self
    }
}

/// 隔离仓中单条存档的只读视图投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedSaveEntryView {
    /// 存档槽位唯一 ID。
    pub slot_id: String,
    /// 存档唯一标识。
    pub save_id: String,
    /// 存档标题本地化键（`LocKey`）。
    pub title_loc_key: String,
    /// 存档修订号。
    pub save_revision: u64,
    /// 隔离逻辑刻（零墙钟）。
    pub quarantined_tick: u64,
    /// 全部隔离原因集合（按 `BTreeSet` 规范有序）。
    pub reasons: BTreeSet<QuarantineReason>,
    /// 主隔离原因（按风险等级优先、再按判别值降序确定性选取）。
    pub primary_reason: QuarantineReason,
    /// 推导后的综合风险等级。
    pub risk_level: QuarantineRiskLevel,
    /// 推导后的可恢复性评估结果。
    pub readiness: RecoveryReadiness,
    /// 规范排序且去重后的缺失/冲突 Mod 明细。
    pub issues: Vec<ModCompatibilityIssue>,
    /// 缺失 Mod ID 集合。
    pub missing_mod_ids: BTreeSet<String>,
    /// 冲突/漂移/损坏 Mod ID 集合。
    pub conflicting_mod_ids: BTreeSet<String>,
    /// 该条目的确定性 BLAKE3 指纹。
    pub entry_digest_blake3: [u8; 32],
    /// 永久丢弃操作所需的确定性二次确认令牌。
    pub discard_confirmation_token: String,
}

impl QuarantinedSaveEntryView {
    /// 返回条目指纹的小写 64 字符十六进制表示。
    #[must_use]
    pub fn entry_digest_hex(&self) -> String {
        hash_to_hex(&self.entry_digest_blake3)
    }

    /// 重新计算当前条目的确定性 BLAKE3 指纹。
    #[must_use]
    pub fn compute_entry_digest_blake3(&self) -> [u8; 32] {
        compute_entry_digest_raw(
            &self.slot_id,
            &self.save_id,
            &self.title_loc_key,
            self.save_revision,
            self.quarantined_tick,
            &self.reasons,
            self.primary_reason,
            self.risk_level,
            self.readiness,
            &self.issues,
            &self.missing_mod_ids,
            &self.conflicting_mod_ids,
        )
    }
}

/// 隔离仓列表的确定性过滤条件组合。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModQuarantineFilter {
    /// 最低风险等级过滤（`None` 表示不限）。
    pub min_risk_level: Option<QuarantineRiskLevel>,
    /// 按指定隔离原因过滤（`None` 表示不限）。
    pub reason: Option<QuarantineReason>,
    /// 按指定可恢复性过滤（`None` 表示不限）。
    pub readiness: Option<RecoveryReadiness>,
    /// 关键词检索（ASCII 大小写不敏感匹配 `slot_id`、`save_id`、`title_loc_key`、关联 `mod_id` 与诊断码）。
    pub keyword: String,
}

impl ModQuarantineFilter {
    /// 创建默认过滤器（不过滤任何条目）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置最低风险等级过滤条件。
    #[must_use]
    pub const fn with_min_risk_level(mut self, min_risk_level: QuarantineRiskLevel) -> Self {
        self.min_risk_level = Some(min_risk_level);
        self
    }

    /// 设置隔离原因过滤条件。
    #[must_use]
    pub const fn with_reason(mut self, reason: QuarantineReason) -> Self {
        self.reason = Some(reason);
        self
    }

    /// 设置可恢复性过滤条件。
    #[must_use]
    pub const fn with_readiness(mut self, readiness: RecoveryReadiness) -> Self {
        self.readiness = Some(readiness);
        self
    }

    /// 设置关键词过滤条件。
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.keyword = keyword.into();
        self
    }

    /// 判断给定隔离条目是否满足当前过滤条件。
    #[must_use]
    pub fn matches(&self, entry: &QuarantinedSaveEntryView) -> bool {
        if let Some(min_risk) = self.min_risk_level
            && entry.risk_level < min_risk
        {
            return false;
        }
        if let Some(reason) = self.reason
            && !entry.reasons.contains(&reason)
        {
            return false;
        }
        if let Some(readiness) = self.readiness
            && entry.readiness != readiness
        {
            return false;
        }
        let needle = self.keyword.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return true;
        }
        if entry.slot_id.to_ascii_lowercase().contains(&needle)
            || entry.save_id.to_ascii_lowercase().contains(&needle)
            || entry.title_loc_key.to_ascii_lowercase().contains(&needle)
            || entry
                .primary_reason
                .code()
                .to_ascii_lowercase()
                .contains(&needle)
        {
            return true;
        }
        if entry
            .missing_mod_ids
            .iter()
            .any(|id| id.to_ascii_lowercase().contains(&needle))
            || entry
                .conflicting_mod_ids
                .iter()
                .any(|id| id.to_ascii_lowercase().contains(&needle))
        {
            return true;
        }
        entry.issues.iter().any(|issue| {
            issue.mod_id.to_ascii_lowercase().contains(&needle)
                || issue.diagnostic_code.to_ascii_lowercase().contains(&needle)
                || issue.loc_key.to_ascii_lowercase().contains(&needle)
        })
    }
}

/// 隔离仓视图快照的确定性统计摘要。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModQuarantineSummary {
    /// 隔离仓全部条目总数（过滤前）。
    pub total_entries: u32,
    /// 当前筛选后可见条目数。
    pub visible_entries: u32,
    /// 可自动恢复的条目数（全量口径）。
    pub auto_recoverable_count: u32,
    /// 需预览后迁移的条目数（全量口径）。
    pub migratable_count: u32,
    /// 需人工修复的条目数（全量口径）。
    pub manual_repair_count: u32,
    /// 不可恢复的条目数（全量口径）。
    pub unrecoverable_count: u32,
    /// 按风险等级分组计数（全量口径，有序 `BTreeMap`）。
    pub counts_by_risk: BTreeMap<QuarantineRiskLevel, u32>,
    /// 按隔离原因分组计数（全量口径，单条目多原因分别累计，有序 `BTreeMap`）。
    pub counts_by_reason: BTreeMap<QuarantineReason, u32>,
}

/// 隔离仓视图的不可变投影快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineViewSnapshot {
    /// 快照模式版本号。
    pub schema_version: u32,
    /// 视图修订号（每次状态变更单调递增）。
    pub view_revision: u64,
    /// 当前选中的存档槽位 ID（如有）。
    pub selected_slot_id: Option<String>,
    /// 当前激活的过滤条件。
    pub filter: ModQuarantineFilter,
    /// 当前激活的排序规则。
    pub sort_order: QuarantineSortOrder,
    /// 汇总统计信息。
    pub summary: ModQuarantineSummary,
    /// 过滤并排序后的隔离仓条目列表。
    pub entries: Vec<QuarantinedSaveEntryView>,
    /// 快照级确定性 BLAKE3 指纹。
    pub digest_blake3: [u8; 32],
}

impl ModQuarantineViewSnapshot {
    /// 返回快照指纹的小写 64 字符十六进制表示。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        hash_to_hex(&self.digest_blake3)
    }

    /// 重新计算当前快照的确定性 BLAKE3 指纹。
    #[must_use]
    pub fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(MOD_QUARANTINE_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.view_revision);
        write_opt_str_hash(&mut hasher, self.selected_slot_id.as_deref());
        write_filter_hash(&mut hasher, &self.filter);
        hasher.write_u32(self.sort_order.discriminant());
        write_summary_hash(&mut hasher, &self.summary);
        hasher.write_u64(self.entries.len() as u64);
        for entry in &self.entries {
            hasher.write_bytes(&entry.entry_digest_blake3);
            hasher.write_str(&entry.discard_confirmation_token);
        }
        hasher.finalize()
    }
}

/// 只读恢复预览中的单条 Mod 变更差异项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineRecoveryDiffItem {
    /// 涉及的 Mod ID。
    pub mod_id: String,
    /// 操作说明本地化键（`LocKey`）。
    pub operation_loc_key: String,
    /// 关联的机器可读诊断码。
    pub diagnostic_code: String,
    /// 变更前的值（版本号或加载索引字符串）。
    pub from_value: Option<String>,
    /// 变更后的值（版本号或加载索引字符串）。
    pub to_value: Option<String>,
}

/// 玩家/编辑器请求恢复前的只读差异预览结果（零副作用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineRecoveryPreview {
    /// 目标槽位 ID。
    pub slot_id: String,
    /// 目标存档 ID。
    pub save_id: String,
    /// 当前可恢复性评估。
    pub readiness: RecoveryReadiness,
    /// 当前风险等级。
    pub risk_level: QuarantineRiskLevel,
    /// 是否允许执行安全恢复。
    pub can_safe_recover: bool,
    /// 是否建议在恢复前创建备份快照。
    pub requires_backup: bool,
    /// 摘要本地化键（`LocKey`）。
    pub summary_loc_key: String,
    /// 规范有序的恢复差异项列表。
    pub diff_items: Vec<QuarantineRecoveryDiffItem>,
    /// 预览结果的确定性 BLAKE3 指纹。
    pub preview_digest_blake3: [u8; 32],
}

impl QuarantineRecoveryPreview {
    /// 返回预览指纹的小写 64 字符十六进制表示。
    #[must_use]
    pub fn preview_digest_hex(&self) -> String {
        hash_to_hex(&self.preview_digest_blake3)
    }
}

/// 面向 UI 与编辑器的隔离仓意图输入动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineAction {
    /// 选中指定隔离槽位。
    SelectEntry {
        /// 目标槽位 ID。
        slot_id: String,
    },
    /// 清空当前选中态。
    ClearSelection,
    /// 更新过滤条件。
    SetFilter {
        /// 新过滤条件。
        filter: ModQuarantineFilter,
    },
    /// 更新排序规则。
    SetSortOrder {
        /// 新排序规则。
        sort_order: QuarantineSortOrder,
    },
    /// 生成指定槽位的只读恢复差异预览（不修改持久化状态）。
    PreviewRecoveryDiff {
        /// 目标槽位 ID。
        slot_id: String,
    },
    /// 请求对指定槽位执行安全恢复或迁移（受可恢复性门禁约束）。
    RequestSafeRecover {
        /// 目标槽位 ID。
        slot_id: String,
        /// 是否在恢复前创建备份快照。
        create_backup: bool,
    },
    /// 请求永久丢弃指定隔离槽位（必须提供匹配的显式二次确认令牌）。
    RequestPermanentDiscard {
        /// 目标槽位 ID。
        slot_id: String,
        /// 显式二次确认令牌（缺失、为空或不匹配均会被拒绝）。
        confirmation_token: Option<String>,
    },
}

/// 视图模型校验通过后输出给宿主层的受控意图命令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineIntent {
    /// 受控安全恢复/迁移意图。
    SafeRecover {
        /// 目标槽位 ID。
        slot_id: String,
        /// 目标存档 ID。
        save_id: String,
        /// 校验时的条目指纹（供宿主层做乐观并发校验）。
        entry_digest_blake3: [u8; 32],
        /// 是否在恢复前创建备份快照。
        create_backup: bool,
        /// 评估时的可恢复性级别。
        readiness: RecoveryReadiness,
        /// 动作展示本地化键（`LocKey`）。
        action_loc_key: String,
    },
    /// 已通过二次确认令牌校验的永久丢弃意图。
    PermanentDiscard {
        /// 目标槽位 ID。
        slot_id: String,
        /// 目标存档 ID。
        save_id: String,
        /// 校验时的条目指纹。
        entry_digest_blake3: [u8; 32],
        /// 通过校验的二次确认令牌。
        confirmation_token: String,
        /// 动作展示本地化键（`LocKey`）。
        action_loc_key: String,
    },
}

/// 动作分发成功后的结构化回报。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineActionOutcome {
    /// 选中槽位已更新。
    SelectionUpdated {
        /// 最新选中的槽位 ID。
        selected_slot_id: Option<String>,
    },
    /// 过滤条件已更新。
    FilterUpdated,
    /// 排序规则已更新。
    SortOrderUpdated {
        /// 最新排序规则。
        sort_order: QuarantineSortOrder,
    },
    /// 只读恢复差异预览已生成。
    RecoveryPreview(QuarantineRecoveryPreview),
    /// 受控意图命令已入队待宿主执行。
    IntentQueued(ModQuarantineIntent),
}

/// 隔离仓构建与动作执行过程中的结构化错误（零裸自然语言文案）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineActionError {
    /// 目标槽位 ID 为空。
    EmptySlotId,
    /// 目标存档 ID 为空。
    EmptySaveId {
        /// 关联槽位 ID。
        slot_id: String,
    },
    /// 存在重复的存档槽位 ID。
    DuplicateSlot {
        /// 重复的槽位 ID。
        slot_id: String,
    },
    /// 隔离条目缺少任何隔离原因。
    EmptyReasons {
        /// 关联槽位 ID。
        slot_id: String,
    },
    /// 字段不符合 `LocKey` 命名规范（拒绝裸自然语言文案）。
    InvalidLocKey {
        /// 字段名。
        field: &'static str,
        /// 非法键值。
        value: String,
    },
    /// 动作引用的槽位不存在。
    UnknownSlot {
        /// 目标槽位 ID。
        slot_id: String,
    },
    /// 目标条目当前可恢复性不允许直接安全恢复。
    RecoveryBlocked {
        /// 目标槽位 ID。
        slot_id: String,
        /// 当前可恢复性。
        readiness: RecoveryReadiness,
        /// 诊断码。
        diagnostic_code: &'static str,
        /// 本地化键（`LocKey`）。
        loc_key: &'static str,
    },
    /// 永久丢弃操作缺少显式二次确认令牌。
    ConfirmationRequired {
        /// 目标槽位 ID。
        slot_id: String,
        /// 诊断码。
        diagnostic_code: &'static str,
        /// 本地化键（`LocKey`）。
        loc_key: &'static str,
    },
    /// 永久丢弃操作提供的二次确认令牌无效或不匹配。
    InvalidConfirmationToken {
        /// 目标槽位 ID。
        slot_id: String,
        /// 诊断码。
        diagnostic_code: &'static str,
        /// 本地化键（`LocKey`）。
        loc_key: &'static str,
    },
}

impl ModQuarantineActionError {
    /// 返回稳定的机器可读错误诊断码。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptySlotId => "E_UI_QUARANTINE_EMPTY_SLOT_ID",
            Self::EmptySaveId { .. } => "E_UI_QUARANTINE_EMPTY_SAVE_ID",
            Self::DuplicateSlot { .. } => "E_UI_QUARANTINE_DUPLICATE_SLOT",
            Self::EmptyReasons { .. } => "E_UI_QUARANTINE_EMPTY_REASONS",
            Self::InvalidLocKey { .. } => "E_UI_QUARANTINE_INVALID_LOC_KEY",
            Self::UnknownSlot { .. } => "E_UI_QUARANTINE_UNKNOWN_SLOT",
            Self::RecoveryBlocked {
                diagnostic_code, ..
            }
            | Self::ConfirmationRequired {
                diagnostic_code, ..
            }
            | Self::InvalidConfirmationToken {
                diagnostic_code, ..
            } => diagnostic_code,
        }
    }
}

impl fmt::Display for ModQuarantineActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySlotId => f.write_str("E_UI_QUARANTINE_EMPTY_SLOT_ID"),
            Self::EmptySaveId { slot_id } => {
                write!(f, "E_UI_QUARANTINE_EMPTY_SAVE_ID(slot_id={slot_id})")
            }
            Self::DuplicateSlot { slot_id } => {
                write!(f, "E_UI_QUARANTINE_DUPLICATE_SLOT(slot_id={slot_id})")
            }
            Self::EmptyReasons { slot_id } => {
                write!(f, "E_UI_QUARANTINE_EMPTY_REASONS(slot_id={slot_id})")
            }
            Self::InvalidLocKey { field, value } => {
                write!(
                    f,
                    "E_UI_QUARANTINE_INVALID_LOC_KEY(field={field}, value={value})"
                )
            }
            Self::UnknownSlot { slot_id } => {
                write!(f, "E_UI_QUARANTINE_UNKNOWN_SLOT(slot_id={slot_id})")
            }
            Self::RecoveryBlocked {
                slot_id,
                readiness,
                diagnostic_code,
                loc_key,
            } => write!(
                f,
                "{diagnostic_code}(slot_id={slot_id}, readiness={}, loc_key={loc_key})",
                readiness.as_str()
            ),
            Self::ConfirmationRequired {
                slot_id,
                diagnostic_code,
                loc_key,
            } => write!(f, "{diagnostic_code}(slot_id={slot_id}, loc_key={loc_key})"),
            Self::InvalidConfirmationToken {
                slot_id,
                diagnostic_code,
                loc_key,
            } => write!(f, "{diagnostic_code}(slot_id={slot_id}, loc_key={loc_key})"),
        }
    }
}

impl std::error::Error for ModQuarantineActionError {}

/// 规范化 RON / JSON 严格解析与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineCodecError {
    /// 语法或词法解析失败。
    SyntaxError {
        /// 格式名称（`"json"` 或 `"ron"`）。
        format: &'static str,
        /// 错误字节偏移。
        offset: usize,
        /// 诊断码。
        code: &'static str,
    },
    /// 检测到未知字段（严格 `deny_unknown_fields` 语义）。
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
    /// 字段值非法（枚举值、十六进制摘要、确认令牌或 `LocKey` 无效）。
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
    /// 摘要校验失败（条目或快照指纹与载荷不一致）。
    DigestMismatch {
        /// 上下文标识。
        context: &'static str,
        /// 载荷中声明的十六进制摘要。
        declared_hex: String,
        /// 重新计算的十六进制摘要。
        computed_hex: String,
    },
}

impl fmt::Display for ModQuarantineCodecError {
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
                "E_UI_QUARANTINE_CODEC_UNKNOWN_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::DuplicateField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_QUARANTINE_CODEC_DUPLICATE_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::MissingField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_QUARANTINE_CODEC_MISSING_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::InvalidValue {
                format,
                field,
                value,
            } => write!(
                f,
                "E_UI_QUARANTINE_CODEC_INVALID_VALUE(format={format}, field={field}, value={value})"
            ),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "E_UI_QUARANTINE_CODEC_SCHEMA_VERSION(expected={expected}, actual={actual})"
            ),
            Self::DigestMismatch {
                context,
                declared_hex,
                computed_hex,
            } => write!(
                f,
                "E_UI_QUARANTINE_CODEC_DIGEST_MISMATCH(context={context}, declared={declared_hex}, computed={computed_hex})"
            ),
        }
    }
}

impl std::error::Error for ModQuarantineCodecError {}

/// UI 层 Mod 存档隔离仓与兼容性诊断视图模型。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModQuarantineViewModel {
    entries: BTreeMap<String, QuarantinedSaveEntryView>,
    selected_slot_id: Option<String>,
    filter: ModQuarantineFilter,
    sort_order: QuarantineSortOrder,
    view_revision: u64,
    pending_intents: Vec<ModQuarantineIntent>,
}

impl ModQuarantineViewModel {
    /// 创建空的隔离仓视图模型。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 从一组原始隔离存档描述构建确定性视图模型（输入顺序无关）。
    pub fn from_entries(inputs: &[QuarantinedSaveInput]) -> Result<Self, ModQuarantineActionError> {
        let mut entries = BTreeMap::new();
        for input in inputs {
            let projected = project_entry(input)?;
            if entries.contains_key(&projected.slot_id) {
                return Err(ModQuarantineActionError::DuplicateSlot {
                    slot_id: projected.slot_id,
                });
            }
            entries.insert(projected.slot_id.clone(), projected);
        }
        Ok(Self {
            entries,
            selected_slot_id: None,
            filter: ModQuarantineFilter::default(),
            sort_order: QuarantineSortOrder::default(),
            view_revision: 0,
            pending_intents: Vec::new(),
        })
    }

    /// 返回隔离仓条目总数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 判断隔离仓是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回当前选中的槽位 ID。
    #[must_use]
    pub fn selected_slot_id(&self) -> Option<&str> {
        self.selected_slot_id.as_deref()
    }

    /// 返回当前激活的过滤条件。
    #[must_use]
    pub const fn filter(&self) -> &ModQuarantineFilter {
        &self.filter
    }

    /// 返回当前激活的排序规则。
    #[must_use]
    pub const fn sort_order(&self) -> QuarantineSortOrder {
        self.sort_order
    }

    /// 按槽位 ID 查询单条隔离仓只读视图。
    #[must_use]
    pub fn entry(&self, slot_id: &str) -> Option<&QuarantinedSaveEntryView> {
        self.entries.get(slot_id)
    }

    /// 返回当前待宿主消费的受控意图命令只读切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[ModQuarantineIntent] {
        &self.pending_intents
    }

    /// 取出并清空待宿主消费的受控意图命令队列。
    pub fn drain_pending_intents(&mut self) -> Vec<ModQuarantineIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 计算视图模型内部状态的确定性 BLAKE3 指纹。
    #[must_use]
    pub fn state_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(MOD_QUARANTINE_STATE_DIGEST_DOMAIN);
        hasher.write_u32(MOD_QUARANTINE_VIEW_SCHEMA_VERSION);
        hasher.write_u64(self.view_revision);
        write_opt_str_hash(&mut hasher, self.selected_slot_id.as_deref());
        write_filter_hash(&mut hasher, &self.filter);
        hasher.write_u32(self.sort_order.discriminant());
        hasher.write_u64(self.entries.len() as u64);
        for entry in self.entries.values() {
            hasher.write_bytes(&entry.entry_digest_blake3);
        }
        hasher.write_u64(self.pending_intents.len() as u64);
        for intent in &self.pending_intents {
            write_intent_hash(&mut hasher, intent);
        }
        hasher.finalize()
    }

    /// 分发 UI/编辑器意图动作并返回结构化结果或门禁错误。
    pub fn dispatch(
        &mut self,
        action: ModQuarantineAction,
    ) -> Result<ModQuarantineActionOutcome, ModQuarantineActionError> {
        match action {
            ModQuarantineAction::SelectEntry { slot_id } => {
                if !self.entries.contains_key(&slot_id) {
                    return Err(ModQuarantineActionError::UnknownSlot { slot_id });
                }
                if self.selected_slot_id.as_deref() != Some(slot_id.as_str()) {
                    self.selected_slot_id = Some(slot_id);
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                Ok(ModQuarantineActionOutcome::SelectionUpdated {
                    selected_slot_id: self.selected_slot_id.clone(),
                })
            }
            ModQuarantineAction::ClearSelection => {
                if self.selected_slot_id.is_some() {
                    self.selected_slot_id = None;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                Ok(ModQuarantineActionOutcome::SelectionUpdated {
                    selected_slot_id: None,
                })
            }
            ModQuarantineAction::SetFilter { filter } => {
                if self.filter != filter {
                    self.filter = filter;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                Ok(ModQuarantineActionOutcome::FilterUpdated)
            }
            ModQuarantineAction::SetSortOrder { sort_order } => {
                if self.sort_order != sort_order {
                    self.sort_order = sort_order;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                Ok(ModQuarantineActionOutcome::SortOrderUpdated { sort_order })
            }
            ModQuarantineAction::PreviewRecoveryDiff { slot_id } => {
                let entry = self
                    .entries
                    .get(&slot_id)
                    .ok_or_else(|| ModQuarantineActionError::UnknownSlot { slot_id })?;
                Ok(ModQuarantineActionOutcome::RecoveryPreview(
                    build_recovery_preview(entry),
                ))
            }
            ModQuarantineAction::RequestSafeRecover {
                slot_id,
                create_backup,
            } => {
                let entry = self.entries.get(&slot_id).ok_or_else(|| {
                    ModQuarantineActionError::UnknownSlot {
                        slot_id: slot_id.clone(),
                    }
                })?;
                if !entry.readiness.allows_safe_recover() {
                    return Err(ModQuarantineActionError::RecoveryBlocked {
                        slot_id,
                        readiness: entry.readiness,
                        diagnostic_code: "E_UI_QUARANTINE_RECOVERY_BLOCKED",
                        loc_key: "ui.mod_quarantine.error.recovery_blocked",
                    });
                }
                let intent = ModQuarantineIntent::SafeRecover {
                    slot_id: entry.slot_id.clone(),
                    save_id: entry.save_id.clone(),
                    entry_digest_blake3: entry.entry_digest_blake3,
                    create_backup: create_backup || entry.readiness.requires_backup_by_default(),
                    readiness: entry.readiness,
                    action_loc_key: "ui.mod_quarantine.action.safe_recover".to_owned(),
                };
                self.pending_intents.push(intent.clone());
                self.view_revision = self.view_revision.saturating_add(1);
                Ok(ModQuarantineActionOutcome::IntentQueued(intent))
            }
            ModQuarantineAction::RequestPermanentDiscard {
                slot_id,
                confirmation_token,
            } => {
                let entry = self.entries.get(&slot_id).ok_or_else(|| {
                    ModQuarantineActionError::UnknownSlot {
                        slot_id: slot_id.clone(),
                    }
                })?;
                let provided = confirmation_token
                    .as_deref()
                    .map(str::trim)
                    .filter(|token| !token.is_empty())
                    .ok_or_else(|| ModQuarantineActionError::ConfirmationRequired {
                        slot_id: slot_id.clone(),
                        diagnostic_code: "E_UI_QUARANTINE_CONFIRMATION_REQUIRED",
                        loc_key: "ui.mod_quarantine.error.confirmation_required",
                    })?;
                if provided != entry.discard_confirmation_token {
                    return Err(ModQuarantineActionError::InvalidConfirmationToken {
                        slot_id,
                        diagnostic_code: "E_UI_QUARANTINE_INVALID_CONFIRMATION_TOKEN",
                        loc_key: "ui.mod_quarantine.error.invalid_confirmation_token",
                    });
                }
                let intent = ModQuarantineIntent::PermanentDiscard {
                    slot_id: entry.slot_id.clone(),
                    save_id: entry.save_id.clone(),
                    entry_digest_blake3: entry.entry_digest_blake3,
                    confirmation_token: provided.to_owned(),
                    action_loc_key: "ui.mod_quarantine.action.permanent_discard".to_owned(),
                };
                self.pending_intents.push(intent.clone());
                self.view_revision = self.view_revision.saturating_add(1);
                Ok(ModQuarantineActionOutcome::IntentQueued(intent))
            }
        }
    }

    /// 投影当前隔离仓视图的不可变确定性快照。
    #[must_use]
    pub fn snapshot(&self) -> ModQuarantineViewSnapshot {
        let mut summary = ModQuarantineSummary {
            total_entries: self.entries.len() as u32,
            ..ModQuarantineSummary::default()
        };
        let mut visible = Vec::new();
        for entry in self.entries.values() {
            match entry.readiness {
                RecoveryReadiness::AutoRecoverable => summary.auto_recoverable_count += 1,
                RecoveryReadiness::MigratableWithReview => summary.migratable_count += 1,
                RecoveryReadiness::ManualRepairRequired => summary.manual_repair_count += 1,
                RecoveryReadiness::Unrecoverable => summary.unrecoverable_count += 1,
            }
            *summary.counts_by_risk.entry(entry.risk_level).or_insert(0) += 1;
            for &reason in &entry.reasons {
                *summary.counts_by_reason.entry(reason).or_insert(0) += 1;
            }
            if self.filter.matches(entry) {
                visible.push(entry.clone());
            }
        }
        sort_entries(&mut visible, self.sort_order);
        summary.visible_entries = visible.len() as u32;

        let mut snapshot = ModQuarantineViewSnapshot {
            schema_version: MOD_QUARANTINE_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            selected_slot_id: self.selected_slot_id.clone(),
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            summary,
            entries: visible,
            digest_blake3: [0u8; 32],
        };
        snapshot.digest_blake3 = snapshot.compute_digest_blake3();
        snapshot
    }
}

/// 根据槽位 ID 与条目指纹派生确定性的永久丢弃二次确认令牌。
#[must_use]
pub fn compute_discard_confirmation_token(slot_id: &str, entry_digest: &[u8; 32]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(MOD_QUARANTINE_DISCARD_TOKEN_DOMAIN);
    hasher.write_str(slot_id);
    hasher.write_bytes(entry_digest);
    let digest = hasher.finalize();
    let hex = hash_to_hex(&digest);
    format!("discard-{}", &hex[..16])
}

fn project_entry(
    input: &QuarantinedSaveInput,
) -> Result<QuarantinedSaveEntryView, ModQuarantineActionError> {
    let slot_id = input.slot_id.trim();
    if slot_id.is_empty() {
        return Err(ModQuarantineActionError::EmptySlotId);
    }
    let save_id = input.save_id.trim();
    if save_id.is_empty() {
        return Err(ModQuarantineActionError::EmptySaveId {
            slot_id: slot_id.to_owned(),
        });
    }
    if validate_loc_key(&input.title_loc_key).is_err() {
        return Err(ModQuarantineActionError::InvalidLocKey {
            field: "title_loc_key",
            value: input.title_loc_key.clone(),
        });
    }

    let mut reasons = input.reasons.clone();
    let mut issues = input.issues.clone();
    for issue in &issues {
        if validate_loc_key(&issue.loc_key).is_err() {
            return Err(ModQuarantineActionError::InvalidLocKey {
                field: "issue.loc_key",
                value: issue.loc_key.clone(),
            });
        }
        reasons.insert(issue.reason);
    }
    if reasons.is_empty() {
        return Err(ModQuarantineActionError::EmptyReasons {
            slot_id: slot_id.to_owned(),
        });
    }

    issues.sort_by(|a, b| a.canonical_sort_key().cmp(&b.canonical_sort_key()));
    issues.dedup();

    let mut missing_mod_ids = BTreeSet::new();
    let mut conflicting_mod_ids = BTreeSet::new();
    let mut has_required_missing_mod = false;
    for issue in &issues {
        if issue.reason == QuarantineReason::MissingMod {
            missing_mod_ids.insert(issue.mod_id.clone());
            if issue.required_for_save {
                has_required_missing_mod = true;
            }
        } else {
            conflicting_mod_ids.insert(issue.mod_id.clone());
        }
    }

    let primary_reason = select_primary_reason(&reasons);
    let derived_risk = reasons
        .iter()
        .map(|reason| reason.default_risk_level())
        .max()
        .unwrap_or(QuarantineRiskLevel::Low);
    let mut risk_level = match input.explicit_risk_override {
        Some(override_risk) if override_risk > derived_risk => override_risk,
        _ => derived_risk,
    };
    if has_required_missing_mod && risk_level < QuarantineRiskLevel::Critical {
        risk_level = QuarantineRiskLevel::Critical;
    }

    let readiness = evaluate_readiness(&reasons, has_required_missing_mod);
    let entry_digest_blake3 = compute_entry_digest_raw(
        slot_id,
        save_id,
        &input.title_loc_key,
        input.save_revision,
        input.quarantined_tick,
        &reasons,
        primary_reason,
        risk_level,
        readiness,
        &issues,
        &missing_mod_ids,
        &conflicting_mod_ids,
    );
    let discard_confirmation_token =
        compute_discard_confirmation_token(slot_id, &entry_digest_blake3);

    Ok(QuarantinedSaveEntryView {
        slot_id: slot_id.to_owned(),
        save_id: save_id.to_owned(),
        title_loc_key: input.title_loc_key.clone(),
        save_revision: input.save_revision,
        quarantined_tick: input.quarantined_tick,
        reasons,
        primary_reason,
        risk_level,
        readiness,
        issues,
        missing_mod_ids,
        conflicting_mod_ids,
        entry_digest_blake3,
        discard_confirmation_token,
    })
}

fn select_primary_reason(reasons: &BTreeSet<QuarantineReason>) -> QuarantineReason {
    reasons
        .iter()
        .copied()
        .max_by(|a, b| {
            a.default_risk_level()
                .cmp(&b.default_risk_level())
                .then_with(|| a.discriminant().cmp(&b.discriminant()))
        })
        .unwrap_or(QuarantineReason::LoadOrderMismatch)
}

fn evaluate_readiness(
    reasons: &BTreeSet<QuarantineReason>,
    has_required_missing_mod: bool,
) -> RecoveryReadiness {
    if reasons.contains(&QuarantineReason::SchemaIncompatible) {
        RecoveryReadiness::Unrecoverable
    } else if reasons.contains(&QuarantineReason::IntegrityHashMismatch) || has_required_missing_mod
    {
        RecoveryReadiness::ManualRepairRequired
    } else if reasons.contains(&QuarantineReason::MissingMod)
        || reasons.contains(&QuarantineReason::VersionDrift)
    {
        RecoveryReadiness::MigratableWithReview
    } else {
        RecoveryReadiness::AutoRecoverable
    }
}

fn sort_entries(entries: &mut [QuarantinedSaveEntryView], sort_order: QuarantineSortOrder) {
    entries.sort_by(|a, b| match sort_order {
        QuarantineSortOrder::RiskDescThenSlotAsc => b
            .risk_level
            .cmp(&a.risk_level)
            .then_with(|| b.quarantined_tick.cmp(&a.quarantined_tick))
            .then_with(|| a.slot_id.cmp(&b.slot_id)),
        QuarantineSortOrder::SlotIdAsc => a.slot_id.cmp(&b.slot_id),
        QuarantineSortOrder::ReadinessThenRiskDesc => a
            .readiness
            .discriminant()
            .cmp(&b.readiness.discriminant())
            .then_with(|| b.risk_level.cmp(&a.risk_level))
            .then_with(|| a.slot_id.cmp(&b.slot_id)),
        QuarantineSortOrder::TickDescThenSlotAsc => b
            .quarantined_tick
            .cmp(&a.quarantined_tick)
            .then_with(|| a.slot_id.cmp(&b.slot_id)),
    });
}

fn build_recovery_preview(entry: &QuarantinedSaveEntryView) -> QuarantineRecoveryPreview {
    let mut diff_items = Vec::with_capacity(entry.issues.len());
    for issue in &entry.issues {
        let (from_value, to_value) = match issue.reason {
            QuarantineReason::LoadOrderMismatch => (
                issue.expected_load_index.map(|idx| idx.to_string()),
                issue.actual_load_index.map(|idx| idx.to_string()),
            ),
            QuarantineReason::VersionDrift
            | QuarantineReason::MissingMod
            | QuarantineReason::IntegrityHashMismatch
            | QuarantineReason::SchemaIncompatible => {
                (issue.expected_version.clone(), issue.actual_version.clone())
            }
        };
        diff_items.push(QuarantineRecoveryDiffItem {
            mod_id: issue.mod_id.clone(),
            operation_loc_key: issue.reason.recovery_diff_loc_key().to_owned(),
            diagnostic_code: issue.diagnostic_code.clone(),
            from_value,
            to_value,
        });
    }

    let can_safe_recover = entry.readiness.allows_safe_recover();
    let requires_backup = entry.readiness.requires_backup_by_default();
    let summary_loc_key = match entry.readiness {
        RecoveryReadiness::AutoRecoverable => "ui.mod_quarantine.preview.auto_recoverable",
        RecoveryReadiness::MigratableWithReview => "ui.mod_quarantine.preview.migratable",
        RecoveryReadiness::ManualRepairRequired => "ui.mod_quarantine.preview.manual_repair",
        RecoveryReadiness::Unrecoverable => "ui.mod_quarantine.preview.unrecoverable",
    }
    .to_owned();

    let mut hasher = Blake3Hasher::new();
    hasher.write_str(MOD_QUARANTINE_PREVIEW_DIGEST_DOMAIN);
    hasher.write_u32(MOD_QUARANTINE_VIEW_SCHEMA_VERSION);
    hasher.write_bytes(&entry.entry_digest_blake3);
    hasher.write_u32(entry.readiness.discriminant());
    hasher.write_u32(entry.risk_level.discriminant());
    hasher.write_bool(can_safe_recover);
    hasher.write_bool(requires_backup);
    hasher.write_str(&summary_loc_key);
    hasher.write_u64(diff_items.len() as u64);
    for item in &diff_items {
        hasher.write_str(&item.mod_id);
        hasher.write_str(&item.operation_loc_key);
        hasher.write_str(&item.diagnostic_code);
        write_opt_str_hash(&mut hasher, item.from_value.as_deref());
        write_opt_str_hash(&mut hasher, item.to_value.as_deref());
    }
    let preview_digest_blake3 = hasher.finalize();

    QuarantineRecoveryPreview {
        slot_id: entry.slot_id.clone(),
        save_id: entry.save_id.clone(),
        readiness: entry.readiness,
        risk_level: entry.risk_level,
        can_safe_recover,
        requires_backup,
        summary_loc_key,
        diff_items,
        preview_digest_blake3,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_digest_raw(
    slot_id: &str,
    save_id: &str,
    title_loc_key: &str,
    save_revision: u64,
    quarantined_tick: u64,
    reasons: &BTreeSet<QuarantineReason>,
    primary_reason: QuarantineReason,
    risk_level: QuarantineRiskLevel,
    readiness: RecoveryReadiness,
    issues: &[ModCompatibilityIssue],
    missing_mod_ids: &BTreeSet<String>,
    conflicting_mod_ids: &BTreeSet<String>,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(MOD_QUARANTINE_ENTRY_DIGEST_DOMAIN);
    hasher.write_u32(MOD_QUARANTINE_VIEW_SCHEMA_VERSION);
    hasher.write_str(slot_id);
    hasher.write_str(save_id);
    hasher.write_str(title_loc_key);
    hasher.write_u64(save_revision);
    hasher.write_u64(quarantined_tick);
    hasher.write_u64(reasons.len() as u64);
    for reason in reasons {
        hasher.write_u32(reason.discriminant());
    }
    hasher.write_u32(primary_reason.discriminant());
    hasher.write_u32(risk_level.discriminant());
    hasher.write_u32(readiness.discriminant());
    hasher.write_u64(issues.len() as u64);
    for issue in issues {
        hasher.write_str(&issue.mod_id);
        hasher.write_u32(issue.reason.discriminant());
        hasher.write_str(&issue.diagnostic_code);
        hasher.write_str(&issue.loc_key);
        write_opt_str_hash(&mut hasher, issue.expected_version.as_deref());
        write_opt_str_hash(&mut hasher, issue.actual_version.as_deref());
        write_opt_u32_hash(&mut hasher, issue.expected_load_index);
        write_opt_u32_hash(&mut hasher, issue.actual_load_index);
        hasher.write_bool(issue.required_for_save);
    }
    write_str_set_hash(&mut hasher, missing_mod_ids);
    write_str_set_hash(&mut hasher, conflicting_mod_ids);
    hasher.finalize()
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

fn write_opt_u32_hash(hasher: &mut Blake3Hasher, value: Option<u32>) {
    match value {
        Some(num) => {
            hasher.write_bool(true);
            hasher.write_u32(num);
        }
        None => hasher.write_bool(false),
    }
}

fn write_str_set_hash(hasher: &mut Blake3Hasher, values: &BTreeSet<String>) {
    hasher.write_u64(values.len() as u64);
    for value in values {
        hasher.write_str(value);
    }
}

fn write_filter_hash(hasher: &mut Blake3Hasher, filter: &ModQuarantineFilter) {
    write_opt_u32_hash(
        hasher,
        filter.min_risk_level.map(QuarantineRiskLevel::discriminant),
    );
    write_opt_u32_hash(hasher, filter.reason.map(QuarantineReason::discriminant));
    write_opt_u32_hash(
        hasher,
        filter.readiness.map(RecoveryReadiness::discriminant),
    );
    hasher.write_str(&filter.keyword);
}

fn write_summary_hash(hasher: &mut Blake3Hasher, summary: &ModQuarantineSummary) {
    hasher.write_u32(summary.total_entries);
    hasher.write_u32(summary.visible_entries);
    hasher.write_u32(summary.auto_recoverable_count);
    hasher.write_u32(summary.migratable_count);
    hasher.write_u32(summary.manual_repair_count);
    hasher.write_u32(summary.unrecoverable_count);
    hasher.write_u64(summary.counts_by_risk.len() as u64);
    for (&risk, &count) in &summary.counts_by_risk {
        hasher.write_u32(risk.discriminant());
        hasher.write_u32(count);
    }
    hasher.write_u64(summary.counts_by_reason.len() as u64);
    for (&reason, &count) in &summary.counts_by_reason {
        hasher.write_u32(reason.discriminant());
        hasher.write_u32(count);
    }
}

fn write_intent_hash(hasher: &mut Blake3Hasher, intent: &ModQuarantineIntent) {
    match intent {
        ModQuarantineIntent::SafeRecover {
            slot_id,
            save_id,
            entry_digest_blake3,
            create_backup,
            readiness,
            action_loc_key,
        } => {
            hasher.write_u32(1);
            hasher.write_str(slot_id);
            hasher.write_str(save_id);
            hasher.write_bytes(entry_digest_blake3);
            hasher.write_bool(*create_backup);
            hasher.write_u32(readiness.discriminant());
            hasher.write_str(action_loc_key);
        }
        ModQuarantineIntent::PermanentDiscard {
            slot_id,
            save_id,
            entry_digest_blake3,
            confirmation_token,
            action_loc_key,
        } => {
            hasher.write_u32(2);
            hasher.write_str(slot_id);
            hasher.write_str(save_id);
            hasher.write_bytes(entry_digest_blake3);
            hasher.write_str(confirmation_token);
            hasher.write_str(action_loc_key);
        }
    }
}

// ============================================================================
// 规范化 JSON 导出与严格往返解析
// ============================================================================

/// 将 [`ModQuarantineViewSnapshot`] 格式化为确定性 LF 换行规范 JSON 字符串。
#[must_use]
pub fn format_mod_quarantine_snapshot_json(snapshot: &ModQuarantineViewSnapshot) -> String {
    let mut out = String::new();
    format_mod_quarantine_snapshot_json_into(snapshot, &mut out);
    out
}

/// 将 [`ModQuarantineViewSnapshot`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_mod_quarantine_snapshot_json_into(
    snapshot: &ModQuarantineViewSnapshot,
    out: &mut String,
) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_u32_into(out, snapshot.schema_version);
    out.push_str(",\n");

    out.push_str("  \"view_revision\": ");
    push_u64_into(out, snapshot.view_revision);
    out.push_str(",\n");

    out.push_str("  \"selected_slot_id\": ");
    push_json_opt_str(out, snapshot.selected_slot_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"sort_order\": ");
    push_json_str(out, snapshot.sort_order.as_str());
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_str(out, &snapshot.digest_hex());
    out.push_str(",\n");

    out.push_str("  \"filter\": {\n");
    out.push_str("    \"min_risk_level\": ");
    push_json_opt_str(
        out,
        snapshot
            .filter
            .min_risk_level
            .map(QuarantineRiskLevel::as_str),
    );
    out.push_str(",\n");
    out.push_str("    \"reason\": ");
    push_json_opt_str(out, snapshot.filter.reason.map(QuarantineReason::as_str));
    out.push_str(",\n");
    out.push_str("    \"readiness\": ");
    push_json_opt_str(
        out,
        snapshot.filter.readiness.map(RecoveryReadiness::as_str),
    );
    out.push_str(",\n");
    out.push_str("    \"keyword\": ");
    push_json_str(out, &snapshot.filter.keyword);
    out.push_str("\n  },\n");

    out.push_str("  \"summary\": {\n");
    out.push_str("    \"total_entries\": ");
    push_u32_into(out, snapshot.summary.total_entries);
    out.push_str(",\n");
    out.push_str("    \"visible_entries\": ");
    push_u32_into(out, snapshot.summary.visible_entries);
    out.push_str(",\n");
    out.push_str("    \"auto_recoverable_count\": ");
    push_u32_into(out, snapshot.summary.auto_recoverable_count);
    out.push_str(",\n");
    out.push_str("    \"migratable_count\": ");
    push_u32_into(out, snapshot.summary.migratable_count);
    out.push_str(",\n");
    out.push_str("    \"manual_repair_count\": ");
    push_u32_into(out, snapshot.summary.manual_repair_count);
    out.push_str(",\n");
    out.push_str("    \"unrecoverable_count\": ");
    push_u32_into(out, snapshot.summary.unrecoverable_count);
    out.push_str(",\n");
    out.push_str("    \"counts_by_risk\": ");
    push_risk_counts_json(out, &snapshot.summary.counts_by_risk);
    out.push_str(",\n");
    out.push_str("    \"counts_by_reason\": ");
    push_reason_counts_json(out, &snapshot.summary.counts_by_reason);
    out.push_str("\n  },\n");

    out.push_str("  \"entries\": [");
    if !snapshot.entries.is_empty() {
        out.push('\n');
        for (idx, entry) in snapshot.entries.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"slot_id\": ");
            push_json_str(out, &entry.slot_id);
            out.push_str(",\n");
            out.push_str("      \"save_id\": ");
            push_json_str(out, &entry.save_id);
            out.push_str(",\n");
            out.push_str("      \"title_loc_key\": ");
            push_json_str(out, &entry.title_loc_key);
            out.push_str(",\n");
            out.push_str("      \"save_revision\": ");
            push_u64_into(out, entry.save_revision);
            out.push_str(",\n");
            out.push_str("      \"quarantined_tick\": ");
            push_u64_into(out, entry.quarantined_tick);
            out.push_str(",\n");
            out.push_str("      \"reasons\": ");
            push_reason_set_json(out, &entry.reasons);
            out.push_str(",\n");
            out.push_str("      \"primary_reason\": ");
            push_json_str(out, entry.primary_reason.as_str());
            out.push_str(",\n");
            out.push_str("      \"risk_level\": ");
            push_json_str(out, entry.risk_level.as_str());
            out.push_str(",\n");
            out.push_str("      \"readiness\": ");
            push_json_str(out, entry.readiness.as_str());
            out.push_str(",\n");
            out.push_str("      \"missing_mod_ids\": ");
            push_str_set_json(out, &entry.missing_mod_ids);
            out.push_str(",\n");
            out.push_str("      \"conflicting_mod_ids\": ");
            push_str_set_json(out, &entry.conflicting_mod_ids);
            out.push_str(",\n");
            out.push_str("      \"entry_digest_blake3\": ");
            push_json_str(out, &entry.entry_digest_hex());
            out.push_str(",\n");
            out.push_str("      \"discard_confirmation_token\": ");
            push_json_str(out, &entry.discard_confirmation_token);
            out.push_str(",\n");
            out.push_str("      \"issues\": [");
            if !entry.issues.is_empty() {
                out.push('\n');
                for (i_idx, issue) in entry.issues.iter().enumerate() {
                    out.push_str("        {\n");
                    out.push_str("          \"mod_id\": ");
                    push_json_str(out, &issue.mod_id);
                    out.push_str(",\n");
                    out.push_str("          \"reason\": ");
                    push_json_str(out, issue.reason.as_str());
                    out.push_str(",\n");
                    out.push_str("          \"diagnostic_code\": ");
                    push_json_str(out, &issue.diagnostic_code);
                    out.push_str(",\n");
                    out.push_str("          \"loc_key\": ");
                    push_json_str(out, &issue.loc_key);
                    out.push_str(",\n");
                    out.push_str("          \"expected_version\": ");
                    push_json_opt_str(out, issue.expected_version.as_deref());
                    out.push_str(",\n");
                    out.push_str("          \"actual_version\": ");
                    push_json_opt_str(out, issue.actual_version.as_deref());
                    out.push_str(",\n");
                    out.push_str("          \"expected_load_index\": ");
                    push_json_opt_u32(out, issue.expected_load_index);
                    out.push_str(",\n");
                    out.push_str("          \"actual_load_index\": ");
                    push_json_opt_u32(out, issue.actual_load_index);
                    out.push_str(",\n");
                    out.push_str("          \"required_for_save\": ");
                    push_bool_into(out, issue.required_for_save);
                    out.push_str("\n        }");
                    if i_idx + 1 < entry.issues.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("      ");
            }
            out.push_str("]\n    }");
            if idx + 1 < snapshot.entries.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

// ============================================================================
// 规范化 RON 导出与严格往返解析
// ============================================================================

/// 将 [`ModQuarantineViewSnapshot`] 格式化为确定性 LF 换行规范 RON 字符串。
#[must_use]
pub fn format_mod_quarantine_snapshot_ron(snapshot: &ModQuarantineViewSnapshot) -> String {
    let mut out = String::new();
    format_mod_quarantine_snapshot_ron_into(snapshot, &mut out);
    out
}

/// 将 [`ModQuarantineViewSnapshot`] 写入复用缓冲区 `out`（清空后输出确定性 LF RON）。
pub fn format_mod_quarantine_snapshot_ron_into(
    snapshot: &ModQuarantineViewSnapshot,
    out: &mut String,
) {
    out.clear();
    out.push_str("ModQuarantineViewSnapshot(\n");

    out.push_str("    schema_version: ");
    push_u32_into(out, snapshot.schema_version);
    out.push_str(",\n");

    out.push_str("    view_revision: ");
    push_u64_into(out, snapshot.view_revision);
    out.push_str(",\n");

    out.push_str("    selected_slot_id: ");
    push_ron_opt_str(out, snapshot.selected_slot_id.as_deref());
    out.push_str(",\n");

    out.push_str("    sort_order: ");
    push_ron_str(out, snapshot.sort_order.as_str());
    out.push_str(",\n");

    out.push_str("    digest_blake3: ");
    push_ron_str(out, &snapshot.digest_hex());
    out.push_str(",\n");

    out.push_str("    filter: ModQuarantineFilter(\n");
    out.push_str("        min_risk_level: ");
    push_ron_opt_str(
        out,
        snapshot
            .filter
            .min_risk_level
            .map(QuarantineRiskLevel::as_str),
    );
    out.push_str(",\n");
    out.push_str("        reason: ");
    push_ron_opt_str(out, snapshot.filter.reason.map(QuarantineReason::as_str));
    out.push_str(",\n");
    out.push_str("        readiness: ");
    push_ron_opt_str(
        out,
        snapshot.filter.readiness.map(RecoveryReadiness::as_str),
    );
    out.push_str(",\n");
    out.push_str("        keyword: ");
    push_ron_str(out, &snapshot.filter.keyword);
    out.push_str(",\n    ),\n");

    out.push_str("    summary: ModQuarantineSummary(\n");
    out.push_str("        total_entries: ");
    push_u32_into(out, snapshot.summary.total_entries);
    out.push_str(",\n");
    out.push_str("        visible_entries: ");
    push_u32_into(out, snapshot.summary.visible_entries);
    out.push_str(",\n");
    out.push_str("        auto_recoverable_count: ");
    push_u32_into(out, snapshot.summary.auto_recoverable_count);
    out.push_str(",\n");
    out.push_str("        migratable_count: ");
    push_u32_into(out, snapshot.summary.migratable_count);
    out.push_str(",\n");
    out.push_str("        manual_repair_count: ");
    push_u32_into(out, snapshot.summary.manual_repair_count);
    out.push_str(",\n");
    out.push_str("        unrecoverable_count: ");
    push_u32_into(out, snapshot.summary.unrecoverable_count);
    out.push_str(",\n");
    out.push_str("        counts_by_risk: ");
    push_risk_counts_ron(out, &snapshot.summary.counts_by_risk);
    out.push_str(",\n");
    out.push_str("        counts_by_reason: ");
    push_reason_counts_ron(out, &snapshot.summary.counts_by_reason);
    out.push_str(",\n    ),\n");

    out.push_str("    entries: [");
    if !snapshot.entries.is_empty() {
        out.push('\n');
        for entry in &snapshot.entries {
            out.push_str("        QuarantinedSaveEntryView(\n");
            out.push_str("            slot_id: ");
            push_ron_str(out, &entry.slot_id);
            out.push_str(",\n");
            out.push_str("            save_id: ");
            push_ron_str(out, &entry.save_id);
            out.push_str(",\n");
            out.push_str("            title_loc_key: ");
            push_ron_str(out, &entry.title_loc_key);
            out.push_str(",\n");
            out.push_str("            save_revision: ");
            push_u64_into(out, entry.save_revision);
            out.push_str(",\n");
            out.push_str("            quarantined_tick: ");
            push_u64_into(out, entry.quarantined_tick);
            out.push_str(",\n");
            out.push_str("            reasons: ");
            push_reason_set_ron(out, &entry.reasons);
            out.push_str(",\n");
            out.push_str("            primary_reason: ");
            push_ron_str(out, entry.primary_reason.as_str());
            out.push_str(",\n");
            out.push_str("            risk_level: ");
            push_ron_str(out, entry.risk_level.as_str());
            out.push_str(",\n");
            out.push_str("            readiness: ");
            push_ron_str(out, entry.readiness.as_str());
            out.push_str(",\n");
            out.push_str("            missing_mod_ids: ");
            push_str_set_ron(out, &entry.missing_mod_ids);
            out.push_str(",\n");
            out.push_str("            conflicting_mod_ids: ");
            push_str_set_ron(out, &entry.conflicting_mod_ids);
            out.push_str(",\n");
            out.push_str("            entry_digest_blake3: ");
            push_ron_str(out, &entry.entry_digest_hex());
            out.push_str(",\n");
            out.push_str("            discard_confirmation_token: ");
            push_ron_str(out, &entry.discard_confirmation_token);
            out.push_str(",\n");
            out.push_str("            issues: [");
            if !entry.issues.is_empty() {
                out.push('\n');
                for issue in &entry.issues {
                    out.push_str("                ModCompatibilityIssue(\n");
                    out.push_str("                    mod_id: ");
                    push_ron_str(out, &issue.mod_id);
                    out.push_str(",\n");
                    out.push_str("                    reason: ");
                    push_ron_str(out, issue.reason.as_str());
                    out.push_str(",\n");
                    out.push_str("                    diagnostic_code: ");
                    push_ron_str(out, &issue.diagnostic_code);
                    out.push_str(",\n");
                    out.push_str("                    loc_key: ");
                    push_ron_str(out, &issue.loc_key);
                    out.push_str(",\n");
                    out.push_str("                    expected_version: ");
                    push_ron_opt_str(out, issue.expected_version.as_deref());
                    out.push_str(",\n");
                    out.push_str("                    actual_version: ");
                    push_ron_opt_str(out, issue.actual_version.as_deref());
                    out.push_str(",\n");
                    out.push_str("                    expected_load_index: ");
                    push_ron_opt_u32(out, issue.expected_load_index);
                    out.push_str(",\n");
                    out.push_str("                    actual_load_index: ");
                    push_ron_opt_u32(out, issue.actual_load_index);
                    out.push_str(",\n");
                    out.push_str("                    required_for_save: ");
                    push_bool_into(out, issue.required_for_save);
                    out.push_str(",\n                ),\n");
                }
                out.push_str("            ");
            }
            out.push_str("],\n        ),\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n)\n");
}

// ============================================================================
// 严格 JSON / RON 解析与往返校验（等价于 #[serde(deny_unknown_fields)]）
// ============================================================================

/// 严格解析规范 JSON 为 [`ModQuarantineViewSnapshot`] 并校验模式版本、未知字段与 BLAKE3 指纹。
pub fn parse_mod_quarantine_snapshot_json_strict(
    source: &str,
) -> Result<ModQuarantineViewSnapshot, ModQuarantineCodecError> {
    let mut parser = JsonParser::new(source);
    let root = parser.parse_value("ModQuarantineViewSnapshot")?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(ModQuarantineCodecError::SyntaxError {
            format: "json",
            offset: parser.pos,
            code: "E_UI_QUARANTINE_JSON_TRAILING_TOKENS",
        });
    }
    decode_snapshot_value("json", root)
}

/// 严格解析规范 RON 为 [`ModQuarantineViewSnapshot`] 并校验模式版本、未知字段与 BLAKE3 指纹。
pub fn parse_mod_quarantine_snapshot_ron_strict(
    source: &str,
) -> Result<ModQuarantineViewSnapshot, ModQuarantineCodecError> {
    let mut parser = RonParser::new(source);
    let root = parser.parse_value("ModQuarantineViewSnapshot")?;
    parser.skip_ws_and_comments();
    if !parser.is_eof() {
        return Err(ModQuarantineCodecError::SyntaxError {
            format: "ron",
            offset: parser.pos,
            code: "E_UI_QUARANTINE_RON_TRAILING_TOKENS",
        });
    }
    decode_snapshot_value("ron", root)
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

fn decode_snapshot_value(
    format: &'static str,
    root: WireValue,
) -> Result<ModQuarantineViewSnapshot, ModQuarantineCodecError> {
    let mut fields = expect_map(format, "ModQuarantineViewSnapshot", root)?;
    let schema_version = take_u32(
        format,
        "ModQuarantineViewSnapshot",
        &mut fields,
        "schema_version",
    )?;
    if schema_version != MOD_QUARANTINE_VIEW_SCHEMA_VERSION {
        return Err(ModQuarantineCodecError::UnsupportedSchemaVersion {
            expected: MOD_QUARANTINE_VIEW_SCHEMA_VERSION,
            actual: schema_version,
        });
    }
    let view_revision = take_u64(
        format,
        "ModQuarantineViewSnapshot",
        &mut fields,
        "view_revision",
    )?;
    let selected_slot_id = take_opt_str(
        format,
        "ModQuarantineViewSnapshot",
        &mut fields,
        "selected_slot_id",
    )?;
    let sort_order_raw = take_str(
        format,
        "ModQuarantineViewSnapshot",
        &mut fields,
        "sort_order",
    )?;
    let sort_order = QuarantineSortOrder::from_str_strict(&sort_order_raw).ok_or_else(|| {
        ModQuarantineCodecError::InvalidValue {
            format,
            field: "sort_order",
            value: sort_order_raw,
        }
    })?;
    let digest_hex = take_str(
        format,
        "ModQuarantineViewSnapshot",
        &mut fields,
        "digest_blake3",
    )?;
    let digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| ModQuarantineCodecError::InvalidValue {
            format,
            field: "digest_blake3",
            value: digest_hex.clone(),
        })?;

    let filter_val = take_field(format, "ModQuarantineViewSnapshot", &mut fields, "filter")?;
    let filter = decode_filter(format, filter_val)?;

    let summary_val = take_field(format, "ModQuarantineViewSnapshot", &mut fields, "summary")?;
    let summary = decode_summary(format, summary_val)?;

    let entries_val = take_field(format, "ModQuarantineViewSnapshot", &mut fields, "entries")?;
    let entries_list = expect_list(format, "entries", entries_val)?;
    let mut entries = Vec::with_capacity(entries_list.len());
    for item in entries_list {
        entries.push(decode_entry(format, item)?);
    }

    reject_unknown_fields(format, "ModQuarantineViewSnapshot", &fields)?;

    let snapshot = ModQuarantineViewSnapshot {
        schema_version,
        view_revision,
        selected_slot_id,
        filter,
        sort_order,
        summary,
        entries,
        digest_blake3,
    };

    let computed = snapshot.compute_digest_blake3();
    if computed != snapshot.digest_blake3 {
        return Err(ModQuarantineCodecError::DigestMismatch {
            context: "ModQuarantineViewSnapshot",
            declared_hex: hash_to_hex(&snapshot.digest_blake3),
            computed_hex: hash_to_hex(&computed),
        });
    }

    Ok(snapshot)
}

fn decode_filter(
    format: &'static str,
    val: WireValue,
) -> Result<ModQuarantineFilter, ModQuarantineCodecError> {
    let mut fields = expect_map(format, "ModQuarantineFilter", val)?;
    let min_risk_level =
        match take_opt_str(format, "ModQuarantineFilter", &mut fields, "min_risk_level")? {
            Some(raw) => Some(QuarantineRiskLevel::from_str_strict(&raw).ok_or_else(|| {
                ModQuarantineCodecError::InvalidValue {
                    format,
                    field: "min_risk_level",
                    value: raw,
                }
            })?),
            None => None,
        };
    let reason = match take_opt_str(format, "ModQuarantineFilter", &mut fields, "reason")? {
        Some(raw) => Some(QuarantineReason::from_str_strict(&raw).ok_or_else(|| {
            ModQuarantineCodecError::InvalidValue {
                format,
                field: "reason",
                value: raw,
            }
        })?),
        None => None,
    };
    let readiness = match take_opt_str(format, "ModQuarantineFilter", &mut fields, "readiness")? {
        Some(raw) => Some(RecoveryReadiness::from_str_strict(&raw).ok_or_else(|| {
            ModQuarantineCodecError::InvalidValue {
                format,
                field: "readiness",
                value: raw,
            }
        })?),
        None => None,
    };
    let keyword = take_str(format, "ModQuarantineFilter", &mut fields, "keyword")?;
    reject_unknown_fields(format, "ModQuarantineFilter", &fields)?;
    Ok(ModQuarantineFilter {
        min_risk_level,
        reason,
        readiness,
        keyword,
    })
}

fn decode_summary(
    format: &'static str,
    val: WireValue,
) -> Result<ModQuarantineSummary, ModQuarantineCodecError> {
    let mut fields = expect_map(format, "ModQuarantineSummary", val)?;
    let total_entries = take_u32(format, "ModQuarantineSummary", &mut fields, "total_entries")?;
    let visible_entries = take_u32(
        format,
        "ModQuarantineSummary",
        &mut fields,
        "visible_entries",
    )?;
    let auto_recoverable_count = take_u32(
        format,
        "ModQuarantineSummary",
        &mut fields,
        "auto_recoverable_count",
    )?;
    let migratable_count = take_u32(
        format,
        "ModQuarantineSummary",
        &mut fields,
        "migratable_count",
    )?;
    let manual_repair_count = take_u32(
        format,
        "ModQuarantineSummary",
        &mut fields,
        "manual_repair_count",
    )?;
    let unrecoverable_count = take_u32(
        format,
        "ModQuarantineSummary",
        &mut fields,
        "unrecoverable_count",
    )?;

    let risk_map_raw = take_field(
        format,
        "ModQuarantineSummary",
        &mut fields,
        "counts_by_risk",
    )?;
    let risk_map = expect_map(format, "counts_by_risk", risk_map_raw)?;
    let mut counts_by_risk = BTreeMap::new();
    for (k, v) in risk_map {
        let risk = QuarantineRiskLevel::from_str_strict(&k).ok_or_else(|| {
            ModQuarantineCodecError::InvalidValue {
                format,
                field: "counts_by_risk",
                value: k,
            }
        })?;
        let count = expect_u32(format, "counts_by_risk", v)?;
        counts_by_risk.insert(risk, count);
    }

    let reason_map_raw = take_field(
        format,
        "ModQuarantineSummary",
        &mut fields,
        "counts_by_reason",
    )?;
    let reason_map = expect_map(format, "counts_by_reason", reason_map_raw)?;
    let mut counts_by_reason = BTreeMap::new();
    for (k, v) in reason_map {
        let reason = QuarantineReason::from_str_strict(&k).ok_or_else(|| {
            ModQuarantineCodecError::InvalidValue {
                format,
                field: "counts_by_reason",
                value: k,
            }
        })?;
        let count = expect_u32(format, "counts_by_reason", v)?;
        counts_by_reason.insert(reason, count);
    }

    reject_unknown_fields(format, "ModQuarantineSummary", &fields)?;
    Ok(ModQuarantineSummary {
        total_entries,
        visible_entries,
        auto_recoverable_count,
        migratable_count,
        manual_repair_count,
        unrecoverable_count,
        counts_by_risk,
        counts_by_reason,
    })
}

fn decode_entry(
    format: &'static str,
    val: WireValue,
) -> Result<QuarantinedSaveEntryView, ModQuarantineCodecError> {
    let mut fields = expect_map(format, "QuarantinedSaveEntryView", val)?;
    let slot_id = take_str(format, "QuarantinedSaveEntryView", &mut fields, "slot_id")?;
    let save_id = take_str(format, "QuarantinedSaveEntryView", &mut fields, "save_id")?;
    let title_loc_key = take_str(
        format,
        "QuarantinedSaveEntryView",
        &mut fields,
        "title_loc_key",
    )?;
    if validate_loc_key(&title_loc_key).is_err() {
        return Err(ModQuarantineCodecError::InvalidValue {
            format,
            field: "title_loc_key",
            value: title_loc_key,
        });
    }
    let save_revision = take_u64(
        format,
        "QuarantinedSaveEntryView",
        &mut fields,
        "save_revision",
    )?;
    let quarantined_tick = take_u64(
        format,
        "QuarantinedSaveEntryView",
        &mut fields,
        "quarantined_tick",
    )?;

    let reasons_list = expect_list(
        format,
        "reasons",
        take_field(format, "QuarantinedSaveEntryView", &mut fields, "reasons")?,
    )?;
    let mut reasons = BTreeSet::new();
    for item in reasons_list {
        let raw = expect_str(format, "reasons", item)?;
        let reason = QuarantineReason::from_str_strict(&raw).ok_or_else(|| {
            ModQuarantineCodecError::InvalidValue {
                format,
                field: "reasons",
                value: raw,
            }
        })?;
        reasons.insert(reason);
    }

    let primary_raw = take_str(
        format,
        "QuarantinedSaveEntryView",
        &mut fields,
        "primary_reason",
    )?;
    let primary_reason = QuarantineReason::from_str_strict(&primary_raw).ok_or_else(|| {
        ModQuarantineCodecError::InvalidValue {
            format,
            field: "primary_reason",
            value: primary_raw,
        }
    })?;

    let risk_raw = take_str(
        format,
        "QuarantinedSaveEntryView",
        &mut fields,
        "risk_level",
    )?;
    let risk_level = QuarantineRiskLevel::from_str_strict(&risk_raw).ok_or_else(|| {
        ModQuarantineCodecError::InvalidValue {
            format,
            field: "risk_level",
            value: risk_raw,
        }
    })?;

    let readiness_raw = take_str(format, "QuarantinedSaveEntryView", &mut fields, "readiness")?;
    let readiness = RecoveryReadiness::from_str_strict(&readiness_raw).ok_or_else(|| {
        ModQuarantineCodecError::InvalidValue {
            format,
            field: "readiness",
            value: readiness_raw,
        }
    })?;

    let missing_mod_ids = decode_str_set(
        format,
        "missing_mod_ids",
        take_field(
            format,
            "QuarantinedSaveEntryView",
            &mut fields,
            "missing_mod_ids",
        )?,
    )?;
    let conflicting_mod_ids = decode_str_set(
        format,
        "conflicting_mod_ids",
        take_field(
            format,
            "QuarantinedSaveEntryView",
            &mut fields,
            "conflicting_mod_ids",
        )?,
    )?;

    let digest_hex = take_str(
        format,
        "QuarantinedSaveEntryView",
        &mut fields,
        "entry_digest_blake3",
    )?;
    let entry_digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| ModQuarantineCodecError::InvalidValue {
            format,
            field: "entry_digest_blake3",
            value: digest_hex,
        })?;

    let discard_confirmation_token = take_str(
        format,
        "QuarantinedSaveEntryView",
        &mut fields,
        "discard_confirmation_token",
    )?;

    let issues_list = expect_list(
        format,
        "issues",
        take_field(format, "QuarantinedSaveEntryView", &mut fields, "issues")?,
    )?;
    let mut issues = Vec::with_capacity(issues_list.len());
    for item in issues_list {
        issues.push(decode_issue(format, item)?);
    }

    reject_unknown_fields(format, "QuarantinedSaveEntryView", &fields)?;

    let entry = QuarantinedSaveEntryView {
        slot_id,
        save_id,
        title_loc_key,
        save_revision,
        quarantined_tick,
        reasons,
        primary_reason,
        risk_level,
        readiness,
        issues,
        missing_mod_ids,
        conflicting_mod_ids,
        entry_digest_blake3,
        discard_confirmation_token,
    };

    let computed = entry.compute_entry_digest_blake3();
    if computed != entry.entry_digest_blake3 {
        return Err(ModQuarantineCodecError::DigestMismatch {
            context: "QuarantinedSaveEntryView",
            declared_hex: hash_to_hex(&entry.entry_digest_blake3),
            computed_hex: hash_to_hex(&computed),
        });
    }
    let expected_token =
        compute_discard_confirmation_token(&entry.slot_id, &entry.entry_digest_blake3);
    if entry.discard_confirmation_token != expected_token {
        return Err(ModQuarantineCodecError::InvalidValue {
            format,
            field: "discard_confirmation_token",
            value: entry.discard_confirmation_token,
        });
    }

    Ok(entry)
}

fn decode_issue(
    format: &'static str,
    val: WireValue,
) -> Result<ModCompatibilityIssue, ModQuarantineCodecError> {
    let mut fields = expect_map(format, "ModCompatibilityIssue", val)?;
    let mod_id = take_str(format, "ModCompatibilityIssue", &mut fields, "mod_id")?;
    let reason_raw = take_str(format, "ModCompatibilityIssue", &mut fields, "reason")?;
    let reason = QuarantineReason::from_str_strict(&reason_raw).ok_or_else(|| {
        ModQuarantineCodecError::InvalidValue {
            format,
            field: "reason",
            value: reason_raw,
        }
    })?;
    let diagnostic_code = take_str(
        format,
        "ModCompatibilityIssue",
        &mut fields,
        "diagnostic_code",
    )?;
    let loc_key = take_str(format, "ModCompatibilityIssue", &mut fields, "loc_key")?;
    if validate_loc_key(&loc_key).is_err() {
        return Err(ModQuarantineCodecError::InvalidValue {
            format,
            field: "loc_key",
            value: loc_key,
        });
    }
    let expected_version = take_opt_str(
        format,
        "ModCompatibilityIssue",
        &mut fields,
        "expected_version",
    )?;
    let actual_version = take_opt_str(
        format,
        "ModCompatibilityIssue",
        &mut fields,
        "actual_version",
    )?;
    let expected_load_index = take_opt_u32(
        format,
        "ModCompatibilityIssue",
        &mut fields,
        "expected_load_index",
    )?;
    let actual_load_index = take_opt_u32(
        format,
        "ModCompatibilityIssue",
        &mut fields,
        "actual_load_index",
    )?;
    let required_for_save = take_bool(
        format,
        "ModCompatibilityIssue",
        &mut fields,
        "required_for_save",
    )?;
    reject_unknown_fields(format, "ModCompatibilityIssue", &fields)?;
    Ok(ModCompatibilityIssue {
        mod_id,
        reason,
        diagnostic_code,
        loc_key,
        expected_version,
        actual_version,
        expected_load_index,
        actual_load_index,
        required_for_save,
    })
}

fn decode_str_set(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<BTreeSet<String>, ModQuarantineCodecError> {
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
) -> Result<(), ModQuarantineCodecError> {
    if let Some(extra) = fields.keys().next() {
        return Err(ModQuarantineCodecError::UnknownField {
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
) -> Result<WireValue, ModQuarantineCodecError> {
    fields
        .remove(name)
        .ok_or(ModQuarantineCodecError::MissingField {
            format,
            context,
            field: name,
        })
}

fn expect_map(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<BTreeMap<String, WireValue>, ModQuarantineCodecError> {
    match val {
        WireValue::Map(map) => Ok(map),
        other => Err(ModQuarantineCodecError::InvalidValue {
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
) -> Result<Vec<WireValue>, ModQuarantineCodecError> {
    match val {
        WireValue::List(list) => Ok(list),
        other => Err(ModQuarantineCodecError::InvalidValue {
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
) -> Result<String, ModQuarantineCodecError> {
    match val {
        WireValue::Str(text) => Ok(text),
        other => Err(ModQuarantineCodecError::InvalidValue {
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
) -> Result<u32, ModQuarantineCodecError> {
    match val {
        WireValue::UInt(num) => {
            u32::try_from(num).map_err(|_| ModQuarantineCodecError::InvalidValue {
                format,
                field,
                value: num.to_string(),
            })
        }
        other => Err(ModQuarantineCodecError::InvalidValue {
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
) -> Result<String, ModQuarantineCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_str(format, name, val)
}

fn take_opt_str(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Option<String>, ModQuarantineCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Null => Ok(None),
        WireValue::Str(text) => Ok(Some(text)),
        other => Err(ModQuarantineCodecError::InvalidValue {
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
) -> Result<u32, ModQuarantineCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_u32(format, name, val)
}

fn take_opt_u32(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Option<u32>, ModQuarantineCodecError> {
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
) -> Result<u64, ModQuarantineCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::UInt(num) => Ok(num),
        other => Err(ModQuarantineCodecError::InvalidValue {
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
) -> Result<bool, ModQuarantineCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Bool(flag) => Ok(flag),
        other => Err(ModQuarantineCodecError::InvalidValue {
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

    fn parse_value(&mut self, context: &'static str) -> Result<WireValue, ModQuarantineCodecError> {
        self.skip_ws();
        let Some(ch) = self.peek() else {
            return Err(ModQuarantineCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_QUARANTINE_JSON_UNEXPECTED_EOF",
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
            _ => Err(ModQuarantineCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_QUARANTINE_JSON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: WireValue,
    ) -> Result<WireValue, ModQuarantineCodecError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(ModQuarantineCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_QUARANTINE_JSON_INVALID_LITERAL",
            })
        }
    }

    fn parse_uint(&mut self) -> Result<u64, ModQuarantineCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModQuarantineCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_QUARANTINE_JSON_INVALID_NUMBER",
            }
        })?;
        slice
            .parse::<u64>()
            .map_err(|_| ModQuarantineCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_QUARANTINE_JSON_NUMBER_OVERFLOW",
            })
    }

    fn parse_string(&mut self) -> Result<String, ModQuarantineCodecError> {
        if self.peek() != Some(b'"') {
            return Err(ModQuarantineCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_QUARANTINE_JSON_EXPECTED_STRING",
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
                        return Err(ModQuarantineCodecError::SyntaxError {
                            format: "json",
                            offset: self.pos,
                            code: "E_UI_QUARANTINE_JSON_UNTERMINATED_ESCAPE",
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
                            let code_unit = self.parse_hex4("json")?;
                            let ch = char::from_u32(u32::from(code_unit)).ok_or(
                                ModQuarantineCodecError::SyntaxError {
                                    format: "json",
                                    offset: self.pos,
                                    code: "E_UI_QUARANTINE_JSON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(ModQuarantineCodecError::SyntaxError {
                                format: "json",
                                offset: self.pos,
                                code: "E_UI_QUARANTINE_JSON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(ModQuarantineCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_QUARANTINE_JSON_UNESCAPED_CONTROL",
                    });
                }
                _ => {
                    // 按 UTF-8 字符推进
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        ModQuarantineCodecError::SyntaxError {
                            format: "json",
                            offset: start,
                            code: "E_UI_QUARANTINE_JSON_INVALID_UTF8",
                        }
                    })?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or(ModQuarantineCodecError::SyntaxError {
                            format: "json",
                            offset: start,
                            code: "E_UI_QUARANTINE_JSON_INVALID_UTF8",
                        })?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(ModQuarantineCodecError::SyntaxError {
            format: "json",
            offset: self.pos,
            code: "E_UI_QUARANTINE_JSON_UNTERMINATED_STRING",
        })
    }

    fn parse_hex4(&mut self, format: &'static str) -> Result<u16, ModQuarantineCodecError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(ModQuarantineCodecError::SyntaxError {
                format,
                offset: self.pos,
                code: "E_UI_QUARANTINE_JSON_SHORT_UNICODE",
            });
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| {
            ModQuarantineCodecError::SyntaxError {
                format,
                offset: self.pos,
                code: "E_UI_QUARANTINE_JSON_INVALID_UNICODE",
            }
        })?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| ModQuarantineCodecError::SyntaxError {
            format,
            offset: self.pos,
            code: "E_UI_QUARANTINE_JSON_INVALID_UNICODE",
        })
    }

    fn parse_array(&mut self, context: &'static str) -> Result<WireValue, ModQuarantineCodecError> {
        self.pos += 1; // '['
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
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::List(items));
                }
                _ => {
                    return Err(ModQuarantineCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_QUARANTINE_JSON_EXPECTED_ARRAY_DELIM",
                    });
                }
            }
        }
    }

    fn parse_object(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModQuarantineCodecError> {
        self.pos += 1; // '{'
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
                return Err(ModQuarantineCodecError::SyntaxError {
                    format: "json",
                    offset: self.pos,
                    code: "E_UI_QUARANTINE_JSON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModQuarantineCodecError::DuplicateField {
                    format: "json",
                    context,
                    field: key,
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Map(map));
                }
                _ => {
                    return Err(ModQuarantineCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_QUARANTINE_JSON_EXPECTED_OBJECT_DELIM",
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

    fn parse_value(&mut self, context: &'static str) -> Result<WireValue, ModQuarantineCodecError> {
        self.skip_ws_and_comments();
        let Some(ch) = self.peek() else {
            return Err(ModQuarantineCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_QUARANTINE_RON_UNEXPECTED_EOF",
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
                            return Err(ModQuarantineCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_QUARANTINE_RON_EXPECTED_SOME_LPAREN",
                            });
                        }
                        self.pos += 1;
                        let inner = self.parse_value(context)?;
                        self.skip_ws_and_comments();
                        if self.peek() != Some(b')') {
                            return Err(ModQuarantineCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_QUARANTINE_RON_EXPECTED_SOME_RPAREN",
                            });
                        }
                        self.pos += 1;
                        Ok(inner)
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct_body(context)
                        } else {
                            Err(ModQuarantineCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_QUARANTINE_RON_UNEXPECTED_IDENT",
                            })
                        }
                    }
                }
            }
            _ => Err(ModQuarantineCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_QUARANTINE_RON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, ModQuarantineCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModQuarantineCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_QUARANTINE_RON_EXPECTED_IDENT",
            });
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| ModQuarantineCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_QUARANTINE_RON_INVALID_UTF8",
            })
    }

    fn parse_uint(&mut self) -> Result<u64, ModQuarantineCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModQuarantineCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_QUARANTINE_RON_INVALID_NUMBER",
            }
        })?;
        slice
            .parse::<u64>()
            .map_err(|_| ModQuarantineCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_QUARANTINE_RON_NUMBER_OVERFLOW",
            })
    }

    fn parse_string(&mut self) -> Result<String, ModQuarantineCodecError> {
        if self.peek() != Some(b'"') {
            return Err(ModQuarantineCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_QUARANTINE_RON_EXPECTED_STRING",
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
                        return Err(ModQuarantineCodecError::SyntaxError {
                            format: "ron",
                            offset: self.pos,
                            code: "E_UI_QUARANTINE_RON_UNTERMINATED_ESCAPE",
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
                                return Err(ModQuarantineCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_QUARANTINE_RON_INVALID_UNICODE",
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
                                return Err(ModQuarantineCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_QUARANTINE_RON_INVALID_UNICODE",
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                                .map_err(|_| ModQuarantineCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_QUARANTINE_RON_INVALID_UNICODE",
                                })?;
                            self.pos += 1; // '}'
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                ModQuarantineCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_QUARANTINE_RON_INVALID_UNICODE",
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or(
                                ModQuarantineCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_QUARANTINE_RON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(ModQuarantineCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_QUARANTINE_RON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        ModQuarantineCodecError::SyntaxError {
                            format: "ron",
                            offset: start,
                            code: "E_UI_QUARANTINE_RON_INVALID_UTF8",
                        }
                    })?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or(ModQuarantineCodecError::SyntaxError {
                            format: "ron",
                            offset: start,
                            code: "E_UI_QUARANTINE_RON_INVALID_UTF8",
                        })?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(ModQuarantineCodecError::SyntaxError {
            format: "ron",
            offset: self.pos,
            code: "E_UI_QUARANTINE_RON_UNTERMINATED_STRING",
        })
    }

    fn parse_list(&mut self, context: &'static str) -> Result<WireValue, ModQuarantineCodecError> {
        self.pos += 1; // '['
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
                    return Err(ModQuarantineCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_QUARANTINE_RON_EXPECTED_LIST_DELIM",
                    });
                }
            }
        }
    }

    fn parse_map(&mut self, context: &'static str) -> Result<WireValue, ModQuarantineCodecError> {
        self.pos += 1; // '{'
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
                return Err(ModQuarantineCodecError::SyntaxError {
                    format: "ron",
                    offset: self.pos,
                    code: "E_UI_QUARANTINE_RON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModQuarantineCodecError::DuplicateField {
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
                    return Err(ModQuarantineCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_QUARANTINE_RON_EXPECTED_MAP_DELIM",
                    });
                }
            }
        }
    }

    fn parse_struct_body(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, ModQuarantineCodecError> {
        self.pos += 1; // '('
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
                return Err(ModQuarantineCodecError::SyntaxError {
                    format: "ron",
                    offset: self.pos,
                    code: "E_UI_QUARANTINE_RON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(field.clone(), value).is_some() {
                return Err(ModQuarantineCodecError::DuplicateField {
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
                    return Err(ModQuarantineCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_QUARANTINE_RON_EXPECTED_STRUCT_DELIM",
                    });
                }
            }
        }
    }
}

// ============================================================================
// 规范化格式化辅助函数
// ============================================================================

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

fn push_reason_set_json(out: &mut String, reasons: &BTreeSet<QuarantineReason>) {
    out.push('[');
    for (idx, reason) in reasons.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, reason.as_str());
    }
    out.push(']');
}

fn push_risk_counts_json(out: &mut String, counts: &BTreeMap<QuarantineRiskLevel, u32>) {
    out.push('{');
    for (idx, (risk, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, risk.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

fn push_reason_counts_json(out: &mut String, counts: &BTreeMap<QuarantineReason, u32>) {
    out.push('{');
    for (idx, (reason, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, reason.as_str());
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

fn push_reason_set_ron(out: &mut String, reasons: &BTreeSet<QuarantineReason>) {
    out.push('[');
    for (idx, reason) in reasons.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, reason.as_str());
    }
    out.push(']');
}

fn push_risk_counts_ron(out: &mut String, counts: &BTreeMap<QuarantineRiskLevel, u32>) {
    out.push('{');
    for (idx, (risk, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, risk.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

fn push_reason_counts_ron(out: &mut String, counts: &BTreeMap<QuarantineReason, u32>) {
    out.push('{');
    for (idx, (reason, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, reason.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_inputs() -> Vec<QuarantinedSaveInput> {
        vec![
            QuarantinedSaveInput::new("slot_alpha", "save_001", "ui.save.slot.alpha")
                .with_save_revision(12)
                .with_quarantined_tick(100)
                .with_issue(
                    ModCompatibilityIssue::new(
                        "mod.hud_theme",
                        QuarantineReason::LoadOrderMismatch,
                    )
                    .with_load_indices(Some(2), Some(5)),
                ),
            QuarantinedSaveInput::new("slot_beta", "save_002", "ui.save.slot.beta")
                .with_save_revision(25)
                .with_quarantined_tick(200)
                .with_issue(
                    ModCompatibilityIssue::new("mod.crafting", QuarantineReason::VersionDrift)
                        .with_versions(Some("1.2.0"), Some("1.4.0")),
                )
                .with_issue(
                    ModCompatibilityIssue::new("mod.cosmetics", QuarantineReason::MissingMod)
                        .with_versions(Some("0.8.0"), None),
                ),
            QuarantinedSaveInput::new("slot_gamma", "save_003", "ui.save.slot.gamma")
                .with_save_revision(30)
                .with_quarantined_tick(150)
                .with_issue(
                    ModCompatibilityIssue::new("mod.core_overhaul", QuarantineReason::MissingMod)
                        .with_required_for_save(true),
                ),
            QuarantinedSaveInput::new("slot_delta", "save_004", "ui.save.slot.delta")
                .with_save_revision(4)
                .with_quarantined_tick(300)
                .with_reason(QuarantineReason::SchemaIncompatible)
                .with_issue(
                    ModCompatibilityIssue::new(
                        "mod.world_gen",
                        QuarantineReason::IntegrityHashMismatch,
                    )
                    .with_versions(Some("2.0.0"), Some("2.0.0")),
                ),
        ]
    }

    #[test]
    fn readiness_risk_and_summary_counts_are_derived_deterministically() {
        let vm = ModQuarantineViewModel::from_entries(&sample_inputs()).expect("build view model");
        let snap = vm.snapshot();

        assert_eq!(snap.schema_version, MOD_QUARANTINE_VIEW_SCHEMA_VERSION);
        assert_eq!(snap.summary.total_entries, 4);
        assert_eq!(snap.summary.visible_entries, 4);
        assert_eq!(snap.summary.auto_recoverable_count, 1);
        assert_eq!(snap.summary.migratable_count, 1);
        assert_eq!(snap.summary.manual_repair_count, 1);
        assert_eq!(snap.summary.unrecoverable_count, 1);
        assert_eq!(
            snap.summary.counts_by_risk.get(&QuarantineRiskLevel::Low),
            Some(&1)
        );
        assert_eq!(
            snap.summary.counts_by_risk.get(&QuarantineRiskLevel::High),
            Some(&1)
        );
        assert_eq!(
            snap.summary
                .counts_by_risk
                .get(&QuarantineRiskLevel::Critical),
            Some(&2)
        );
        assert_eq!(
            snap.summary
                .counts_by_reason
                .get(&QuarantineReason::MissingMod),
            Some(&2)
        );

        let ordered_slots: Vec<&str> = snap.entries.iter().map(|e| e.slot_id.as_str()).collect();
        assert_eq!(
            ordered_slots,
            vec!["slot_delta", "slot_gamma", "slot_beta", "slot_alpha"]
        );
    }

    #[test]
    fn rejects_bare_natural_language_loc_key_and_duplicate_slot() {
        let bad_loc = QuarantinedSaveInput::new("slot_bad", "save_bad", "My Broken Save")
            .with_reason(QuarantineReason::LoadOrderMismatch);
        assert!(matches!(
            ModQuarantineViewModel::from_entries(&[bad_loc]),
            Err(ModQuarantineActionError::InvalidLocKey {
                field: "title_loc_key",
                ..
            })
        ));

        let dup_a = QuarantinedSaveInput::new("slot_dup", "save_1", "ui.save.slot.dup")
            .with_reason(QuarantineReason::LoadOrderMismatch);
        let dup_b = QuarantinedSaveInput::new("slot_dup", "save_2", "ui.save.slot.dup")
            .with_reason(QuarantineReason::VersionDrift);
        assert_eq!(
            ModQuarantineViewModel::from_entries(&[dup_a, dup_b]),
            Err(ModQuarantineActionError::DuplicateSlot {
                slot_id: "slot_dup".to_owned()
            })
        );
    }

    #[test]
    fn discard_confirmation_gate_and_recovery_block_are_enforced() {
        let mut vm =
            ModQuarantineViewModel::from_entries(&sample_inputs()).expect("build view model");

        // 不可恢复条目拒绝安全恢复
        assert!(matches!(
            vm.dispatch(ModQuarantineAction::RequestSafeRecover {
                slot_id: "slot_delta".to_owned(),
                create_backup: true,
            }),
            Err(ModQuarantineActionError::RecoveryBlocked {
                readiness: RecoveryReadiness::Unrecoverable,
                ..
            })
        ));

        // 缺少确认令牌或错误令牌均拒绝永久丢弃
        assert!(matches!(
            vm.dispatch(ModQuarantineAction::RequestPermanentDiscard {
                slot_id: "slot_delta".to_owned(),
                confirmation_token: None,
            }),
            Err(ModQuarantineActionError::ConfirmationRequired { .. })
        ));
        assert!(matches!(
            vm.dispatch(ModQuarantineAction::RequestPermanentDiscard {
                slot_id: "slot_delta".to_owned(),
                confirmation_token: Some("discard-wrongtoken000000".to_owned()),
            }),
            Err(ModQuarantineActionError::InvalidConfirmationToken { .. })
        ));
        assert!(vm.pending_intents().is_empty());

        // 提供准确确认令牌后成功入队受控意图
        let token = vm
            .entry("slot_delta")
            .expect("slot_delta exists")
            .discard_confirmation_token
            .clone();
        let outcome = vm
            .dispatch(ModQuarantineAction::RequestPermanentDiscard {
                slot_id: "slot_delta".to_owned(),
                confirmation_token: Some(token.clone()),
            })
            .expect("discard intent queued");
        assert!(matches!(
            outcome,
            ModQuarantineActionOutcome::IntentQueued(ModQuarantineIntent::PermanentDiscard {
                confirmation_token,
                ..
            }) if confirmation_token == token
        ));
    }

    #[test]
    fn ron_and_json_roundtrip_and_buffer_reuse_are_byte_identical() {
        let vm = ModQuarantineViewModel::from_entries(&sample_inputs()).expect("build view model");
        let snap = vm.snapshot();

        let json = format_mod_quarantine_snapshot_json(&snap);
        let mut reused_json = String::from("STALE_JSON_PREFIX");
        format_mod_quarantine_snapshot_json_into(&snap, &mut reused_json);
        assert_eq!(json, reused_json);
        assert!(!json.contains('\r'));
        let parsed_json =
            parse_mod_quarantine_snapshot_json_strict(&json).expect("strict json roundtrip");
        assert_eq!(parsed_json, snap);

        let ron = format_mod_quarantine_snapshot_ron(&snap);
        let mut reused_ron = String::from("STALE_RON_PREFIX");
        format_mod_quarantine_snapshot_ron_into(&snap, &mut reused_ron);
        assert_eq!(ron, reused_ron);
        assert!(!ron.contains('\r'));
        let parsed_ron =
            parse_mod_quarantine_snapshot_ron_strict(&ron).expect("strict ron roundtrip");
        assert_eq!(parsed_ron, snap);

        // 未知字段拒绝（deny_unknown_fields 语义）
        let unknown_json = json.replacen(
            "\"schema_version\": 1,",
            "\"schema_version\": 1,\n  \"rogue_field\": true,",
            1,
        );
        assert!(matches!(
            parse_mod_quarantine_snapshot_json_strict(&unknown_json),
            Err(ModQuarantineCodecError::UnknownField { field, .. }) if field == "rogue_field"
        ));

        let unknown_ron = ron.replacen(
            "schema_version: 1,",
            "schema_version: 1,\n    rogue_field: true,",
            1,
        );
        assert!(matches!(
            parse_mod_quarantine_snapshot_ron_strict(&unknown_ron),
            Err(ModQuarantineCodecError::UnknownField { field, .. }) if field == "rogue_field"
        ));
    }
}

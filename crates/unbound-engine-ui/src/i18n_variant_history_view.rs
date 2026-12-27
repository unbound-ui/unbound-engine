//! 确定性 UI 层多语言资产变体清单版本历史与回滚审阅视图模型。
//!
//! 面向 Spec #297（国际化本地化与叙事资产管线）的非渲染视图状态层，与
//! `unbound-engine-assets` 和 `unbound-engine-persist` 保持零额外依赖的松耦合契约，
//! 提供纯无头、零墙钟、零浮点、跨平台确定性的多语言资产变体清单版本历史投影、
//! 两版差异对比、受控交互意图与规范化编解码：
//! - 版本历史与差异投影（[`I18nVariantHistoryView`]）：投影多语言资产变体清单的
//!   历史快照列表、活跃版本标记、两版间资产变体增删改差异对比（[`I18nVariantVersionDiffView`]）、
//!   损坏/篡改隔离记录、回滚风险分级与校验统计摘要；
//! - 受控交互意图与确定性状态迁移（[`I18nVariantHistoryAction`] / [`I18nVariantHistoryIntent`]）：
//!   同时提供可变 `dispatch` 与纯值 `with_action` 两种状态迁移入口，支持选中快照与切换对比基线版本、
//!   按语言/完整性状态/回滚风险等级/关键词多维过滤、稳定排序切换、安全回滚预检确认、
//!   损坏快照隔离屏蔽以及降级恢复意图触发（对篡改、不完整、损坏或已隔离版本强制拦截回滚）；
//! - 域隔离 BLAKE3 指纹与规范化 LF 结尾 RON / JSON 往返编解码（含 `*_into(&mut String)`
//!   逐字节一致缓冲复用版本），严格拒绝未知字段、重复字段、缺失字段、schema 版本不匹配与指纹篡改。

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

use crate::i18n_locale_switch_view::normalize_locale_tag_canonical;

/// 多语言资产变体清单版本历史视图快照的模式版本号。
pub const I18N_VARIANT_HISTORY_VIEW_SCHEMA_VERSION: u32 = 1;

/// [`I18nVariantHistoryViewModel`] 内部状态哈希的 BLAKE3 域隔离前缀。
pub const I18N_VARIANT_HISTORY_STATE_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.i18n-variant-history-state.v1";

/// [`I18nVariantHistoryView`] 视图快照指纹的 BLAKE3 域隔离前缀。
pub const I18N_VARIANT_HISTORY_VIEW_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.i18n-variant-history-view.v1";

/// [`I18nVariantSnapshotView`] 单快照指纹的 BLAKE3 域隔离前缀。
pub const I18N_VARIANT_HISTORY_SNAPSHOT_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.i18n-variant-history-snapshot.v1";

/// [`I18nVariantVersionDiffView`] 两版差异对比指纹的 BLAKE3 域隔离前缀。
pub const I18N_VARIANT_HISTORY_DIFF_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.i18n-variant-history-diff.v1";

/// 多语言资产变体快照的完整性校验状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VariantIntegrityStatus {
    /// 校验通过，清单与全部变体摘要一致。
    Verified,
    /// 可装载但存在非阻断告警（如局部语言回退缺漏）。
    Warning,
    /// 清单或资产变体条目不完整（强制拦截回滚）。
    Incomplete,
    /// 摘要校验失败，疑似内容篡改（强制拦截回滚）。
    Tampered,
    /// 结构损坏或无法解析（强制拦截回滚）。
    Corrupted,
}

impl VariantIntegrityStatus {
    /// 按规范顺序排列的全部完整性校验状态。
    pub const ALL: [Self; 5] = [
        Self::Verified,
        Self::Warning,
        Self::Incomplete,
        Self::Tampered,
        Self::Corrupted,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Warning => "warning",
            Self::Incomplete => "incomplete",
            Self::Tampered => "tampered",
            Self::Corrupted => "corrupted",
        }
    }

    /// 严格从规范小写蛇形标识符解析完整性状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "verified" => Some(Self::Verified),
            "warning" => Some(Self::Warning),
            "incomplete" => Some(Self::Incomplete),
            "tampered" => Some(Self::Tampered),
            "corrupted" => Some(Self::Corrupted),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希与排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Verified => 1,
            Self::Warning => 2,
            Self::Incomplete => 3,
            Self::Tampered => 4,
            Self::Corrupted => 5,
        }
    }

    /// 若该状态属于不完整、篡改或损坏并强制拦截回滚，返回 `true`。
    #[must_use]
    pub const fn is_rollback_blocked(self) -> bool {
        matches!(self, Self::Incomplete | Self::Tampered | Self::Corrupted)
    }
}

/// 快照回滚风险分级（按 `Low < Medium < High < Blocked` 递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VariantRollbackRisk {
    /// 低风险（校验通过且无语言或变体回退移除）。
    Low,
    /// 中风险（存在告警或少量变体移除/隔离记录）。
    Medium,
    /// 高风险（跨语言覆盖缩减或批量变体移除）。
    High,
    /// 阻断（快照不完整、篡改、损坏或已被隔离屏蔽，禁止回滚）。
    Blocked,
}

impl VariantRollbackRisk {
    /// 按规范顺序排列的全部回滚风险分级。
    pub const ALL: [Self; 4] = [Self::Low, Self::Medium, Self::High, Self::Blocked];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Blocked => "blocked",
        }
    }

    /// 严格从规范小写蛇形标识符解析回滚风险分级。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希与排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Blocked => 4,
        }
    }
}

/// 单个快照在审阅会话中的处置状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum VariantSnapshotDisposition {
    /// 尚未执行回滚预检、隔离屏蔽或降级恢复处置。
    #[default]
    Available,
    /// 已通过安全回滚预检确认。
    RollbackPrechecked,
    /// 已隔离屏蔽（禁止作为回滚或降级恢复目标）。
    QuarantineShielded,
    /// 已指定为降级恢复目标快照。
    DegradedRecoveryTarget,
}

impl VariantSnapshotDisposition {
    /// 按规范顺序排列的全部处置状态。
    pub const ALL: [Self; 4] = [
        Self::Available,
        Self::RollbackPrechecked,
        Self::QuarantineShielded,
        Self::DegradedRecoveryTarget,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::RollbackPrechecked => "rollback_prechecked",
            Self::QuarantineShielded => "quarantine_shielded",
            Self::DegradedRecoveryTarget => "degraded_recovery_target",
        }
    }

    /// 严格从规范小写蛇形标识符解析处置状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "available" => Some(Self::Available),
            "rollback_prechecked" => Some(Self::RollbackPrechecked),
            "quarantine_shielded" => Some(Self::QuarantineShielded),
            "degraded_recovery_target" => Some(Self::DegradedRecoveryTarget),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Available => 1,
            Self::RollbackPrechecked => 2,
            Self::QuarantineShielded => 3,
            Self::DegradedRecoveryTarget => 4,
        }
    }
}

/// 多语言资产变体类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VariantAssetKind {
    /// 本地化配音音轨。
    AudioVoiceover,
    /// 本地化贴图图集。
    TextureAtlas,
    /// 本地化字体子集包。
    FontBundle,
    /// 本地化字幕时间轴轨道。
    SubtitleTrack,
    /// 本地化 UI 布局覆写配置。
    UiLayoutOverride,
}

impl VariantAssetKind {
    /// 按规范顺序排列的全部资产变体类型。
    pub const ALL: [Self; 5] = [
        Self::AudioVoiceover,
        Self::TextureAtlas,
        Self::FontBundle,
        Self::SubtitleTrack,
        Self::UiLayoutOverride,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AudioVoiceover => "audio_voiceover",
            Self::TextureAtlas => "texture_atlas",
            Self::FontBundle => "font_bundle",
            Self::SubtitleTrack => "subtitle_track",
            Self::UiLayoutOverride => "ui_layout_override",
        }
    }

    /// 严格从规范小写蛇形标识符解析资产变体类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "audio_voiceover" => Some(Self::AudioVoiceover),
            "texture_atlas" => Some(Self::TextureAtlas),
            "font_bundle" => Some(Self::FontBundle),
            "subtitle_track" => Some(Self::SubtitleTrack),
            "ui_layout_override" => Some(Self::UiLayoutOverride),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::AudioVoiceover => 1,
            Self::TextureAtlas => 2,
            Self::FontBundle => 3,
            Self::SubtitleTrack => 4,
            Self::UiLayoutOverride => 5,
        }
    }
}

/// 两版快照之间单条资产变体的变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VariantDiffChangeKind {
    /// 目标版本相对基线版本新增。
    Added,
    /// 目标版本相对基线版本移除。
    Removed,
    /// 目标版本相对基线版本存在路径、摘要、体积或回退链变更。
    Modified,
}

impl VariantDiffChangeKind {
    /// 按规范顺序排列的全部变更类型。
    pub const ALL: [Self; 3] = [Self::Added, Self::Removed, Self::Modified];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    /// 严格从规范小写蛇形标识符解析变更类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "added" => Some(Self::Added),
            "removed" => Some(Self::Removed),
            "modified" => Some(Self::Modified),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// 版本历史列表的确定性稳定排序规则。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum VariantHistorySortOrder {
    /// 默认：修订号降序 -> 快照 ID 升序。
    #[default]
    RevisionDescThenIdAsc,
    /// 按快照 ID 字典序升序。
    SnapshotIdAsc,
    /// 按回滚风险分级降序 -> 修订号降序 -> 快照 ID 升序。
    RiskDescThenRevisionDesc,
    /// 按变体条目总数降序 -> 快照 ID 升序。
    VariantCountDescThenIdAsc,
}

impl VariantHistorySortOrder {
    /// 按规范顺序排列的全部排序规则。
    pub const ALL: [Self; 4] = [
        Self::RevisionDescThenIdAsc,
        Self::SnapshotIdAsc,
        Self::RiskDescThenRevisionDesc,
        Self::VariantCountDescThenIdAsc,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RevisionDescThenIdAsc => "revision_desc_then_id_asc",
            Self::SnapshotIdAsc => "snapshot_id_asc",
            Self::RiskDescThenRevisionDesc => "risk_desc_then_revision_desc",
            Self::VariantCountDescThenIdAsc => "variant_count_desc_then_id_asc",
        }
    }

    /// 严格从规范小写蛇形标识符解析排序规则。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "revision_desc_then_id_asc" => Some(Self::RevisionDescThenIdAsc),
            "snapshot_id_asc" => Some(Self::SnapshotIdAsc),
            "risk_desc_then_revision_desc" => Some(Self::RiskDescThenRevisionDesc),
            "variant_count_desc_then_id_asc" => Some(Self::VariantCountDescThenIdAsc),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::RevisionDescThenIdAsc => 1,
            Self::SnapshotIdAsc => 2,
            Self::RiskDescThenRevisionDesc => 3,
            Self::VariantCountDescThenIdAsc => 4,
        }
    }
}

/// 版本历史与回滚审阅的全局汇总结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum VariantHistoryOverallVerdict {
    /// 全部快照校验通过且无隔离异常。
    #[default]
    Healthy,
    /// 仅存在非阻断告警快照。
    WarningOnly,
    /// 存在损坏、篡改或不完整快照需隔离关注。
    QuarantineAttentionRequired,
    /// 已存在通过预检的回滚或降级恢复方案。
    RollbackReady,
}

impl VariantHistoryOverallVerdict {
    /// 按规范顺序排列的全部全局汇总结论。
    pub const ALL: [Self; 4] = [
        Self::Healthy,
        Self::WarningOnly,
        Self::QuarantineAttentionRequired,
        Self::RollbackReady,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::WarningOnly => "warning_only",
            Self::QuarantineAttentionRequired => "quarantine_attention_required",
            Self::RollbackReady => "rollback_ready",
        }
    }

    /// 严格从规范小写蛇形标识符解析全局汇总结论。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "healthy" => Some(Self::Healthy),
            "warning_only" => Some(Self::WarningOnly),
            "quarantine_attention_required" => Some(Self::QuarantineAttentionRequired),
            "rollback_ready" => Some(Self::RollbackReady),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Healthy => 1,
            Self::WarningOnly => 2,
            Self::QuarantineAttentionRequired => 3,
            Self::RollbackReady => 4,
        }
    }
}

/// 单条多语言资产变体的输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantAssetEntryInput {
    /// 逻辑资产键（如 `vo/ch1/intro_001`）。
    pub asset_key: String,
    /// BCP-47 语言标签（构建时规范化）。
    pub locale_tag: String,
    /// 资产变体类型。
    pub asset_kind: VariantAssetKind,
    /// 资产变体相对逻辑路径。
    pub relative_path: String,
    /// 资产内容校验摘要十六进制字符串。
    pub content_digest_hex: String,
    /// 资产字节体积。
    pub byte_size: u64,
    /// 可选回退语言标签。
    pub fallback_locale: Option<String>,
}

impl VariantAssetEntryInput {
    /// 创建一条多语言资产变体输入描述。
    #[must_use]
    pub fn new(
        asset_key: impl Into<String>,
        locale_tag: impl Into<String>,
        asset_kind: VariantAssetKind,
        relative_path: impl Into<String>,
        content_digest_hex: impl Into<String>,
        byte_size: u64,
    ) -> Self {
        Self {
            asset_key: asset_key.into(),
            locale_tag: locale_tag.into(),
            asset_kind,
            relative_path: relative_path.into(),
            content_digest_hex: content_digest_hex.into(),
            byte_size,
            fallback_locale: None,
        }
    }

    /// 设置可选回退语言标签。
    #[must_use]
    pub fn with_fallback_locale(mut self, fallback_locale: impl Into<String>) -> Self {
        self.fallback_locale = Some(fallback_locale.into());
        self
    }
}

/// 单条损坏或篡改隔离记录的输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantQuarantineRecordInput {
    /// 隔离记录在快照内的唯一 ID。
    pub record_id: String,
    /// 结构化隔离原因码（如 `E_I18N_MANIFEST_TAMPERED`）。
    pub reason_code: String,
    /// 结构化诊断明细。
    pub detail: String,
    /// 受影响的 BCP-47 语言标签列表。
    pub affected_locales: Vec<String>,
    /// 检测到异常的确定性逻辑刻（零墙钟）。
    pub detected_tick: u64,
}

impl VariantQuarantineRecordInput {
    /// 创建一条损坏/篡改隔离记录输入。
    #[must_use]
    pub fn new(
        record_id: impl Into<String>,
        reason_code: impl Into<String>,
        detail: impl Into<String>,
        detected_tick: u64,
    ) -> Self {
        Self {
            record_id: record_id.into(),
            reason_code: reason_code.into(),
            detail: detail.into(),
            affected_locales: Vec::new(),
            detected_tick,
        }
    }

    /// 设置受影响的语言标签列表。
    #[must_use]
    pub fn with_affected_locales(
        mut self,
        locales: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.affected_locales = locales.into_iter().map(Into::into).collect();
        self
    }
}

/// 单个多语言资产变体清单版本快照的输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantSnapshotInput {
    /// 快照全局唯一 ID（如 `snap.v1_2_0`）。
    pub snapshot_id: String,
    /// 资产变体清单版本号（如 `1.2.0`）。
    pub manifest_version: String,
    /// 单调递增逻辑修订号。
    pub revision: u64,
    /// 快照落盘逻辑刻（零墙钟）。
    pub recorded_tick: u64,
    /// 是否为当前运行中的活跃版本（整组历史中最多允许 1 个活跃版本）。
    pub is_active: bool,
    /// 快照完整性校验状态。
    pub integrity_status: VariantIntegrityStatus,
    /// 清单校验摘要十六进制字符串。
    pub manifest_checksum_hex: String,
    /// 快照展示标签或发布说明。
    pub label: String,
    /// 该快照包含的多语言资产变体条目。
    pub variants: Vec<VariantAssetEntryInput>,
    /// 该快照关联的损坏/篡改隔离记录。
    pub quarantine_records: Vec<VariantQuarantineRecordInput>,
}

impl I18nVariantSnapshotInput {
    /// 创建一个多语言资产变体清单版本快照输入。
    #[must_use]
    pub fn new(
        snapshot_id: impl Into<String>,
        manifest_version: impl Into<String>,
        revision: u64,
        integrity_status: VariantIntegrityStatus,
    ) -> Self {
        Self {
            snapshot_id: snapshot_id.into(),
            manifest_version: manifest_version.into(),
            revision,
            recorded_tick: 0,
            is_active: false,
            integrity_status,
            manifest_checksum_hex: String::new(),
            label: String::new(),
            variants: Vec::new(),
            quarantine_records: Vec::new(),
        }
    }

    /// 设置快照落盘逻辑刻。
    #[must_use]
    pub const fn with_recorded_tick(mut self, recorded_tick: u64) -> Self {
        self.recorded_tick = recorded_tick;
        self
    }

    /// 标记是否为当前活跃版本。
    #[must_use]
    pub const fn with_active(mut self, is_active: bool) -> Self {
        self.is_active = is_active;
        self
    }

    /// 设置清单校验摘要十六进制字符串。
    #[must_use]
    pub fn with_manifest_checksum_hex(mut self, checksum_hex: impl Into<String>) -> Self {
        self.manifest_checksum_hex = checksum_hex.into();
        self
    }

    /// 设置快照展示标签。
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// 追加单条资产变体条目。
    #[must_use]
    pub fn with_variant(mut self, variant: VariantAssetEntryInput) -> Self {
        self.variants.push(variant);
        self
    }

    /// 批量追加资产变体条目。
    #[must_use]
    pub fn with_variants(
        mut self,
        variants: impl IntoIterator<Item = VariantAssetEntryInput>,
    ) -> Self {
        self.variants.extend(variants);
        self
    }

    /// 追加单条隔离记录。
    #[must_use]
    pub fn with_quarantine_record(mut self, record: VariantQuarantineRecordInput) -> Self {
        self.quarantine_records.push(record);
        self
    }

    /// 批量追加隔离记录。
    #[must_use]
    pub fn with_quarantine_records(
        mut self,
        records: impl IntoIterator<Item = VariantQuarantineRecordInput>,
    ) -> Self {
        self.quarantine_records.extend(records);
        self
    }
}

/// 单条多语言资产变体的只读视图投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantAssetEntryView {
    /// 逻辑资产键。
    pub asset_key: String,
    /// 规范化 BCP-47 语言标签。
    pub locale_tag: String,
    /// 资产变体类型。
    pub asset_kind: VariantAssetKind,
    /// 相对逻辑路径。
    pub relative_path: String,
    /// 内容校验摘要十六进制字符串。
    pub content_digest_hex: String,
    /// 字节体积。
    pub byte_size: u64,
    /// 可选规范化回退语言标签。
    pub fallback_locale: Option<String>,
}

/// 单条损坏或篡改隔离记录的只读视图投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantQuarantineRecordView {
    /// 隔离记录 ID。
    pub record_id: String,
    /// 所属快照 ID。
    pub snapshot_id: String,
    /// 结构化原因码。
    pub reason_code: String,
    /// 诊断明细。
    pub detail: String,
    /// 规范去重有序的受影响语言标签列表。
    pub affected_locales: Vec<String>,
    /// 检出逻辑刻（零墙钟）。
    pub detected_tick: u64,
    /// 所属快照当前是否已被隔离屏蔽。
    pub is_shielded: bool,
}

/// 单个多语言资产变体清单版本快照的只读视图投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantSnapshotView {
    /// 快照唯一 ID。
    pub snapshot_id: String,
    /// 清单版本号。
    pub manifest_version: String,
    /// 逻辑修订号。
    pub revision: u64,
    /// 落盘逻辑刻（零墙钟）。
    pub recorded_tick: u64,
    /// 是否为当前活跃版本。
    pub is_active: bool,
    /// 是否为当前选中快照。
    pub is_selected: bool,
    /// 是否为当前差异对比基线快照。
    pub is_baseline: bool,
    /// 完整性校验状态。
    pub integrity_status: VariantIntegrityStatus,
    /// 回滚风险分级。
    pub rollback_risk: VariantRollbackRisk,
    /// 当前处置状态。
    pub disposition: VariantSnapshotDisposition,
    /// 是否允许作为安全回滚目标。
    pub rollback_allowed: bool,
    /// 清单校验摘要十六进制字符串。
    pub manifest_checksum_hex: String,
    /// 展示标签。
    pub label: String,
    /// 该快照覆盖的规范去重有序语言标签列表。
    pub locales: Vec<String>,
    /// 变体条目总数。
    pub variant_count: u32,
    /// 全部资产变体总字节数。
    pub total_bytes: u64,
    /// 隔离记录条数。
    pub quarantine_record_count: u32,
    /// 规范有序的资产变体列表。
    pub variants: Vec<VariantAssetEntryView>,
    /// 规范有序的隔离记录列表。
    pub quarantine_records: Vec<VariantQuarantineRecordView>,
    /// 单快照视图的域隔离 BLAKE3 指纹。
    pub snapshot_digest_blake3: [u8; 32],
}

impl I18nVariantSnapshotView {
    /// 返回单快照指纹的 64 位小写十六进制字符串。
    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        hash_to_hex(&self.snapshot_digest_blake3)
    }

    /// 重新计算单快照视图的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn compute_snapshot_digest_blake3(&self) -> [u8; 32] {
        compute_snapshot_view_digest(self)
    }
}

/// 两版快照间单条资产变体的增删改差异投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VariantAssetDiffEntryView {
    /// 逻辑资产键。
    pub asset_key: String,
    /// 规范化语言标签。
    pub locale_tag: String,
    /// 资产变体类型（新增/修改取目标版本类型，移除取基线版本类型）。
    pub asset_kind: VariantAssetKind,
    /// 变更类型（新增/移除/修改）。
    pub change_kind: VariantDiffChangeKind,
    /// 基线版本相对路径。
    pub baseline_path: Option<String>,
    /// 目标版本相对路径。
    pub target_path: Option<String>,
    /// 基线版本内容摘要。
    pub baseline_digest_hex: Option<String>,
    /// 目标版本内容摘要。
    pub target_digest_hex: Option<String>,
    /// 基线版本字节数。
    pub baseline_bytes: Option<u64>,
    /// 目标版本字节数。
    pub target_bytes: Option<u64>,
}

/// 两版快照之间资产变体清单的确定性差异对比视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantVersionDiffView {
    /// 基线快照 ID。
    pub baseline_snapshot_id: String,
    /// 目标快照 ID。
    pub target_snapshot_id: String,
    /// 新增变体条目数。
    pub added_count: u32,
    /// 移除变体条目数。
    pub removed_count: u32,
    /// 修改变体条目数。
    pub modified_count: u32,
    /// 本次差异涉及的规范去重有序语言标签列表。
    pub affected_locales: Vec<String>,
    /// 规范有序的变体差异条目列表。
    pub entries: Vec<VariantAssetDiffEntryView>,
    /// 两版差异视图的域隔离 BLAKE3 指纹。
    pub diff_digest_blake3: [u8; 32],
}

impl I18nVariantVersionDiffView {
    /// 返回差异视图指纹的 64 位小写十六进制字符串。
    #[must_use]
    pub fn diff_digest_hex(&self) -> String {
        hash_to_hex(&self.diff_digest_blake3)
    }

    /// 重新计算差异视图的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn compute_diff_digest_blake3(&self) -> [u8; 32] {
        compute_diff_view_digest(self)
    }
}

/// 多语言资产变体版本历史的多维确定性过滤条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nVariantHistoryFilter {
    /// 按规范化语言标签过滤（`None` 表示不限）。
    pub locale_tag: Option<String>,
    /// 按快照完整性状态过滤（`None` 表示不限）。
    pub integrity_status: Option<VariantIntegrityStatus>,
    /// 按回滚风险分级过滤（`None` 表示不限）。
    pub rollback_risk: Option<VariantRollbackRisk>,
    /// 关键词检索（ASCII 大小写不敏感匹配快照 ID、版本号、标签、语言、资产键与隔离原因）。
    pub keyword: String,
}

impl I18nVariantHistoryFilter {
    /// 创建默认空过滤器（不过滤任何条目）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 按语言标签过滤。
    #[must_use]
    pub fn with_locale_tag(mut self, locale_tag: impl Into<String>) -> Self {
        self.locale_tag = Some(locale_tag.into());
        self
    }

    /// 按完整性状态过滤。
    #[must_use]
    pub const fn with_integrity_status(mut self, status: VariantIntegrityStatus) -> Self {
        self.integrity_status = Some(status);
        self
    }

    /// 按回滚风险分级过滤。
    #[must_use]
    pub const fn with_rollback_risk(mut self, risk: VariantRollbackRisk) -> Self {
        self.rollback_risk = Some(risk);
        self
    }

    /// 设置关键词过滤。
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.keyword = keyword.into();
        self
    }
}

/// 多语言资产变体版本历史与回滚审阅的确定性汇总统计摘要。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct I18nVariantHistorySummary {
    /// 快照总数（过滤前）。
    pub total_snapshots: u32,
    /// 当前筛选后可见快照数。
    pub visible_snapshots: u32,
    /// 当前活跃版本快照 ID（如有）。
    pub active_snapshot_id: Option<String>,
    /// 校验通过的快照数（全量口径）。
    pub verified_snapshot_count: u32,
    /// 存在告警的快照数（全量口径）。
    pub warning_snapshot_count: u32,
    /// 不完整、篡改或损坏的快照总数（全量口径）。
    pub corrupted_snapshot_count: u32,
    /// 已隔离屏蔽的快照数（全量口径）。
    pub quarantine_shielded_count: u32,
    /// 已完成安全回滚预检确认的快照数（全量口径）。
    pub rollback_prechecked_count: u32,
    /// 已指定为降级恢复目标的快照数（全量口径）。
    pub degraded_recovery_count: u32,
    /// 隔离记录总数（过滤前）。
    pub total_quarantine_records: u32,
    /// 当前筛选后可见隔离记录数。
    pub visible_quarantine_records: u32,
    /// 按完整性状态分组的快照计数（有序 `BTreeMap`）。
    pub counts_by_status: BTreeMap<VariantIntegrityStatus, u32>,
    /// 按回滚风险分级分组的快照计数（有序 `BTreeMap`）。
    pub counts_by_risk: BTreeMap<VariantRollbackRisk, u32>,
    /// 全局汇总结论。
    pub overall_verdict: VariantHistoryOverallVerdict,
}

/// 多语言资产变体清单版本历史与回滚审阅的不可变确定性视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantHistoryView {
    /// 视图导出模式版本号。
    pub schema_version: u32,
    /// 视图修订号（每次状态迁移单调递增）。
    pub view_revision: u64,
    /// 当前活跃版本快照 ID。
    pub active_snapshot_id: Option<String>,
    /// 当前选中审阅的快照 ID。
    pub selected_snapshot_id: Option<String>,
    /// 当前用于两版差异对比的基线快照 ID。
    pub baseline_snapshot_id: Option<String>,
    /// 当前激活的多维过滤条件。
    pub filter: I18nVariantHistoryFilter,
    /// 当前激活的稳定排序规则。
    pub sort_order: VariantHistorySortOrder,
    /// 汇总校验统计与审阅结论。
    pub summary: I18nVariantHistorySummary,
    /// 过滤并排序后的版本快照列表。
    pub snapshots: Vec<I18nVariantSnapshotView>,
    /// 选中快照与基线快照之间的两版差异对比投影（任一未选中时为 `None`）。
    pub version_diff: Option<I18nVariantVersionDiffView>,
    /// 过滤并排序后的损坏/篡改隔离记录列表。
    pub quarantine_records: Vec<VariantQuarantineRecordView>,
    /// 视图级域隔离 BLAKE3 指纹。
    pub digest_blake3: [u8; 32],
}

impl I18nVariantHistoryView {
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
        format_i18n_variant_history_view_json(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行规范 JSON。
    pub fn to_json_into(&self, out: &mut String) {
        format_i18n_variant_history_view_json_into(self, out);
    }

    /// 导出确定性 LF 换行规范 RON 字符串。
    #[must_use]
    pub fn to_ron(&self) -> String {
        format_i18n_variant_history_view_ron(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行规范 RON。
    pub fn to_ron_into(&self, out: &mut String) {
        format_i18n_variant_history_view_ron_into(self, out);
    }
}

/// 面向 UI 与编辑器的多语言资产变体版本历史受控交互动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nVariantHistoryAction {
    /// 选中指定历史快照。
    SelectSnapshot {
        /// 目标快照 ID。
        snapshot_id: String,
    },
    /// 清空当前选中的快照。
    ClearSnapshotSelection,
    /// 设置或清空差异对比基线快照（`None` 表示关闭两版差异对比）。
    SetComparisonBaseline {
        /// 基线快照 ID。
        snapshot_id: Option<String>,
    },
    /// 更新多维过滤条件（语言标签会自动规范化）。
    SetFilter {
        /// 新过滤条件。
        filter: I18nVariantHistoryFilter,
    },
    /// 切换稳定排序规则。
    SetSortOrder {
        /// 新排序规则。
        sort_order: VariantHistorySortOrder,
    },
    /// 执行安全回滚预检确认（对不完整/篡改/损坏/已隔离或当前活跃版本强制拦截）。
    ConfirmRollbackPrecheck {
        /// 目标回滚快照 ID。
        target_snapshot_id: String,
    },
    /// 触发隔离屏蔽指定快照的受控意图。
    RequestQuarantineShield {
        /// 目标快照 ID。
        snapshot_id: String,
        /// 结构化隔离原因码（非空）。
        reason_code: String,
    },
    /// 触发向安全基线快照执行降级恢复的受控意图（对不完整/篡改/损坏/已隔离目标强制拦截）。
    RequestDegradedRecovery {
        /// 降级恢复目标快照 ID。
        fallback_snapshot_id: String,
        /// 结构化降级恢复原因码（非空）。
        reason_code: String,
    },
}

/// 受控交互执行后输出的显式意图（供宿主资产/持久化运行时消费）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nVariantHistoryIntent {
    /// 选中快照已更新。
    SnapshotSelected {
        /// 切换前快照 ID。
        previous_snapshot_id: Option<String>,
        /// 切换后快照 ID。
        current_snapshot_id: Option<String>,
    },
    /// 对比基线快照已更新。
    ComparisonBaselineUpdated {
        /// 切换前基线快照 ID。
        previous_baseline_id: Option<String>,
        /// 切换后基线快照 ID。
        current_baseline_id: Option<String>,
    },
    /// 多维过滤条件已更新。
    FilterUpdated,
    /// 排序规则已更新。
    SortOrderUpdated {
        /// 最新排序规则。
        sort_order: VariantHistorySortOrder,
    },
    /// 已通过安全门禁校验的回滚预检确认意图。
    SafeRollbackPrechecked {
        /// 目标回滚快照 ID。
        target_snapshot_id: String,
        /// 当前活跃快照 ID（如有）。
        from_active_snapshot_id: Option<String>,
        /// 目标快照的域隔离 BLAKE3 指纹。
        snapshot_digest_blake3: [u8; 32],
        /// 预检评估的回滚风险等级。
        rollback_risk: VariantRollbackRisk,
    },
    /// 触发隔离屏蔽损坏或风险快照的受控意图。
    QuarantineSnapshotShielded {
        /// 被隔离屏蔽的快照 ID。
        snapshot_id: String,
        /// 快照的域隔离 BLAKE3 指纹。
        snapshot_digest_blake3: [u8; 32],
        /// 结构化隔离原因码。
        reason_code: String,
    },
    /// 触发降级恢复至安全快照的受控意图。
    DegradedRecoveryRequested {
        /// 降级恢复目标快照 ID。
        fallback_snapshot_id: String,
        /// 当前活跃快照 ID（如有）。
        from_active_snapshot_id: Option<String>,
        /// 目标快照的域隔离 BLAKE3 指纹。
        snapshot_digest_blake3: [u8; 32],
        /// 结构化降级恢复原因码。
        reason_code: String,
    },
}

/// 交互动作执行后的确定性回报（携带显式意图与最新视图快照）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantHistoryActionOutcome {
    /// 产出的显式交互意图。
    pub intent: I18nVariantHistoryIntent,
    /// 操作完成后的最新确定性视图快照。
    pub view: I18nVariantHistoryView,
}

/// 版本历史视图构建与受控交互过程中的结构化错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nVariantHistoryError {
    /// 快照 ID 为空。
    EmptySnapshotId,
    /// 清单版本号为空。
    EmptyManifestVersion {
        /// 关联快照 ID。
        snapshot_id: String,
    },
    /// 存在重复的快照 ID。
    DuplicateSnapshotId {
        /// 重复快照 ID。
        snapshot_id: String,
    },
    /// 存在多个被标记为活跃版本的快照。
    MultipleActiveSnapshots {
        /// 首个活跃快照 ID。
        first_snapshot_id: String,
        /// 冲突的第二个活跃快照 ID。
        second_snapshot_id: String,
    },
    /// 资产变体键为空。
    EmptyAssetKey {
        /// 所属快照 ID。
        snapshot_id: String,
    },
    /// 语言标签为空或包含非法字符。
    InvalidLocaleTag {
        /// 非法语言标签值。
        locale_tag: String,
    },
    /// 同一快照内存在重复的 `(asset_key, locale_tag)` 变体条目。
    DuplicateVariantKey {
        /// 所属快照 ID。
        snapshot_id: String,
        /// 重复资产键。
        asset_key: String,
        /// 规范化语言标签。
        locale_tag: String,
    },
    /// 隔离记录 ID 为空。
    EmptyQuarantineRecordId {
        /// 所属快照 ID。
        snapshot_id: String,
    },
    /// 同一快照内存在重复的隔离记录 ID。
    DuplicateQuarantineRecordId {
        /// 所属快照 ID。
        snapshot_id: String,
        /// 重复记录 ID。
        record_id: String,
    },
    /// 动作引用的快照不存在。
    SnapshotNotFound {
        /// 目标快照 ID。
        snapshot_id: String,
    },
    /// 目标快照已是当前活跃版本，无需回滚。
    RollbackBlockedForActiveSnapshot {
        /// 当前活跃快照 ID。
        snapshot_id: String,
    },
    /// 目标快照因不完整、篡改、损坏或已被隔离屏蔽而被强制拦截回滚。
    RollbackBlockedForUnsafeSnapshot {
        /// 目标快照 ID。
        snapshot_id: String,
        /// 快照完整性状态。
        integrity_status: VariantIntegrityStatus,
        /// 快照当前处置状态。
        disposition: VariantSnapshotDisposition,
    },
    /// 降级恢复目标快照自身处于不安全状态（不完整/篡改/损坏/已隔离），强制拦截。
    DegradedRecoveryBlockedForUnsafeFallback {
        /// 目标降级恢复快照 ID。
        snapshot_id: String,
        /// 快照完整性状态。
        integrity_status: VariantIntegrityStatus,
        /// 快照当前处置状态。
        disposition: VariantSnapshotDisposition,
    },
    /// 隔离或降级恢复原因码为空。
    EmptyReasonCode {
        /// 目标快照 ID。
        snapshot_id: String,
    },
}

impl I18nVariantHistoryError {
    /// 返回稳定的机器可读错误诊断码。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptySnapshotId => "E_UI_I18N_HISTORY_EMPTY_SNAPSHOT_ID",
            Self::EmptyManifestVersion { .. } => "E_UI_I18N_HISTORY_EMPTY_MANIFEST_VERSION",
            Self::DuplicateSnapshotId { .. } => "E_UI_I18N_HISTORY_DUPLICATE_SNAPSHOT_ID",
            Self::MultipleActiveSnapshots { .. } => "E_UI_I18N_HISTORY_MULTIPLE_ACTIVE_SNAPSHOTS",
            Self::EmptyAssetKey { .. } => "E_UI_I18N_HISTORY_EMPTY_ASSET_KEY",
            Self::InvalidLocaleTag { .. } => "E_UI_I18N_HISTORY_INVALID_LOCALE_TAG",
            Self::DuplicateVariantKey { .. } => "E_UI_I18N_HISTORY_DUPLICATE_VARIANT_KEY",
            Self::EmptyQuarantineRecordId { .. } => "E_UI_I18N_HISTORY_EMPTY_QUARANTINE_RECORD_ID",
            Self::DuplicateQuarantineRecordId { .. } => {
                "E_UI_I18N_HISTORY_DUPLICATE_QUARANTINE_RECORD_ID"
            }
            Self::SnapshotNotFound { .. } => "E_UI_I18N_HISTORY_SNAPSHOT_NOT_FOUND",
            Self::RollbackBlockedForActiveSnapshot { .. } => {
                "E_UI_I18N_HISTORY_ROLLBACK_ACTIVE_SNAPSHOT"
            }
            Self::RollbackBlockedForUnsafeSnapshot { .. } => {
                "E_UI_I18N_HISTORY_ROLLBACK_BLOCKED_UNSAFE"
            }
            Self::DegradedRecoveryBlockedForUnsafeFallback { .. } => {
                "E_UI_I18N_HISTORY_DEGRADED_RECOVERY_BLOCKED_UNSAFE"
            }
            Self::EmptyReasonCode { .. } => "E_UI_I18N_HISTORY_EMPTY_REASON_CODE",
        }
    }
}

impl fmt::Display for I18nVariantHistoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySnapshotId => f.write_str("E_UI_I18N_HISTORY_EMPTY_SNAPSHOT_ID"),
            Self::EmptyManifestVersion { snapshot_id } => {
                write!(
                    f,
                    "E_UI_I18N_HISTORY_EMPTY_MANIFEST_VERSION(snapshot_id={snapshot_id})"
                )
            }
            Self::DuplicateSnapshotId { snapshot_id } => {
                write!(
                    f,
                    "E_UI_I18N_HISTORY_DUPLICATE_SNAPSHOT_ID(snapshot_id={snapshot_id})"
                )
            }
            Self::MultipleActiveSnapshots {
                first_snapshot_id,
                second_snapshot_id,
            } => write!(
                f,
                "E_UI_I18N_HISTORY_MULTIPLE_ACTIVE_SNAPSHOTS(first={first_snapshot_id}, second={second_snapshot_id})"
            ),
            Self::EmptyAssetKey { snapshot_id } => {
                write!(
                    f,
                    "E_UI_I18N_HISTORY_EMPTY_ASSET_KEY(snapshot_id={snapshot_id})"
                )
            }
            Self::InvalidLocaleTag { locale_tag } => {
                write!(
                    f,
                    "E_UI_I18N_HISTORY_INVALID_LOCALE_TAG(locale_tag={locale_tag})"
                )
            }
            Self::DuplicateVariantKey {
                snapshot_id,
                asset_key,
                locale_tag,
            } => write!(
                f,
                "E_UI_I18N_HISTORY_DUPLICATE_VARIANT_KEY(snapshot_id={snapshot_id}, asset_key={asset_key}, locale_tag={locale_tag})"
            ),
            Self::EmptyQuarantineRecordId { snapshot_id } => {
                write!(
                    f,
                    "E_UI_I18N_HISTORY_EMPTY_QUARANTINE_RECORD_ID(snapshot_id={snapshot_id})"
                )
            }
            Self::DuplicateQuarantineRecordId {
                snapshot_id,
                record_id,
            } => write!(
                f,
                "E_UI_I18N_HISTORY_DUPLICATE_QUARANTINE_RECORD_ID(snapshot_id={snapshot_id}, record_id={record_id})"
            ),
            Self::SnapshotNotFound { snapshot_id } => {
                write!(
                    f,
                    "E_UI_I18N_HISTORY_SNAPSHOT_NOT_FOUND(snapshot_id={snapshot_id})"
                )
            }
            Self::RollbackBlockedForActiveSnapshot { snapshot_id } => write!(
                f,
                "E_UI_I18N_HISTORY_ROLLBACK_ACTIVE_SNAPSHOT(snapshot_id={snapshot_id})"
            ),
            Self::RollbackBlockedForUnsafeSnapshot {
                snapshot_id,
                integrity_status,
                disposition,
            } => write!(
                f,
                "E_UI_I18N_HISTORY_ROLLBACK_BLOCKED_UNSAFE(snapshot_id={snapshot_id}, integrity_status={}, disposition={})",
                integrity_status.as_str(),
                disposition.as_str()
            ),
            Self::DegradedRecoveryBlockedForUnsafeFallback {
                snapshot_id,
                integrity_status,
                disposition,
            } => write!(
                f,
                "E_UI_I18N_HISTORY_DEGRADED_RECOVERY_BLOCKED_UNSAFE(snapshot_id={snapshot_id}, integrity_status={}, disposition={})",
                integrity_status.as_str(),
                disposition.as_str()
            ),
            Self::EmptyReasonCode { snapshot_id } => {
                write!(
                    f,
                    "E_UI_I18N_HISTORY_EMPTY_REASON_CODE(snapshot_id={snapshot_id})"
                )
            }
        }
    }
}

impl Error for I18nVariantHistoryError {}

/// 规范化 JSON / RON 严格编解码与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nVariantHistoryCodecError {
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
    /// BLAKE3 指纹校验失败（快照、差异或视图载荷疑似篡改）。
    DigestMismatch {
        /// 上下文标识。
        context: &'static str,
        /// 载荷中声明的十六进制摘要。
        declared_hex: String,
        /// 重新计算的十六进制摘要。
        computed_hex: String,
    },
}

impl fmt::Display for I18nVariantHistoryCodecError {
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
                "E_UI_I18N_HISTORY_CODEC_UNKNOWN_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::DuplicateField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_I18N_HISTORY_CODEC_DUPLICATE_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::MissingField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_I18N_HISTORY_CODEC_MISSING_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::InvalidValue {
                format,
                field,
                value,
            } => write!(
                f,
                "E_UI_I18N_HISTORY_CODEC_INVALID_VALUE(format={format}, field={field}, value={value})"
            ),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "E_UI_I18N_HISTORY_CODEC_SCHEMA_VERSION(expected={expected}, actual={actual})"
            ),
            Self::DigestMismatch {
                context,
                declared_hex,
                computed_hex,
            } => write!(
                f,
                "E_UI_I18N_HISTORY_CODEC_DIGEST_MISMATCH(context={context}, declared={declared_hex}, computed={computed_hex})"
            ),
        }
    }
}

impl Error for I18nVariantHistoryCodecError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedQuarantineRecord {
    record_id: String,
    reason_code: String,
    detail: String,
    affected_locales: Vec<String>,
    detected_tick: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedSnapshot {
    snapshot_id: String,
    manifest_version: String,
    revision: u64,
    recorded_tick: u64,
    is_active: bool,
    integrity_status: VariantIntegrityStatus,
    disposition: VariantSnapshotDisposition,
    manifest_checksum_hex: String,
    label: String,
    variants: BTreeMap<(String, String), VariantAssetEntryView>,
    locales: Vec<String>,
    quarantine_records: Vec<NormalizedQuarantineRecord>,
}

/// UI 层多语言资产变体清单版本历史与回滚审阅视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantHistoryViewModel {
    active_snapshot_id: Option<String>,
    selected_snapshot_id: Option<String>,
    baseline_snapshot_id: Option<String>,
    filter: I18nVariantHistoryFilter,
    sort_order: VariantHistorySortOrder,
    snapshots: BTreeMap<String, NormalizedSnapshot>,
    view_revision: u64,
    pending_intents: Vec<I18nVariantHistoryIntent>,
}

impl I18nVariantHistoryViewModel {
    /// 创建空的版本历史审阅视图模型。
    #[must_use]
    pub fn new() -> Self {
        Self {
            active_snapshot_id: None,
            selected_snapshot_id: None,
            baseline_snapshot_id: None,
            filter: I18nVariantHistoryFilter::default(),
            sort_order: VariantHistorySortOrder::default(),
            snapshots: BTreeMap::new(),
            view_revision: 0,
            pending_intents: Vec::new(),
        }
    }

    /// 从一组多语言资产变体清单版本快照输入构建确定性视图模型（跨输入顺序逐字节一致）。
    pub fn from_snapshots(
        inputs: &[I18nVariantSnapshotInput],
    ) -> Result<Self, I18nVariantHistoryError> {
        let mut snapshots = BTreeMap::new();
        let mut active_snapshot_id: Option<String> = None;

        for raw in inputs {
            let snapshot_id = raw.snapshot_id.trim();
            if snapshot_id.is_empty() {
                return Err(I18nVariantHistoryError::EmptySnapshotId);
            }
            let manifest_version = raw.manifest_version.trim();
            if manifest_version.is_empty() {
                return Err(I18nVariantHistoryError::EmptyManifestVersion {
                    snapshot_id: snapshot_id.to_owned(),
                });
            }
            if snapshots.contains_key(snapshot_id) {
                return Err(I18nVariantHistoryError::DuplicateSnapshotId {
                    snapshot_id: snapshot_id.to_owned(),
                });
            }
            if raw.is_active {
                if let Some(first) = &active_snapshot_id {
                    let (a, b) = if first.as_str() <= snapshot_id {
                        (first.clone(), snapshot_id.to_owned())
                    } else {
                        (snapshot_id.to_owned(), first.clone())
                    };
                    return Err(I18nVariantHistoryError::MultipleActiveSnapshots {
                        first_snapshot_id: a,
                        second_snapshot_id: b,
                    });
                }
                active_snapshot_id = Some(snapshot_id.to_owned());
            }

            let mut variants = BTreeMap::new();
            let mut locale_set = BTreeSet::new();
            for raw_v in &raw.variants {
                let asset_key = raw_v.asset_key.trim();
                if asset_key.is_empty() {
                    return Err(I18nVariantHistoryError::EmptyAssetKey {
                        snapshot_id: snapshot_id.to_owned(),
                    });
                }
                let locale_tag = normalize_required_locale(&raw_v.locale_tag)?;
                let fallback_locale = match &raw_v.fallback_locale {
                    Some(fb) if !fb.trim().is_empty() => Some(normalize_required_locale(fb)?),
                    _ => None,
                };
                let key = (asset_key.to_owned(), locale_tag.clone());
                if variants.contains_key(&key) {
                    return Err(I18nVariantHistoryError::DuplicateVariantKey {
                        snapshot_id: snapshot_id.to_owned(),
                        asset_key: asset_key.to_owned(),
                        locale_tag,
                    });
                }
                locale_set.insert(locale_tag.clone());
                variants.insert(
                    key,
                    VariantAssetEntryView {
                        asset_key: asset_key.to_owned(),
                        locale_tag,
                        asset_kind: raw_v.asset_kind,
                        relative_path: raw_v.relative_path.trim().to_owned(),
                        content_digest_hex: raw_v.content_digest_hex.trim().to_owned(),
                        byte_size: raw_v.byte_size,
                        fallback_locale,
                    },
                );
            }

            let mut seen_records = BTreeSet::new();
            let mut quarantine_records = Vec::with_capacity(raw.quarantine_records.len());
            for raw_rec in &raw.quarantine_records {
                let record_id = raw_rec.record_id.trim();
                if record_id.is_empty() {
                    return Err(I18nVariantHistoryError::EmptyQuarantineRecordId {
                        snapshot_id: snapshot_id.to_owned(),
                    });
                }
                if !seen_records.insert(record_id.to_owned()) {
                    return Err(I18nVariantHistoryError::DuplicateQuarantineRecordId {
                        snapshot_id: snapshot_id.to_owned(),
                        record_id: record_id.to_owned(),
                    });
                }
                let mut rec_locales = BTreeSet::new();
                for loc in &raw_rec.affected_locales {
                    let norm = normalize_required_locale(loc)?;
                    locale_set.insert(norm.clone());
                    rec_locales.insert(norm);
                }
                quarantine_records.push(NormalizedQuarantineRecord {
                    record_id: record_id.to_owned(),
                    reason_code: raw_rec.reason_code.trim().to_owned(),
                    detail: raw_rec.detail.trim().to_owned(),
                    affected_locales: rec_locales.into_iter().collect(),
                    detected_tick: raw_rec.detected_tick,
                });
            }
            quarantine_records.sort_by(|a, b| {
                b.detected_tick
                    .cmp(&a.detected_tick)
                    .then_with(|| a.record_id.cmp(&b.record_id))
                    .then_with(|| a.reason_code.cmp(&b.reason_code))
            });

            snapshots.insert(
                snapshot_id.to_owned(),
                NormalizedSnapshot {
                    snapshot_id: snapshot_id.to_owned(),
                    manifest_version: manifest_version.to_owned(),
                    revision: raw.revision,
                    recorded_tick: raw.recorded_tick,
                    is_active: raw.is_active,
                    integrity_status: raw.integrity_status,
                    disposition: VariantSnapshotDisposition::Available,
                    manifest_checksum_hex: raw.manifest_checksum_hex.trim().to_owned(),
                    label: raw.label.trim().to_owned(),
                    variants,
                    locales: locale_set.into_iter().collect(),
                    quarantine_records,
                },
            );
        }

        let baseline_snapshot_id = active_snapshot_id.clone();

        Ok(Self {
            active_snapshot_id,
            selected_snapshot_id: None,
            baseline_snapshot_id,
            filter: I18nVariantHistoryFilter::default(),
            sort_order: VariantHistorySortOrder::default(),
            snapshots,
            view_revision: 0,
            pending_intents: Vec::new(),
        })
    }

    /// 返回快照总数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.snapshots.len()
    }

    /// 若未加载任何快照，返回 `true`。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.snapshots.is_empty()
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回当前活跃版本快照 ID。
    #[must_use]
    pub fn active_snapshot_id(&self) -> Option<&str> {
        self.active_snapshot_id.as_deref()
    }

    /// 返回当前选中快照 ID。
    #[must_use]
    pub fn selected_snapshot_id(&self) -> Option<&str> {
        self.selected_snapshot_id.as_deref()
    }

    /// 返回当前差异对比基线快照 ID。
    #[must_use]
    pub fn baseline_snapshot_id(&self) -> Option<&str> {
        self.baseline_snapshot_id.as_deref()
    }

    /// 返回当前激活的多维过滤条件。
    #[must_use]
    pub const fn filter(&self) -> &I18nVariantHistoryFilter {
        &self.filter
    }

    /// 返回当前激活的稳定排序规则。
    #[must_use]
    pub const fn sort_order(&self) -> VariantHistorySortOrder {
        self.sort_order
    }

    /// 返回待宿主消费的受控意图队列只读切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[I18nVariantHistoryIntent] {
        &self.pending_intents
    }

    /// 取出并清空待宿主消费的受控意图队列。
    pub fn drain_pending_intents(&mut self) -> Vec<I18nVariantHistoryIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 纯值不可变风格执行交互动作：返回迁移后的新状态实例与结果，不修改原实例。
    pub fn with_action(
        &self,
        action: I18nVariantHistoryAction,
    ) -> Result<(Self, I18nVariantHistoryActionOutcome), I18nVariantHistoryError> {
        let mut next = self.clone();
        let outcome = next.dispatch(action)?;
        Ok((next, outcome))
    }

    /// 执行受控交互动作，更新确定性内存视图状态并返回显式意图与最新快照。
    pub fn dispatch(
        &mut self,
        action: I18nVariantHistoryAction,
    ) -> Result<I18nVariantHistoryActionOutcome, I18nVariantHistoryError> {
        let intent = match action {
            I18nVariantHistoryAction::SelectSnapshot { snapshot_id } => {
                let trimmed = snapshot_id.trim();
                if !self.snapshots.contains_key(trimmed) {
                    return Err(I18nVariantHistoryError::SnapshotNotFound {
                        snapshot_id: trimmed.to_owned(),
                    });
                }
                let previous_snapshot_id = self.selected_snapshot_id.clone();
                if self.selected_snapshot_id.as_deref() != Some(trimmed) {
                    self.selected_snapshot_id = Some(trimmed.to_owned());
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                I18nVariantHistoryIntent::SnapshotSelected {
                    previous_snapshot_id,
                    current_snapshot_id: self.selected_snapshot_id.clone(),
                }
            }
            I18nVariantHistoryAction::ClearSnapshotSelection => {
                let previous_snapshot_id = self.selected_snapshot_id.clone();
                if self.selected_snapshot_id.is_some() {
                    self.selected_snapshot_id = None;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                I18nVariantHistoryIntent::SnapshotSelected {
                    previous_snapshot_id,
                    current_snapshot_id: None,
                }
            }
            I18nVariantHistoryAction::SetComparisonBaseline { snapshot_id } => {
                let normalized = match snapshot_id {
                    Some(id) => {
                        let trimmed = id.trim();
                        if !self.snapshots.contains_key(trimmed) {
                            return Err(I18nVariantHistoryError::SnapshotNotFound {
                                snapshot_id: trimmed.to_owned(),
                            });
                        }
                        Some(trimmed.to_owned())
                    }
                    None => None,
                };
                let previous_baseline_id = self.baseline_snapshot_id.clone();
                if self.baseline_snapshot_id != normalized {
                    self.baseline_snapshot_id = normalized;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                I18nVariantHistoryIntent::ComparisonBaselineUpdated {
                    previous_baseline_id,
                    current_baseline_id: self.baseline_snapshot_id.clone(),
                }
            }
            I18nVariantHistoryAction::SetFilter { filter } => {
                let normalized_locale = match &filter.locale_tag {
                    Some(raw) if !raw.trim().is_empty() => Some(normalize_required_locale(raw)?),
                    _ => None,
                };
                let normalized_filter = I18nVariantHistoryFilter {
                    locale_tag: normalized_locale,
                    integrity_status: filter.integrity_status,
                    rollback_risk: filter.rollback_risk,
                    keyword: filter.keyword,
                };
                if self.filter != normalized_filter {
                    self.filter = normalized_filter;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                I18nVariantHistoryIntent::FilterUpdated
            }
            I18nVariantHistoryAction::SetSortOrder { sort_order } => {
                if self.sort_order != sort_order {
                    self.sort_order = sort_order;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                I18nVariantHistoryIntent::SortOrderUpdated { sort_order }
            }
            I18nVariantHistoryAction::ConfirmRollbackPrecheck { target_snapshot_id } => {
                let trimmed = target_snapshot_id.trim();
                let (is_active, integrity_status, disposition) = {
                    let Some(snap) = self.snapshots.get(trimmed) else {
                        return Err(I18nVariantHistoryError::SnapshotNotFound {
                            snapshot_id: trimmed.to_owned(),
                        });
                    };
                    (snap.is_active, snap.integrity_status, snap.disposition)
                };
                if is_active {
                    return Err(I18nVariantHistoryError::RollbackBlockedForActiveSnapshot {
                        snapshot_id: trimmed.to_owned(),
                    });
                }
                if integrity_status.is_rollback_blocked()
                    || matches!(disposition, VariantSnapshotDisposition::QuarantineShielded)
                {
                    return Err(I18nVariantHistoryError::RollbackBlockedForUnsafeSnapshot {
                        snapshot_id: trimmed.to_owned(),
                        integrity_status,
                        disposition,
                    });
                }
                if let Some(snap) = self.snapshots.get_mut(trimmed) {
                    snap.disposition = VariantSnapshotDisposition::RollbackPrechecked;
                }
                let active_snap = self
                    .active_snapshot_id
                    .as_deref()
                    .and_then(|id| self.snapshots.get(id));
                let projected = self.snapshots.get(trimmed).map(|snap| {
                    project_snapshot(
                        snap,
                        active_snap,
                        self.selected_snapshot_id.as_deref(),
                        self.baseline_snapshot_id.as_deref(),
                    )
                });
                let (snapshot_digest_blake3, rollback_risk) = match projected {
                    Some(p) => (p.snapshot_digest_blake3, p.rollback_risk),
                    None => ([0u8; 32], VariantRollbackRisk::Blocked),
                };
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = I18nVariantHistoryIntent::SafeRollbackPrechecked {
                    target_snapshot_id: trimmed.to_owned(),
                    from_active_snapshot_id: self.active_snapshot_id.clone(),
                    snapshot_digest_blake3,
                    rollback_risk,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            I18nVariantHistoryAction::RequestQuarantineShield {
                snapshot_id,
                reason_code,
            } => {
                let trimmed = snapshot_id.trim();
                let trimmed_reason = reason_code.trim();
                if trimmed_reason.is_empty() {
                    return Err(I18nVariantHistoryError::EmptyReasonCode {
                        snapshot_id: trimmed.to_owned(),
                    });
                }
                if !self.snapshots.contains_key(trimmed) {
                    return Err(I18nVariantHistoryError::SnapshotNotFound {
                        snapshot_id: trimmed.to_owned(),
                    });
                }
                if let Some(snap) = self.snapshots.get_mut(trimmed) {
                    snap.disposition = VariantSnapshotDisposition::QuarantineShielded;
                }
                let active_snap = self
                    .active_snapshot_id
                    .as_deref()
                    .and_then(|id| self.snapshots.get(id));
                let snapshot_digest_blake3 =
                    self.snapshots.get(trimmed).map_or([0u8; 32], |snap| {
                        project_snapshot(
                            snap,
                            active_snap,
                            self.selected_snapshot_id.as_deref(),
                            self.baseline_snapshot_id.as_deref(),
                        )
                        .snapshot_digest_blake3
                    });
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = I18nVariantHistoryIntent::QuarantineSnapshotShielded {
                    snapshot_id: trimmed.to_owned(),
                    snapshot_digest_blake3,
                    reason_code: trimmed_reason.to_owned(),
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            I18nVariantHistoryAction::RequestDegradedRecovery {
                fallback_snapshot_id,
                reason_code,
            } => {
                let trimmed = fallback_snapshot_id.trim();
                let trimmed_reason = reason_code.trim();
                if trimmed_reason.is_empty() {
                    return Err(I18nVariantHistoryError::EmptyReasonCode {
                        snapshot_id: trimmed.to_owned(),
                    });
                }
                let (integrity_status, disposition) = {
                    let Some(snap) = self.snapshots.get(trimmed) else {
                        return Err(I18nVariantHistoryError::SnapshotNotFound {
                            snapshot_id: trimmed.to_owned(),
                        });
                    };
                    (snap.integrity_status, snap.disposition)
                };
                if integrity_status.is_rollback_blocked()
                    || matches!(disposition, VariantSnapshotDisposition::QuarantineShielded)
                {
                    return Err(
                        I18nVariantHistoryError::DegradedRecoveryBlockedForUnsafeFallback {
                            snapshot_id: trimmed.to_owned(),
                            integrity_status,
                            disposition,
                        },
                    );
                }
                if let Some(snap) = self.snapshots.get_mut(trimmed) {
                    snap.disposition = VariantSnapshotDisposition::DegradedRecoveryTarget;
                }
                let active_snap = self
                    .active_snapshot_id
                    .as_deref()
                    .and_then(|id| self.snapshots.get(id));
                let snapshot_digest_blake3 =
                    self.snapshots.get(trimmed).map_or([0u8; 32], |snap| {
                        project_snapshot(
                            snap,
                            active_snap,
                            self.selected_snapshot_id.as_deref(),
                            self.baseline_snapshot_id.as_deref(),
                        )
                        .snapshot_digest_blake3
                    });
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = I18nVariantHistoryIntent::DegradedRecoveryRequested {
                    fallback_snapshot_id: trimmed.to_owned(),
                    from_active_snapshot_id: self.active_snapshot_id.clone(),
                    snapshot_digest_blake3,
                    reason_code: trimmed_reason.to_owned(),
                };
                self.pending_intents.push(intent.clone());
                intent
            }
        };

        let view = self.project_view();
        Ok(I18nVariantHistoryActionOutcome { intent, view })
    }

    /// 投影当前多语言资产变体版本历史与回滚审阅的不可变确定性视图快照。
    #[must_use]
    pub fn project_view(&self) -> I18nVariantHistoryView {
        let keyword_lower = self.filter.keyword.trim().to_ascii_lowercase();
        let active_snap = self
            .active_snapshot_id
            .as_deref()
            .and_then(|id| self.snapshots.get(id));

        let mut summary = I18nVariantHistorySummary {
            total_snapshots: u32::try_from(self.snapshots.len()).unwrap_or(u32::MAX),
            active_snapshot_id: self.active_snapshot_id.clone(),
            ..I18nVariantHistorySummary::default()
        };

        let mut visible_snapshots = Vec::new();
        let mut visible_quarantine_records = Vec::new();
        let mut unshielded_corrupted_count = 0u32;

        for snap in self.snapshots.values() {
            let projected = project_snapshot(
                snap,
                active_snap,
                self.selected_snapshot_id.as_deref(),
                self.baseline_snapshot_id.as_deref(),
            );

            match projected.integrity_status {
                VariantIntegrityStatus::Verified => summary.verified_snapshot_count += 1,
                VariantIntegrityStatus::Warning => summary.warning_snapshot_count += 1,
                VariantIntegrityStatus::Incomplete
                | VariantIntegrityStatus::Tampered
                | VariantIntegrityStatus::Corrupted => {
                    summary.corrupted_snapshot_count += 1;
                    if !matches!(
                        projected.disposition,
                        VariantSnapshotDisposition::QuarantineShielded
                    ) {
                        unshielded_corrupted_count += 1;
                    }
                }
            }
            match projected.disposition {
                VariantSnapshotDisposition::Available => {}
                VariantSnapshotDisposition::RollbackPrechecked => {
                    summary.rollback_prechecked_count += 1;
                }
                VariantSnapshotDisposition::QuarantineShielded => {
                    summary.quarantine_shielded_count += 1;
                }
                VariantSnapshotDisposition::DegradedRecoveryTarget => {
                    summary.degraded_recovery_count += 1;
                }
            }

            *summary
                .counts_by_status
                .entry(projected.integrity_status)
                .or_insert(0) += 1;
            *summary
                .counts_by_risk
                .entry(projected.rollback_risk)
                .or_insert(0) += 1;

            summary.total_quarantine_records = summary
                .total_quarantine_records
                .saturating_add(projected.quarantine_record_count);

            for rec in &projected.quarantine_records {
                if quarantine_record_matches_filter(rec, &projected, &self.filter, &keyword_lower) {
                    visible_quarantine_records.push(rec.clone());
                }
            }

            if snapshot_matches_filter(&projected, &self.filter, &keyword_lower) {
                visible_snapshots.push(projected);
            }
        }

        sort_snapshots(&mut visible_snapshots, self.sort_order);
        visible_quarantine_records.sort_by(|a, b| {
            b.detected_tick
                .cmp(&a.detected_tick)
                .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
                .then_with(|| a.record_id.cmp(&b.record_id))
                .then_with(|| a.reason_code.cmp(&b.reason_code))
        });

        summary.visible_snapshots = u32::try_from(visible_snapshots.len()).unwrap_or(u32::MAX);
        summary.visible_quarantine_records =
            u32::try_from(visible_quarantine_records.len()).unwrap_or(u32::MAX);
        summary.overall_verdict = if unshielded_corrupted_count > 0 {
            VariantHistoryOverallVerdict::QuarantineAttentionRequired
        } else if summary.rollback_prechecked_count > 0 || summary.degraded_recovery_count > 0 {
            VariantHistoryOverallVerdict::RollbackReady
        } else if summary.warning_snapshot_count > 0 || summary.corrupted_snapshot_count > 0 {
            VariantHistoryOverallVerdict::WarningOnly
        } else {
            VariantHistoryOverallVerdict::Healthy
        };

        let version_diff = match (
            self.baseline_snapshot_id.as_deref(),
            self.selected_snapshot_id.as_deref(),
        ) {
            (Some(base_id), Some(target_id)) => {
                match (self.snapshots.get(base_id), self.snapshots.get(target_id)) {
                    (Some(base), Some(target)) => Some(compute_version_diff(base, target)),
                    _ => None,
                }
            }
            _ => None,
        };

        let mut view = I18nVariantHistoryView {
            schema_version: I18N_VARIANT_HISTORY_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            active_snapshot_id: self.active_snapshot_id.clone(),
            selected_snapshot_id: self.selected_snapshot_id.clone(),
            baseline_snapshot_id: self.baseline_snapshot_id.clone(),
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            summary,
            snapshots: visible_snapshots,
            version_diff,
            quarantine_records: visible_quarantine_records,
            digest_blake3: [0u8; 32],
        };
        view.digest_blake3 = compute_view_digest(&view);
        view
    }

    /// 计算视图模型内部状态的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn state_digest_blake3(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.write_str(I18N_VARIANT_HISTORY_STATE_DIGEST_DOMAIN);
        h.write_u32(I18N_VARIANT_HISTORY_VIEW_SCHEMA_VERSION);
        h.write_u64(self.view_revision);
        write_opt_str_hash(&mut h, self.active_snapshot_id.as_deref());
        write_opt_str_hash(&mut h, self.selected_snapshot_id.as_deref());
        write_opt_str_hash(&mut h, self.baseline_snapshot_id.as_deref());
        write_filter_hash(&mut h, &self.filter);
        h.write_u32(self.sort_order.discriminant());
        h.write_u64(self.snapshots.len() as u64);
        for snap in self.snapshots.values() {
            h.write_str(&snap.snapshot_id);
            h.write_str(&snap.manifest_version);
            h.write_u64(snap.revision);
            h.write_u64(snap.recorded_tick);
            h.write_bool(snap.is_active);
            h.write_u32(snap.integrity_status.discriminant());
            h.write_u32(snap.disposition.discriminant());
            h.write_str(&snap.manifest_checksum_hex);
            h.write_str(&snap.label);
            h.write_u64(snap.variants.len() as u64);
            for v in snap.variants.values() {
                write_variant_entry_hash(&mut h, v);
            }
            h.write_u64(snap.quarantine_records.len() as u64);
            for rec in &snap.quarantine_records {
                h.write_str(&rec.record_id);
                h.write_str(&rec.reason_code);
                h.write_str(&rec.detail);
                h.write_u64(rec.affected_locales.len() as u64);
                for loc in &rec.affected_locales {
                    h.write_str(loc);
                }
                h.write_u64(rec.detected_tick);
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

impl Default for I18nVariantHistoryViewModel {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_required_locale(raw: &str) -> Result<String, I18nVariantHistoryError> {
    let normalized = normalize_locale_tag_canonical(raw);
    if normalized.is_empty()
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(I18nVariantHistoryError::InvalidLocaleTag {
            locale_tag: raw.to_owned(),
        });
    }
    Ok(normalized)
}

fn evaluate_rollback_risk(
    snap: &NormalizedSnapshot,
    active_snap: Option<&NormalizedSnapshot>,
) -> (VariantRollbackRisk, bool) {
    if snap.integrity_status.is_rollback_blocked()
        || matches!(
            snap.disposition,
            VariantSnapshotDisposition::QuarantineShielded
        )
    {
        return (VariantRollbackRisk::Blocked, false);
    }
    if snap.is_active {
        let risk = if matches!(snap.integrity_status, VariantIntegrityStatus::Warning) {
            VariantRollbackRisk::Medium
        } else {
            VariantRollbackRisk::Low
        };
        return (risk, false);
    }

    let (locales_lost, variants_removed) = match active_snap {
        Some(active) => {
            let snap_locales: BTreeSet<&str> = snap.locales.iter().map(String::as_str).collect();
            let lost_loc = active
                .locales
                .iter()
                .filter(|loc| !snap_locales.contains(loc.as_str()))
                .count();
            let removed_vars = active
                .variants
                .keys()
                .filter(|key| !snap.variants.contains_key(*key))
                .count();
            (lost_loc, removed_vars)
        }
        None => (0, 0),
    };

    let risk = if locales_lost > 0 || variants_removed >= 2 {
        VariantRollbackRisk::High
    } else if matches!(snap.integrity_status, VariantIntegrityStatus::Warning)
        || variants_removed > 0
        || !snap.quarantine_records.is_empty()
    {
        VariantRollbackRisk::Medium
    } else {
        VariantRollbackRisk::Low
    };
    (risk, true)
}

fn project_snapshot(
    snap: &NormalizedSnapshot,
    active_snap: Option<&NormalizedSnapshot>,
    selected_snapshot_id: Option<&str>,
    baseline_snapshot_id: Option<&str>,
) -> I18nVariantSnapshotView {
    let is_selected = selected_snapshot_id == Some(snap.snapshot_id.as_str());
    let is_baseline = baseline_snapshot_id == Some(snap.snapshot_id.as_str());
    let is_shielded = matches!(
        snap.disposition,
        VariantSnapshotDisposition::QuarantineShielded
    );
    let (rollback_risk, rollback_allowed) = evaluate_rollback_risk(snap, active_snap);

    let variants: Vec<VariantAssetEntryView> = snap.variants.values().cloned().collect();
    let total_bytes = variants
        .iter()
        .fold(0u64, |acc, v| acc.saturating_add(v.byte_size));
    let variant_count = u32::try_from(variants.len()).unwrap_or(u32::MAX);

    let quarantine_records: Vec<VariantQuarantineRecordView> = snap
        .quarantine_records
        .iter()
        .map(|rec| VariantQuarantineRecordView {
            record_id: rec.record_id.clone(),
            snapshot_id: snap.snapshot_id.clone(),
            reason_code: rec.reason_code.clone(),
            detail: rec.detail.clone(),
            affected_locales: rec.affected_locales.clone(),
            detected_tick: rec.detected_tick,
            is_shielded,
        })
        .collect();
    let quarantine_record_count = u32::try_from(quarantine_records.len()).unwrap_or(u32::MAX);

    let mut view = I18nVariantSnapshotView {
        snapshot_id: snap.snapshot_id.clone(),
        manifest_version: snap.manifest_version.clone(),
        revision: snap.revision,
        recorded_tick: snap.recorded_tick,
        is_active: snap.is_active,
        is_selected,
        is_baseline,
        integrity_status: snap.integrity_status,
        rollback_risk,
        disposition: snap.disposition,
        rollback_allowed,
        manifest_checksum_hex: snap.manifest_checksum_hex.clone(),
        label: snap.label.clone(),
        locales: snap.locales.clone(),
        variant_count,
        total_bytes,
        quarantine_record_count,
        variants,
        quarantine_records,
        snapshot_digest_blake3: [0u8; 32],
    };
    view.snapshot_digest_blake3 = compute_snapshot_view_digest(&view);
    view
}

fn compute_version_diff(
    baseline: &NormalizedSnapshot,
    target: &NormalizedSnapshot,
) -> I18nVariantVersionDiffView {
    let mut all_keys = BTreeSet::new();
    for key in baseline.variants.keys() {
        all_keys.insert(key);
    }
    for key in target.variants.keys() {
        all_keys.insert(key);
    }

    let mut entries = Vec::new();
    let mut affected_locales = BTreeSet::new();
    let mut added_count = 0u32;
    let mut removed_count = 0u32;
    let mut modified_count = 0u32;

    for key in all_keys {
        match (baseline.variants.get(key), target.variants.get(key)) {
            (None, Some(t)) => {
                added_count += 1;
                affected_locales.insert(t.locale_tag.clone());
                entries.push(VariantAssetDiffEntryView {
                    asset_key: t.asset_key.clone(),
                    locale_tag: t.locale_tag.clone(),
                    asset_kind: t.asset_kind,
                    change_kind: VariantDiffChangeKind::Added,
                    baseline_path: None,
                    target_path: Some(t.relative_path.clone()),
                    baseline_digest_hex: None,
                    target_digest_hex: Some(t.content_digest_hex.clone()),
                    baseline_bytes: None,
                    target_bytes: Some(t.byte_size),
                });
            }
            (Some(b), None) => {
                removed_count += 1;
                affected_locales.insert(b.locale_tag.clone());
                entries.push(VariantAssetDiffEntryView {
                    asset_key: b.asset_key.clone(),
                    locale_tag: b.locale_tag.clone(),
                    asset_kind: b.asset_kind,
                    change_kind: VariantDiffChangeKind::Removed,
                    baseline_path: Some(b.relative_path.clone()),
                    target_path: None,
                    baseline_digest_hex: Some(b.content_digest_hex.clone()),
                    target_digest_hex: None,
                    baseline_bytes: Some(b.byte_size),
                    target_bytes: None,
                });
            }
            (Some(b), Some(t)) => {
                if b.asset_kind != t.asset_kind
                    || b.relative_path != t.relative_path
                    || b.content_digest_hex != t.content_digest_hex
                    || b.byte_size != t.byte_size
                    || b.fallback_locale != t.fallback_locale
                {
                    modified_count += 1;
                    affected_locales.insert(t.locale_tag.clone());
                    entries.push(VariantAssetDiffEntryView {
                        asset_key: t.asset_key.clone(),
                        locale_tag: t.locale_tag.clone(),
                        asset_kind: t.asset_kind,
                        change_kind: VariantDiffChangeKind::Modified,
                        baseline_path: Some(b.relative_path.clone()),
                        target_path: Some(t.relative_path.clone()),
                        baseline_digest_hex: Some(b.content_digest_hex.clone()),
                        target_digest_hex: Some(t.content_digest_hex.clone()),
                        baseline_bytes: Some(b.byte_size),
                        target_bytes: Some(t.byte_size),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut diff = I18nVariantVersionDiffView {
        baseline_snapshot_id: baseline.snapshot_id.clone(),
        target_snapshot_id: target.snapshot_id.clone(),
        added_count,
        removed_count,
        modified_count,
        affected_locales: affected_locales.into_iter().collect(),
        entries,
        diff_digest_blake3: [0u8; 32],
    };
    diff.diff_digest_blake3 = compute_diff_view_digest(&diff);
    diff
}

fn snapshot_matches_filter(
    snap: &I18nVariantSnapshotView,
    filter: &I18nVariantHistoryFilter,
    keyword_lower: &str,
) -> bool {
    if let Some(ref loc) = filter.locale_tag
        && !snap.locales.iter().any(|l| l == loc)
    {
        return false;
    }
    if let Some(status) = filter.integrity_status
        && snap.integrity_status != status
    {
        return false;
    }
    if let Some(risk) = filter.rollback_risk
        && snap.rollback_risk != risk
    {
        return false;
    }
    if keyword_lower.is_empty() {
        return true;
    }
    snap.snapshot_id
        .to_ascii_lowercase()
        .contains(keyword_lower)
        || snap
            .manifest_version
            .to_ascii_lowercase()
            .contains(keyword_lower)
        || snap.label.to_ascii_lowercase().contains(keyword_lower)
        || snap
            .manifest_checksum_hex
            .to_ascii_lowercase()
            .contains(keyword_lower)
        || snap
            .locales
            .iter()
            .any(|l| l.to_ascii_lowercase().contains(keyword_lower))
        || snap.variants.iter().any(|v| {
            v.asset_key.to_ascii_lowercase().contains(keyword_lower)
                || v.relative_path.to_ascii_lowercase().contains(keyword_lower)
        })
        || snap.quarantine_records.iter().any(|r| {
            r.record_id.to_ascii_lowercase().contains(keyword_lower)
                || r.reason_code.to_ascii_lowercase().contains(keyword_lower)
                || r.detail.to_ascii_lowercase().contains(keyword_lower)
        })
}

fn quarantine_record_matches_filter(
    rec: &VariantQuarantineRecordView,
    snap: &I18nVariantSnapshotView,
    filter: &I18nVariantHistoryFilter,
    keyword_lower: &str,
) -> bool {
    if let Some(ref loc) = filter.locale_tag
        && !rec.affected_locales.iter().any(|l| l == loc)
    {
        return false;
    }
    if let Some(status) = filter.integrity_status
        && snap.integrity_status != status
    {
        return false;
    }
    if let Some(risk) = filter.rollback_risk
        && snap.rollback_risk != risk
    {
        return false;
    }
    if keyword_lower.is_empty() {
        return true;
    }
    rec.record_id.to_ascii_lowercase().contains(keyword_lower)
        || rec.snapshot_id.to_ascii_lowercase().contains(keyword_lower)
        || rec.reason_code.to_ascii_lowercase().contains(keyword_lower)
        || rec.detail.to_ascii_lowercase().contains(keyword_lower)
        || rec
            .affected_locales
            .iter()
            .any(|l| l.to_ascii_lowercase().contains(keyword_lower))
}

fn sort_snapshots(snapshots: &mut [I18nVariantSnapshotView], sort_order: VariantHistorySortOrder) {
    snapshots.sort_by(|a, b| match sort_order {
        VariantHistorySortOrder::RevisionDescThenIdAsc => b
            .revision
            .cmp(&a.revision)
            .then_with(|| a.snapshot_id.cmp(&b.snapshot_id)),
        VariantHistorySortOrder::SnapshotIdAsc => a.snapshot_id.cmp(&b.snapshot_id),
        VariantHistorySortOrder::RiskDescThenRevisionDesc => b
            .rollback_risk
            .cmp(&a.rollback_risk)
            .then_with(|| b.revision.cmp(&a.revision))
            .then_with(|| a.snapshot_id.cmp(&b.snapshot_id)),
        VariantHistorySortOrder::VariantCountDescThenIdAsc => b
            .variant_count
            .cmp(&a.variant_count)
            .then_with(|| a.snapshot_id.cmp(&b.snapshot_id)),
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

fn write_opt_u64_hash(h: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(num) => {
            h.write_bool(true);
            h.write_u64(num);
        }
        None => h.write_bool(false),
    }
}

fn write_filter_hash(h: &mut Blake3Hasher, filter: &I18nVariantHistoryFilter) {
    write_opt_str_hash(h, filter.locale_tag.as_deref());
    write_opt_u32_hash(
        h,
        filter
            .integrity_status
            .map(VariantIntegrityStatus::discriminant),
    );
    write_opt_u32_hash(
        h,
        filter.rollback_risk.map(VariantRollbackRisk::discriminant),
    );
    h.write_str(&filter.keyword);
}

fn write_variant_entry_hash(h: &mut Blake3Hasher, v: &VariantAssetEntryView) {
    h.write_str(&v.asset_key);
    h.write_str(&v.locale_tag);
    h.write_u32(v.asset_kind.discriminant());
    h.write_str(&v.relative_path);
    h.write_str(&v.content_digest_hex);
    h.write_u64(v.byte_size);
    write_opt_str_hash(h, v.fallback_locale.as_deref());
}

fn write_quarantine_record_hash(h: &mut Blake3Hasher, rec: &VariantQuarantineRecordView) {
    h.write_str(&rec.record_id);
    h.write_str(&rec.snapshot_id);
    h.write_str(&rec.reason_code);
    h.write_str(&rec.detail);
    h.write_u64(rec.affected_locales.len() as u64);
    for loc in &rec.affected_locales {
        h.write_str(loc);
    }
    h.write_u64(rec.detected_tick);
    h.write_bool(rec.is_shielded);
}

fn compute_snapshot_view_digest(snap: &I18nVariantSnapshotView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(I18N_VARIANT_HISTORY_SNAPSHOT_DIGEST_DOMAIN);
    h.write_u32(I18N_VARIANT_HISTORY_VIEW_SCHEMA_VERSION);
    h.write_str(&snap.snapshot_id);
    h.write_str(&snap.manifest_version);
    h.write_u64(snap.revision);
    h.write_u64(snap.recorded_tick);
    h.write_bool(snap.is_active);
    h.write_bool(snap.is_selected);
    h.write_bool(snap.is_baseline);
    h.write_u32(snap.integrity_status.discriminant());
    h.write_u32(snap.rollback_risk.discriminant());
    h.write_u32(snap.disposition.discriminant());
    h.write_bool(snap.rollback_allowed);
    h.write_str(&snap.manifest_checksum_hex);
    h.write_str(&snap.label);
    h.write_u64(snap.locales.len() as u64);
    for loc in &snap.locales {
        h.write_str(loc);
    }
    h.write_u32(snap.variant_count);
    h.write_u64(snap.total_bytes);
    h.write_u32(snap.quarantine_record_count);
    h.write_u64(snap.variants.len() as u64);
    for v in &snap.variants {
        write_variant_entry_hash(&mut h, v);
    }
    h.write_u64(snap.quarantine_records.len() as u64);
    for rec in &snap.quarantine_records {
        write_quarantine_record_hash(&mut h, rec);
    }
    h.finalize()
}

fn compute_diff_view_digest(diff: &I18nVariantVersionDiffView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(I18N_VARIANT_HISTORY_DIFF_DIGEST_DOMAIN);
    h.write_u32(I18N_VARIANT_HISTORY_VIEW_SCHEMA_VERSION);
    h.write_str(&diff.baseline_snapshot_id);
    h.write_str(&diff.target_snapshot_id);
    h.write_u32(diff.added_count);
    h.write_u32(diff.removed_count);
    h.write_u32(diff.modified_count);
    h.write_u64(diff.affected_locales.len() as u64);
    for loc in &diff.affected_locales {
        h.write_str(loc);
    }
    h.write_u64(diff.entries.len() as u64);
    for entry in &diff.entries {
        h.write_str(&entry.asset_key);
        h.write_str(&entry.locale_tag);
        h.write_u32(entry.asset_kind.discriminant());
        h.write_u32(entry.change_kind.discriminant());
        write_opt_str_hash(&mut h, entry.baseline_path.as_deref());
        write_opt_str_hash(&mut h, entry.target_path.as_deref());
        write_opt_str_hash(&mut h, entry.baseline_digest_hex.as_deref());
        write_opt_str_hash(&mut h, entry.target_digest_hex.as_deref());
        write_opt_u64_hash(&mut h, entry.baseline_bytes);
        write_opt_u64_hash(&mut h, entry.target_bytes);
    }
    h.finalize()
}

fn compute_view_digest(view: &I18nVariantHistoryView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(I18N_VARIANT_HISTORY_VIEW_DIGEST_DOMAIN);
    h.write_u32(view.schema_version);
    h.write_u64(view.view_revision);
    write_opt_str_hash(&mut h, view.active_snapshot_id.as_deref());
    write_opt_str_hash(&mut h, view.selected_snapshot_id.as_deref());
    write_opt_str_hash(&mut h, view.baseline_snapshot_id.as_deref());
    write_filter_hash(&mut h, &view.filter);
    h.write_u32(view.sort_order.discriminant());

    h.write_u32(view.summary.total_snapshots);
    h.write_u32(view.summary.visible_snapshots);
    write_opt_str_hash(&mut h, view.summary.active_snapshot_id.as_deref());
    h.write_u32(view.summary.verified_snapshot_count);
    h.write_u32(view.summary.warning_snapshot_count);
    h.write_u32(view.summary.corrupted_snapshot_count);
    h.write_u32(view.summary.quarantine_shielded_count);
    h.write_u32(view.summary.rollback_prechecked_count);
    h.write_u32(view.summary.degraded_recovery_count);
    h.write_u32(view.summary.total_quarantine_records);
    h.write_u32(view.summary.visible_quarantine_records);
    h.write_u64(view.summary.counts_by_status.len() as u64);
    for (&status, &count) in &view.summary.counts_by_status {
        h.write_u32(status.discriminant());
        h.write_u32(count);
    }
    h.write_u64(view.summary.counts_by_risk.len() as u64);
    for (&risk, &count) in &view.summary.counts_by_risk {
        h.write_u32(risk.discriminant());
        h.write_u32(count);
    }
    h.write_u32(view.summary.overall_verdict.discriminant());

    h.write_u64(view.snapshots.len() as u64);
    for snap in &view.snapshots {
        h.write_bytes(&snap.snapshot_digest_blake3);
    }

    match &view.version_diff {
        Some(diff) => {
            h.write_bool(true);
            h.write_bytes(&diff.diff_digest_blake3);
        }
        None => h.write_bool(false),
    }

    h.write_u64(view.quarantine_records.len() as u64);
    for rec in &view.quarantine_records {
        write_quarantine_record_hash(&mut h, rec);
    }
    h.finalize()
}

fn write_intent_hash(h: &mut Blake3Hasher, intent: &I18nVariantHistoryIntent) {
    match intent {
        I18nVariantHistoryIntent::SnapshotSelected {
            previous_snapshot_id,
            current_snapshot_id,
        } => {
            h.write_u32(1);
            write_opt_str_hash(h, previous_snapshot_id.as_deref());
            write_opt_str_hash(h, current_snapshot_id.as_deref());
        }
        I18nVariantHistoryIntent::ComparisonBaselineUpdated {
            previous_baseline_id,
            current_baseline_id,
        } => {
            h.write_u32(2);
            write_opt_str_hash(h, previous_baseline_id.as_deref());
            write_opt_str_hash(h, current_baseline_id.as_deref());
        }
        I18nVariantHistoryIntent::FilterUpdated => {
            h.write_u32(3);
        }
        I18nVariantHistoryIntent::SortOrderUpdated { sort_order } => {
            h.write_u32(4);
            h.write_u32(sort_order.discriminant());
        }
        I18nVariantHistoryIntent::SafeRollbackPrechecked {
            target_snapshot_id,
            from_active_snapshot_id,
            snapshot_digest_blake3,
            rollback_risk,
        } => {
            h.write_u32(5);
            h.write_str(target_snapshot_id);
            write_opt_str_hash(h, from_active_snapshot_id.as_deref());
            h.write_bytes(snapshot_digest_blake3);
            h.write_u32(rollback_risk.discriminant());
        }
        I18nVariantHistoryIntent::QuarantineSnapshotShielded {
            snapshot_id,
            snapshot_digest_blake3,
            reason_code,
        } => {
            h.write_u32(6);
            h.write_str(snapshot_id);
            h.write_bytes(snapshot_digest_blake3);
            h.write_str(reason_code);
        }
        I18nVariantHistoryIntent::DegradedRecoveryRequested {
            fallback_snapshot_id,
            from_active_snapshot_id,
            snapshot_digest_blake3,
            reason_code,
        } => {
            h.write_u32(7);
            h.write_str(fallback_snapshot_id);
            write_opt_str_hash(h, from_active_snapshot_id.as_deref());
            h.write_bytes(snapshot_digest_blake3);
            h.write_str(reason_code);
        }
    }
}

// ============================================================================
// 规范化 JSON 导出（含 *_into 缓冲复用版本）
// ============================================================================

/// 将 [`I18nVariantHistoryView`] 格式化为确定性 LF 换行规范 JSON 字符串。
#[must_use]
pub fn format_i18n_variant_history_view_json(view: &I18nVariantHistoryView) -> String {
    let mut out = String::new();
    format_i18n_variant_history_view_json_into(view, &mut out);
    out
}

/// 将 [`I18nVariantHistoryView`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_i18n_variant_history_view_json_into(view: &I18nVariantHistoryView, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_u32_into(out, view.schema_version);
    out.push_str(",\n");

    out.push_str("  \"view_revision\": ");
    push_u64_into(out, view.view_revision);
    out.push_str(",\n");

    out.push_str("  \"active_snapshot_id\": ");
    push_json_opt_str(out, view.active_snapshot_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"selected_snapshot_id\": ");
    push_json_opt_str(out, view.selected_snapshot_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"baseline_snapshot_id\": ");
    push_json_opt_str(out, view.baseline_snapshot_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"sort_order\": ");
    push_json_str(out, view.sort_order.as_str());
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_str(out, &view.digest_hex());
    out.push_str(",\n");

    out.push_str("  \"filter\": {\n");
    out.push_str("    \"locale_tag\": ");
    push_json_opt_str(out, view.filter.locale_tag.as_deref());
    out.push_str(",\n");
    out.push_str("    \"integrity_status\": ");
    push_json_opt_str(
        out,
        view.filter
            .integrity_status
            .map(VariantIntegrityStatus::as_str),
    );
    out.push_str(",\n");
    out.push_str("    \"rollback_risk\": ");
    push_json_opt_str(
        out,
        view.filter.rollback_risk.map(VariantRollbackRisk::as_str),
    );
    out.push_str(",\n");
    out.push_str("    \"keyword\": ");
    push_json_str(out, &view.filter.keyword);
    out.push_str("\n  },\n");

    out.push_str("  \"summary\": {\n");
    out.push_str("    \"total_snapshots\": ");
    push_u32_into(out, view.summary.total_snapshots);
    out.push_str(",\n");
    out.push_str("    \"visible_snapshots\": ");
    push_u32_into(out, view.summary.visible_snapshots);
    out.push_str(",\n");
    out.push_str("    \"active_snapshot_id\": ");
    push_json_opt_str(out, view.summary.active_snapshot_id.as_deref());
    out.push_str(",\n");
    out.push_str("    \"verified_snapshot_count\": ");
    push_u32_into(out, view.summary.verified_snapshot_count);
    out.push_str(",\n");
    out.push_str("    \"warning_snapshot_count\": ");
    push_u32_into(out, view.summary.warning_snapshot_count);
    out.push_str(",\n");
    out.push_str("    \"corrupted_snapshot_count\": ");
    push_u32_into(out, view.summary.corrupted_snapshot_count);
    out.push_str(",\n");
    out.push_str("    \"quarantine_shielded_count\": ");
    push_u32_into(out, view.summary.quarantine_shielded_count);
    out.push_str(",\n");
    out.push_str("    \"rollback_prechecked_count\": ");
    push_u32_into(out, view.summary.rollback_prechecked_count);
    out.push_str(",\n");
    out.push_str("    \"degraded_recovery_count\": ");
    push_u32_into(out, view.summary.degraded_recovery_count);
    out.push_str(",\n");
    out.push_str("    \"total_quarantine_records\": ");
    push_u32_into(out, view.summary.total_quarantine_records);
    out.push_str(",\n");
    out.push_str("    \"visible_quarantine_records\": ");
    push_u32_into(out, view.summary.visible_quarantine_records);
    out.push_str(",\n");
    out.push_str("    \"counts_by_status\": ");
    push_status_counts_json(out, &view.summary.counts_by_status);
    out.push_str(",\n");
    out.push_str("    \"counts_by_risk\": ");
    push_risk_counts_json(out, &view.summary.counts_by_risk);
    out.push_str(",\n");
    out.push_str("    \"overall_verdict\": ");
    push_json_str(out, view.summary.overall_verdict.as_str());
    out.push_str("\n  },\n");

    out.push_str("  \"snapshots\": [");
    if !view.snapshots.is_empty() {
        out.push('\n');
        for (idx, snap) in view.snapshots.iter().enumerate() {
            push_json_snapshot(out, snap);
            if idx + 1 < view.snapshots.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"version_diff\": ");
    match &view.version_diff {
        None => out.push_str("null,\n"),
        Some(diff) => {
            push_json_diff(out, diff);
            out.push_str(",\n");
        }
    }

    out.push_str("  \"quarantine_records\": [");
    if !view.quarantine_records.is_empty() {
        out.push('\n');
        for (idx, rec) in view.quarantine_records.iter().enumerate() {
            push_json_quarantine_record(out, rec, 4);
            if idx + 1 < view.quarantine_records.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

fn push_json_snapshot(out: &mut String, snap: &I18nVariantSnapshotView) {
    out.push_str("    {\n");
    out.push_str("      \"snapshot_id\": ");
    push_json_str(out, &snap.snapshot_id);
    out.push_str(",\n");
    out.push_str("      \"manifest_version\": ");
    push_json_str(out, &snap.manifest_version);
    out.push_str(",\n");
    out.push_str("      \"revision\": ");
    push_u64_into(out, snap.revision);
    out.push_str(",\n");
    out.push_str("      \"recorded_tick\": ");
    push_u64_into(out, snap.recorded_tick);
    out.push_str(",\n");
    out.push_str("      \"is_active\": ");
    push_bool_into(out, snap.is_active);
    out.push_str(",\n");
    out.push_str("      \"is_selected\": ");
    push_bool_into(out, snap.is_selected);
    out.push_str(",\n");
    out.push_str("      \"is_baseline\": ");
    push_bool_into(out, snap.is_baseline);
    out.push_str(",\n");
    out.push_str("      \"integrity_status\": ");
    push_json_str(out, snap.integrity_status.as_str());
    out.push_str(",\n");
    out.push_str("      \"rollback_risk\": ");
    push_json_str(out, snap.rollback_risk.as_str());
    out.push_str(",\n");
    out.push_str("      \"disposition\": ");
    push_json_str(out, snap.disposition.as_str());
    out.push_str(",\n");
    out.push_str("      \"rollback_allowed\": ");
    push_bool_into(out, snap.rollback_allowed);
    out.push_str(",\n");
    out.push_str("      \"manifest_checksum_hex\": ");
    push_json_str(out, &snap.manifest_checksum_hex);
    out.push_str(",\n");
    out.push_str("      \"label\": ");
    push_json_str(out, &snap.label);
    out.push_str(",\n");
    out.push_str("      \"locales\": ");
    push_json_str_list(out, &snap.locales);
    out.push_str(",\n");
    out.push_str("      \"variant_count\": ");
    push_u32_into(out, snap.variant_count);
    out.push_str(",\n");
    out.push_str("      \"total_bytes\": ");
    push_u64_into(out, snap.total_bytes);
    out.push_str(",\n");
    out.push_str("      \"quarantine_record_count\": ");
    push_u32_into(out, snap.quarantine_record_count);
    out.push_str(",\n");
    out.push_str("      \"snapshot_digest_blake3\": ");
    push_json_str(out, &snap.snapshot_digest_hex());
    out.push_str(",\n");

    out.push_str("      \"variants\": [");
    if !snap.variants.is_empty() {
        out.push('\n');
        for (v_idx, v) in snap.variants.iter().enumerate() {
            out.push_str("        {\n");
            out.push_str("          \"asset_key\": ");
            push_json_str(out, &v.asset_key);
            out.push_str(",\n");
            out.push_str("          \"locale_tag\": ");
            push_json_str(out, &v.locale_tag);
            out.push_str(",\n");
            out.push_str("          \"asset_kind\": ");
            push_json_str(out, v.asset_kind.as_str());
            out.push_str(",\n");
            out.push_str("          \"relative_path\": ");
            push_json_str(out, &v.relative_path);
            out.push_str(",\n");
            out.push_str("          \"content_digest_hex\": ");
            push_json_str(out, &v.content_digest_hex);
            out.push_str(",\n");
            out.push_str("          \"byte_size\": ");
            push_u64_into(out, v.byte_size);
            out.push_str(",\n");
            out.push_str("          \"fallback_locale\": ");
            push_json_opt_str(out, v.fallback_locale.as_deref());
            out.push_str("\n        }");
            if v_idx + 1 < snap.variants.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("      ");
    }
    out.push_str("],\n");

    out.push_str("      \"quarantine_records\": [");
    if !snap.quarantine_records.is_empty() {
        out.push('\n');
        for (r_idx, rec) in snap.quarantine_records.iter().enumerate() {
            push_json_quarantine_record(out, rec, 8);
            if r_idx + 1 < snap.quarantine_records.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("      ");
    }
    out.push_str("]\n    }");
}

fn push_json_diff(out: &mut String, diff: &I18nVariantVersionDiffView) {
    out.push_str("{\n");
    out.push_str("    \"baseline_snapshot_id\": ");
    push_json_str(out, &diff.baseline_snapshot_id);
    out.push_str(",\n");
    out.push_str("    \"target_snapshot_id\": ");
    push_json_str(out, &diff.target_snapshot_id);
    out.push_str(",\n");
    out.push_str("    \"added_count\": ");
    push_u32_into(out, diff.added_count);
    out.push_str(",\n");
    out.push_str("    \"removed_count\": ");
    push_u32_into(out, diff.removed_count);
    out.push_str(",\n");
    out.push_str("    \"modified_count\": ");
    push_u32_into(out, diff.modified_count);
    out.push_str(",\n");
    out.push_str("    \"affected_locales\": ");
    push_json_str_list(out, &diff.affected_locales);
    out.push_str(",\n");
    out.push_str("    \"diff_digest_blake3\": ");
    push_json_str(out, &diff.diff_digest_hex());
    out.push_str(",\n");
    out.push_str("    \"entries\": [");
    if !diff.entries.is_empty() {
        out.push('\n');
        for (idx, entry) in diff.entries.iter().enumerate() {
            out.push_str("      {\n");
            out.push_str("        \"asset_key\": ");
            push_json_str(out, &entry.asset_key);
            out.push_str(",\n");
            out.push_str("        \"locale_tag\": ");
            push_json_str(out, &entry.locale_tag);
            out.push_str(",\n");
            out.push_str("        \"asset_kind\": ");
            push_json_str(out, entry.asset_kind.as_str());
            out.push_str(",\n");
            out.push_str("        \"change_kind\": ");
            push_json_str(out, entry.change_kind.as_str());
            out.push_str(",\n");
            out.push_str("        \"baseline_path\": ");
            push_json_opt_str(out, entry.baseline_path.as_deref());
            out.push_str(",\n");
            out.push_str("        \"target_path\": ");
            push_json_opt_str(out, entry.target_path.as_deref());
            out.push_str(",\n");
            out.push_str("        \"baseline_digest_hex\": ");
            push_json_opt_str(out, entry.baseline_digest_hex.as_deref());
            out.push_str(",\n");
            out.push_str("        \"target_digest_hex\": ");
            push_json_opt_str(out, entry.target_digest_hex.as_deref());
            out.push_str(",\n");
            out.push_str("        \"baseline_bytes\": ");
            push_json_opt_u64(out, entry.baseline_bytes);
            out.push_str(",\n");
            out.push_str("        \"target_bytes\": ");
            push_json_opt_u64(out, entry.target_bytes);
            out.push_str("\n      }");
            if idx + 1 < diff.entries.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("    ");
    }
    out.push_str("]\n  }");
}

fn push_json_quarantine_record(out: &mut String, rec: &VariantQuarantineRecordView, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 2);
    out.push_str(&pad);
    out.push_str("{\n");
    out.push_str(&inner);
    out.push_str("\"record_id\": ");
    push_json_str(out, &rec.record_id);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"snapshot_id\": ");
    push_json_str(out, &rec.snapshot_id);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"reason_code\": ");
    push_json_str(out, &rec.reason_code);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"detail\": ");
    push_json_str(out, &rec.detail);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"affected_locales\": ");
    push_json_str_list(out, &rec.affected_locales);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"detected_tick\": ");
    push_u64_into(out, rec.detected_tick);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"is_shielded\": ");
    push_bool_into(out, rec.is_shielded);
    out.push('\n');
    out.push_str(&pad);
    out.push('}');
}

// ============================================================================
// 规范化 RON 导出（含 *_into 缓冲复用版本）
// ============================================================================

/// 将 [`I18nVariantHistoryView`] 格式化为确定性 LF 换行规范 RON 字符串。
#[must_use]
pub fn format_i18n_variant_history_view_ron(view: &I18nVariantHistoryView) -> String {
    let mut out = String::new();
    format_i18n_variant_history_view_ron_into(view, &mut out);
    out
}

/// 将 [`I18nVariantHistoryView`] 写入复用缓冲区 `out`（清空后输出确定性 LF RON）。
pub fn format_i18n_variant_history_view_ron_into(view: &I18nVariantHistoryView, out: &mut String) {
    out.clear();
    out.push_str("I18nVariantHistoryView(\n");

    out.push_str("    schema_version: ");
    push_u32_into(out, view.schema_version);
    out.push_str(",\n");

    out.push_str("    view_revision: ");
    push_u64_into(out, view.view_revision);
    out.push_str(",\n");

    out.push_str("    active_snapshot_id: ");
    push_ron_opt_str(out, view.active_snapshot_id.as_deref());
    out.push_str(",\n");

    out.push_str("    selected_snapshot_id: ");
    push_ron_opt_str(out, view.selected_snapshot_id.as_deref());
    out.push_str(",\n");

    out.push_str("    baseline_snapshot_id: ");
    push_ron_opt_str(out, view.baseline_snapshot_id.as_deref());
    out.push_str(",\n");

    out.push_str("    sort_order: ");
    push_ron_str(out, view.sort_order.as_str());
    out.push_str(",\n");

    out.push_str("    digest_blake3: ");
    push_ron_str(out, &view.digest_hex());
    out.push_str(",\n");

    out.push_str("    filter: I18nVariantHistoryFilter(\n");
    out.push_str("        locale_tag: ");
    push_ron_opt_str(out, view.filter.locale_tag.as_deref());
    out.push_str(",\n");
    out.push_str("        integrity_status: ");
    push_ron_opt_str(
        out,
        view.filter
            .integrity_status
            .map(VariantIntegrityStatus::as_str),
    );
    out.push_str(",\n");
    out.push_str("        rollback_risk: ");
    push_ron_opt_str(
        out,
        view.filter.rollback_risk.map(VariantRollbackRisk::as_str),
    );
    out.push_str(",\n");
    out.push_str("        keyword: ");
    push_ron_str(out, &view.filter.keyword);
    out.push_str(",\n    ),\n");

    out.push_str("    summary: I18nVariantHistorySummary(\n");
    out.push_str("        total_snapshots: ");
    push_u32_into(out, view.summary.total_snapshots);
    out.push_str(",\n");
    out.push_str("        visible_snapshots: ");
    push_u32_into(out, view.summary.visible_snapshots);
    out.push_str(",\n");
    out.push_str("        active_snapshot_id: ");
    push_ron_opt_str(out, view.summary.active_snapshot_id.as_deref());
    out.push_str(",\n");
    out.push_str("        verified_snapshot_count: ");
    push_u32_into(out, view.summary.verified_snapshot_count);
    out.push_str(",\n");
    out.push_str("        warning_snapshot_count: ");
    push_u32_into(out, view.summary.warning_snapshot_count);
    out.push_str(",\n");
    out.push_str("        corrupted_snapshot_count: ");
    push_u32_into(out, view.summary.corrupted_snapshot_count);
    out.push_str(",\n");
    out.push_str("        quarantine_shielded_count: ");
    push_u32_into(out, view.summary.quarantine_shielded_count);
    out.push_str(",\n");
    out.push_str("        rollback_prechecked_count: ");
    push_u32_into(out, view.summary.rollback_prechecked_count);
    out.push_str(",\n");
    out.push_str("        degraded_recovery_count: ");
    push_u32_into(out, view.summary.degraded_recovery_count);
    out.push_str(",\n");
    out.push_str("        total_quarantine_records: ");
    push_u32_into(out, view.summary.total_quarantine_records);
    out.push_str(",\n");
    out.push_str("        visible_quarantine_records: ");
    push_u32_into(out, view.summary.visible_quarantine_records);
    out.push_str(",\n");
    out.push_str("        counts_by_status: ");
    push_status_counts_ron(out, &view.summary.counts_by_status);
    out.push_str(",\n");
    out.push_str("        counts_by_risk: ");
    push_risk_counts_ron(out, &view.summary.counts_by_risk);
    out.push_str(",\n");
    out.push_str("        overall_verdict: ");
    push_ron_str(out, view.summary.overall_verdict.as_str());
    out.push_str(",\n    ),\n");

    out.push_str("    snapshots: [");
    if !view.snapshots.is_empty() {
        out.push('\n');
        for snap in &view.snapshots {
            push_ron_snapshot(out, snap);
            out.push_str(",\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n");

    out.push_str("    version_diff: ");
    match &view.version_diff {
        None => out.push_str("None,\n"),
        Some(diff) => {
            out.push_str("Some(");
            push_ron_diff(out, diff);
            out.push_str("),\n");
        }
    }

    out.push_str("    quarantine_records: [");
    if !view.quarantine_records.is_empty() {
        out.push('\n');
        for rec in &view.quarantine_records {
            push_ron_quarantine_record(out, rec, 8);
            out.push_str(",\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n)\n");
}

fn push_ron_snapshot(out: &mut String, snap: &I18nVariantSnapshotView) {
    out.push_str("        I18nVariantSnapshotView(\n");
    out.push_str("            snapshot_id: ");
    push_ron_str(out, &snap.snapshot_id);
    out.push_str(",\n");
    out.push_str("            manifest_version: ");
    push_ron_str(out, &snap.manifest_version);
    out.push_str(",\n");
    out.push_str("            revision: ");
    push_u64_into(out, snap.revision);
    out.push_str(",\n");
    out.push_str("            recorded_tick: ");
    push_u64_into(out, snap.recorded_tick);
    out.push_str(",\n");
    out.push_str("            is_active: ");
    push_bool_into(out, snap.is_active);
    out.push_str(",\n");
    out.push_str("            is_selected: ");
    push_bool_into(out, snap.is_selected);
    out.push_str(",\n");
    out.push_str("            is_baseline: ");
    push_bool_into(out, snap.is_baseline);
    out.push_str(",\n");
    out.push_str("            integrity_status: ");
    push_ron_str(out, snap.integrity_status.as_str());
    out.push_str(",\n");
    out.push_str("            rollback_risk: ");
    push_ron_str(out, snap.rollback_risk.as_str());
    out.push_str(",\n");
    out.push_str("            disposition: ");
    push_ron_str(out, snap.disposition.as_str());
    out.push_str(",\n");
    out.push_str("            rollback_allowed: ");
    push_bool_into(out, snap.rollback_allowed);
    out.push_str(",\n");
    out.push_str("            manifest_checksum_hex: ");
    push_ron_str(out, &snap.manifest_checksum_hex);
    out.push_str(",\n");
    out.push_str("            label: ");
    push_ron_str(out, &snap.label);
    out.push_str(",\n");
    out.push_str("            locales: ");
    push_ron_str_list(out, &snap.locales);
    out.push_str(",\n");
    out.push_str("            variant_count: ");
    push_u32_into(out, snap.variant_count);
    out.push_str(",\n");
    out.push_str("            total_bytes: ");
    push_u64_into(out, snap.total_bytes);
    out.push_str(",\n");
    out.push_str("            quarantine_record_count: ");
    push_u32_into(out, snap.quarantine_record_count);
    out.push_str(",\n");
    out.push_str("            snapshot_digest_blake3: ");
    push_ron_str(out, &snap.snapshot_digest_hex());
    out.push_str(",\n");

    out.push_str("            variants: [");
    if !snap.variants.is_empty() {
        out.push('\n');
        for v in &snap.variants {
            out.push_str("                VariantAssetEntryView(\n");
            out.push_str("                    asset_key: ");
            push_ron_str(out, &v.asset_key);
            out.push_str(",\n");
            out.push_str("                    locale_tag: ");
            push_ron_str(out, &v.locale_tag);
            out.push_str(",\n");
            out.push_str("                    asset_kind: ");
            push_ron_str(out, v.asset_kind.as_str());
            out.push_str(",\n");
            out.push_str("                    relative_path: ");
            push_ron_str(out, &v.relative_path);
            out.push_str(",\n");
            out.push_str("                    content_digest_hex: ");
            push_ron_str(out, &v.content_digest_hex);
            out.push_str(",\n");
            out.push_str("                    byte_size: ");
            push_u64_into(out, v.byte_size);
            out.push_str(",\n");
            out.push_str("                    fallback_locale: ");
            push_ron_opt_str(out, v.fallback_locale.as_deref());
            out.push_str(",\n                ),\n");
        }
        out.push_str("            ");
    }
    out.push_str("],\n");

    out.push_str("            quarantine_records: [");
    if !snap.quarantine_records.is_empty() {
        out.push('\n');
        for rec in &snap.quarantine_records {
            push_ron_quarantine_record(out, rec, 16);
            out.push_str(",\n");
        }
        out.push_str("            ");
    }
    out.push_str("],\n        )");
}

fn push_ron_diff(out: &mut String, diff: &I18nVariantVersionDiffView) {
    out.push_str("I18nVariantVersionDiffView(\n");
    out.push_str("        baseline_snapshot_id: ");
    push_ron_str(out, &diff.baseline_snapshot_id);
    out.push_str(",\n");
    out.push_str("        target_snapshot_id: ");
    push_ron_str(out, &diff.target_snapshot_id);
    out.push_str(",\n");
    out.push_str("        added_count: ");
    push_u32_into(out, diff.added_count);
    out.push_str(",\n");
    out.push_str("        removed_count: ");
    push_u32_into(out, diff.removed_count);
    out.push_str(",\n");
    out.push_str("        modified_count: ");
    push_u32_into(out, diff.modified_count);
    out.push_str(",\n");
    out.push_str("        affected_locales: ");
    push_ron_str_list(out, &diff.affected_locales);
    out.push_str(",\n");
    out.push_str("        diff_digest_blake3: ");
    push_ron_str(out, &diff.diff_digest_hex());
    out.push_str(",\n");
    out.push_str("        entries: [");
    if !diff.entries.is_empty() {
        out.push('\n');
        for entry in &diff.entries {
            out.push_str("            VariantAssetDiffEntryView(\n");
            out.push_str("                asset_key: ");
            push_ron_str(out, &entry.asset_key);
            out.push_str(",\n");
            out.push_str("                locale_tag: ");
            push_ron_str(out, &entry.locale_tag);
            out.push_str(",\n");
            out.push_str("                asset_kind: ");
            push_ron_str(out, entry.asset_kind.as_str());
            out.push_str(",\n");
            out.push_str("                change_kind: ");
            push_ron_str(out, entry.change_kind.as_str());
            out.push_str(",\n");
            out.push_str("                baseline_path: ");
            push_ron_opt_str(out, entry.baseline_path.as_deref());
            out.push_str(",\n");
            out.push_str("                target_path: ");
            push_ron_opt_str(out, entry.target_path.as_deref());
            out.push_str(",\n");
            out.push_str("                baseline_digest_hex: ");
            push_ron_opt_str(out, entry.baseline_digest_hex.as_deref());
            out.push_str(",\n");
            out.push_str("                target_digest_hex: ");
            push_ron_opt_str(out, entry.target_digest_hex.as_deref());
            out.push_str(",\n");
            out.push_str("                baseline_bytes: ");
            push_ron_opt_u64(out, entry.baseline_bytes);
            out.push_str(",\n");
            out.push_str("                target_bytes: ");
            push_ron_opt_u64(out, entry.target_bytes);
            out.push_str(",\n            ),\n");
        }
        out.push_str("        ");
    }
    out.push_str("],\n    )");
}

fn push_ron_quarantine_record(out: &mut String, rec: &VariantQuarantineRecordView, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    out.push_str(&pad);
    out.push_str("VariantQuarantineRecordView(\n");
    out.push_str(&inner);
    out.push_str("record_id: ");
    push_ron_str(out, &rec.record_id);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("snapshot_id: ");
    push_ron_str(out, &rec.snapshot_id);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("reason_code: ");
    push_ron_str(out, &rec.reason_code);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("detail: ");
    push_ron_str(out, &rec.detail);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("affected_locales: ");
    push_ron_str_list(out, &rec.affected_locales);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("detected_tick: ");
    push_u64_into(out, rec.detected_tick);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("is_shielded: ");
    push_bool_into(out, rec.is_shielded);
    out.push_str(",\n");
    out.push_str(&pad);
    out.push(')');
}

// ============================================================================
// 严格 JSON / RON 解析与往返校验（等价于 #[serde(deny_unknown_fields)]）
// ============================================================================

/// 严格解析规范 JSON 为 [`I18nVariantHistoryView`] 并校验模式版本、未知/重复/缺漏字段与 BLAKE3 指纹。
pub fn parse_i18n_variant_history_view_json_strict(
    source: &str,
) -> Result<I18nVariantHistoryView, I18nVariantHistoryCodecError> {
    let mut parser = JsonParser::new(source);
    let root = parser.parse_value("I18nVariantHistoryView")?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(I18nVariantHistoryCodecError::SyntaxError {
            format: "json",
            offset: parser.pos,
            code: "E_UI_I18N_HISTORY_JSON_TRAILING_TOKENS",
        });
    }
    decode_view_value("json", root)
}

/// 严格解析规范 RON 为 [`I18nVariantHistoryView`] 并校验模式版本、未知/重复/缺漏字段与 BLAKE3 指纹。
pub fn parse_i18n_variant_history_view_ron_strict(
    source: &str,
) -> Result<I18nVariantHistoryView, I18nVariantHistoryCodecError> {
    let mut parser = RonParser::new(source);
    let root = parser.parse_value("I18nVariantHistoryView")?;
    parser.skip_ws_and_comments();
    if !parser.is_eof() {
        return Err(I18nVariantHistoryCodecError::SyntaxError {
            format: "ron",
            offset: parser.pos,
            code: "E_UI_I18N_HISTORY_RON_TRAILING_TOKENS",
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
) -> Result<I18nVariantHistoryView, I18nVariantHistoryCodecError> {
    const CTX: &str = "I18nVariantHistoryView";
    let mut fields = expect_map(format, CTX, root)?;

    let schema_version = take_u32(format, CTX, &mut fields, "schema_version")?;
    if schema_version != I18N_VARIANT_HISTORY_VIEW_SCHEMA_VERSION {
        return Err(I18nVariantHistoryCodecError::UnsupportedSchemaVersion {
            expected: I18N_VARIANT_HISTORY_VIEW_SCHEMA_VERSION,
            actual: schema_version,
        });
    }

    let view_revision = take_u64(format, CTX, &mut fields, "view_revision")?;
    let active_snapshot_id = take_opt_str(format, CTX, &mut fields, "active_snapshot_id")?;
    let selected_snapshot_id = take_opt_str(format, CTX, &mut fields, "selected_snapshot_id")?;
    let baseline_snapshot_id = take_opt_str(format, CTX, &mut fields, "baseline_snapshot_id")?;

    let sort_raw = take_str(format, CTX, &mut fields, "sort_order")?;
    let sort_order = VariantHistorySortOrder::from_str_strict(&sort_raw).ok_or_else(|| {
        I18nVariantHistoryCodecError::InvalidValue {
            format,
            field: "sort_order",
            value: sort_raw,
        }
    })?;

    let digest_hex = take_str(format, CTX, &mut fields, "digest_blake3")?;
    let digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| I18nVariantHistoryCodecError::InvalidValue {
            format,
            field: "digest_blake3",
            value: digest_hex,
        })?;

    let filter = decode_filter(format, take_field(format, CTX, &mut fields, "filter")?)?;
    let summary = decode_summary(format, take_field(format, CTX, &mut fields, "summary")?)?;

    let snaps_raw = expect_list(
        format,
        "snapshots",
        take_field(format, CTX, &mut fields, "snapshots")?,
    )?;
    let mut snapshots = Vec::with_capacity(snaps_raw.len());
    for item in snaps_raw {
        snapshots.push(decode_snapshot(format, item)?);
    }

    let version_diff = match take_field(format, CTX, &mut fields, "version_diff")? {
        WireValue::Null => None,
        other => Some(decode_diff(format, other)?),
    };

    let records_raw = expect_list(
        format,
        "quarantine_records",
        take_field(format, CTX, &mut fields, "quarantine_records")?,
    )?;
    let mut quarantine_records = Vec::with_capacity(records_raw.len());
    for item in records_raw {
        quarantine_records.push(decode_quarantine_record(format, item)?);
    }

    reject_unknown_fields(format, CTX, &fields)?;

    let view = I18nVariantHistoryView {
        schema_version,
        view_revision,
        active_snapshot_id,
        selected_snapshot_id,
        baseline_snapshot_id,
        filter,
        sort_order,
        summary,
        snapshots,
        version_diff,
        quarantine_records,
        digest_blake3,
    };

    let computed = view.compute_digest_blake3();
    if computed != view.digest_blake3 {
        return Err(I18nVariantHistoryCodecError::DigestMismatch {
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
) -> Result<I18nVariantHistoryFilter, I18nVariantHistoryCodecError> {
    const CTX: &str = "I18nVariantHistoryFilter";
    let mut fields = expect_map(format, CTX, val)?;
    let locale_tag = take_opt_str(format, CTX, &mut fields, "locale_tag")?;
    let integrity_status = match take_opt_str(format, CTX, &mut fields, "integrity_status")? {
        Some(raw) => Some(
            VariantIntegrityStatus::from_str_strict(&raw).ok_or_else(|| {
                I18nVariantHistoryCodecError::InvalidValue {
                    format,
                    field: "integrity_status",
                    value: raw,
                }
            })?,
        ),
        None => None,
    };
    let rollback_risk = match take_opt_str(format, CTX, &mut fields, "rollback_risk")? {
        Some(raw) => Some(VariantRollbackRisk::from_str_strict(&raw).ok_or_else(|| {
            I18nVariantHistoryCodecError::InvalidValue {
                format,
                field: "rollback_risk",
                value: raw,
            }
        })?),
        None => None,
    };
    let keyword = take_str(format, CTX, &mut fields, "keyword")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(I18nVariantHistoryFilter {
        locale_tag,
        integrity_status,
        rollback_risk,
        keyword,
    })
}

fn decode_summary(
    format: &'static str,
    val: WireValue,
) -> Result<I18nVariantHistorySummary, I18nVariantHistoryCodecError> {
    const CTX: &str = "I18nVariantHistorySummary";
    let mut fields = expect_map(format, CTX, val)?;
    let total_snapshots = take_u32(format, CTX, &mut fields, "total_snapshots")?;
    let visible_snapshots = take_u32(format, CTX, &mut fields, "visible_snapshots")?;
    let active_snapshot_id = take_opt_str(format, CTX, &mut fields, "active_snapshot_id")?;
    let verified_snapshot_count = take_u32(format, CTX, &mut fields, "verified_snapshot_count")?;
    let warning_snapshot_count = take_u32(format, CTX, &mut fields, "warning_snapshot_count")?;
    let corrupted_snapshot_count = take_u32(format, CTX, &mut fields, "corrupted_snapshot_count")?;
    let quarantine_shielded_count =
        take_u32(format, CTX, &mut fields, "quarantine_shielded_count")?;
    let rollback_prechecked_count =
        take_u32(format, CTX, &mut fields, "rollback_prechecked_count")?;
    let degraded_recovery_count = take_u32(format, CTX, &mut fields, "degraded_recovery_count")?;
    let total_quarantine_records = take_u32(format, CTX, &mut fields, "total_quarantine_records")?;
    let visible_quarantine_records =
        take_u32(format, CTX, &mut fields, "visible_quarantine_records")?;

    let status_map = expect_map(
        format,
        "counts_by_status",
        take_field(format, CTX, &mut fields, "counts_by_status")?,
    )?;
    let mut counts_by_status = BTreeMap::new();
    for (k, v) in status_map {
        let status = VariantIntegrityStatus::from_str_strict(&k).ok_or_else(|| {
            I18nVariantHistoryCodecError::InvalidValue {
                format,
                field: "counts_by_status",
                value: k,
            }
        })?;
        let count = expect_u32(format, "counts_by_status", v)?;
        counts_by_status.insert(status, count);
    }

    let risk_map = expect_map(
        format,
        "counts_by_risk",
        take_field(format, CTX, &mut fields, "counts_by_risk")?,
    )?;
    let mut counts_by_risk = BTreeMap::new();
    for (k, v) in risk_map {
        let risk = VariantRollbackRisk::from_str_strict(&k).ok_or_else(|| {
            I18nVariantHistoryCodecError::InvalidValue {
                format,
                field: "counts_by_risk",
                value: k,
            }
        })?;
        let count = expect_u32(format, "counts_by_risk", v)?;
        counts_by_risk.insert(risk, count);
    }

    let verdict_raw = take_str(format, CTX, &mut fields, "overall_verdict")?;
    let overall_verdict =
        VariantHistoryOverallVerdict::from_str_strict(&verdict_raw).ok_or_else(|| {
            I18nVariantHistoryCodecError::InvalidValue {
                format,
                field: "overall_verdict",
                value: verdict_raw,
            }
        })?;

    reject_unknown_fields(format, CTX, &fields)?;
    Ok(I18nVariantHistorySummary {
        total_snapshots,
        visible_snapshots,
        active_snapshot_id,
        verified_snapshot_count,
        warning_snapshot_count,
        corrupted_snapshot_count,
        quarantine_shielded_count,
        rollback_prechecked_count,
        degraded_recovery_count,
        total_quarantine_records,
        visible_quarantine_records,
        counts_by_status,
        counts_by_risk,
        overall_verdict,
    })
}

fn decode_snapshot(
    format: &'static str,
    val: WireValue,
) -> Result<I18nVariantSnapshotView, I18nVariantHistoryCodecError> {
    const CTX: &str = "I18nVariantSnapshotView";
    let mut fields = expect_map(format, CTX, val)?;
    let snapshot_id = take_str(format, CTX, &mut fields, "snapshot_id")?;
    let manifest_version = take_str(format, CTX, &mut fields, "manifest_version")?;
    let revision = take_u64(format, CTX, &mut fields, "revision")?;
    let recorded_tick = take_u64(format, CTX, &mut fields, "recorded_tick")?;
    let is_active = take_bool(format, CTX, &mut fields, "is_active")?;
    let is_selected = take_bool(format, CTX, &mut fields, "is_selected")?;
    let is_baseline = take_bool(format, CTX, &mut fields, "is_baseline")?;

    let status_raw = take_str(format, CTX, &mut fields, "integrity_status")?;
    let integrity_status =
        VariantIntegrityStatus::from_str_strict(&status_raw).ok_or_else(|| {
            I18nVariantHistoryCodecError::InvalidValue {
                format,
                field: "integrity_status",
                value: status_raw,
            }
        })?;

    let risk_raw = take_str(format, CTX, &mut fields, "rollback_risk")?;
    let rollback_risk = VariantRollbackRisk::from_str_strict(&risk_raw).ok_or_else(|| {
        I18nVariantHistoryCodecError::InvalidValue {
            format,
            field: "rollback_risk",
            value: risk_raw,
        }
    })?;

    let disp_raw = take_str(format, CTX, &mut fields, "disposition")?;
    let disposition = VariantSnapshotDisposition::from_str_strict(&disp_raw).ok_or_else(|| {
        I18nVariantHistoryCodecError::InvalidValue {
            format,
            field: "disposition",
            value: disp_raw,
        }
    })?;

    let rollback_allowed = take_bool(format, CTX, &mut fields, "rollback_allowed")?;
    let manifest_checksum_hex = take_str(format, CTX, &mut fields, "manifest_checksum_hex")?;
    let label = take_str(format, CTX, &mut fields, "label")?;
    let locales = take_str_list(format, CTX, &mut fields, "locales")?;
    let variant_count = take_u32(format, CTX, &mut fields, "variant_count")?;
    let total_bytes = take_u64(format, CTX, &mut fields, "total_bytes")?;
    let quarantine_record_count = take_u32(format, CTX, &mut fields, "quarantine_record_count")?;

    let digest_hex = take_str(format, CTX, &mut fields, "snapshot_digest_blake3")?;
    let snapshot_digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| I18nVariantHistoryCodecError::InvalidValue {
            format,
            field: "snapshot_digest_blake3",
            value: digest_hex,
        })?;

    let variants_raw = expect_list(
        format,
        "variants",
        take_field(format, CTX, &mut fields, "variants")?,
    )?;
    let mut variants = Vec::with_capacity(variants_raw.len());
    for item in variants_raw {
        variants.push(decode_variant_entry(format, item)?);
    }

    let records_raw = expect_list(
        format,
        "quarantine_records",
        take_field(format, CTX, &mut fields, "quarantine_records")?,
    )?;
    let mut quarantine_records = Vec::with_capacity(records_raw.len());
    for item in records_raw {
        quarantine_records.push(decode_quarantine_record(format, item)?);
    }

    reject_unknown_fields(format, CTX, &fields)?;

    let snap = I18nVariantSnapshotView {
        snapshot_id,
        manifest_version,
        revision,
        recorded_tick,
        is_active,
        is_selected,
        is_baseline,
        integrity_status,
        rollback_risk,
        disposition,
        rollback_allowed,
        manifest_checksum_hex,
        label,
        locales,
        variant_count,
        total_bytes,
        quarantine_record_count,
        variants,
        quarantine_records,
        snapshot_digest_blake3,
    };

    let computed = snap.compute_snapshot_digest_blake3();
    if computed != snap.snapshot_digest_blake3 {
        return Err(I18nVariantHistoryCodecError::DigestMismatch {
            context: CTX,
            declared_hex: hash_to_hex(&snap.snapshot_digest_blake3),
            computed_hex: hash_to_hex(&computed),
        });
    }

    Ok(snap)
}

fn decode_variant_entry(
    format: &'static str,
    val: WireValue,
) -> Result<VariantAssetEntryView, I18nVariantHistoryCodecError> {
    const CTX: &str = "VariantAssetEntryView";
    let mut fields = expect_map(format, CTX, val)?;
    let asset_key = take_str(format, CTX, &mut fields, "asset_key")?;
    let locale_tag = take_str(format, CTX, &mut fields, "locale_tag")?;
    let kind_raw = take_str(format, CTX, &mut fields, "asset_kind")?;
    let asset_kind = VariantAssetKind::from_str_strict(&kind_raw).ok_or_else(|| {
        I18nVariantHistoryCodecError::InvalidValue {
            format,
            field: "asset_kind",
            value: kind_raw,
        }
    })?;
    let relative_path = take_str(format, CTX, &mut fields, "relative_path")?;
    let content_digest_hex = take_str(format, CTX, &mut fields, "content_digest_hex")?;
    let byte_size = take_u64(format, CTX, &mut fields, "byte_size")?;
    let fallback_locale = take_opt_str(format, CTX, &mut fields, "fallback_locale")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(VariantAssetEntryView {
        asset_key,
        locale_tag,
        asset_kind,
        relative_path,
        content_digest_hex,
        byte_size,
        fallback_locale,
    })
}

fn decode_diff(
    format: &'static str,
    val: WireValue,
) -> Result<I18nVariantVersionDiffView, I18nVariantHistoryCodecError> {
    const CTX: &str = "I18nVariantVersionDiffView";
    let mut fields = expect_map(format, CTX, val)?;
    let baseline_snapshot_id = take_str(format, CTX, &mut fields, "baseline_snapshot_id")?;
    let target_snapshot_id = take_str(format, CTX, &mut fields, "target_snapshot_id")?;
    let added_count = take_u32(format, CTX, &mut fields, "added_count")?;
    let removed_count = take_u32(format, CTX, &mut fields, "removed_count")?;
    let modified_count = take_u32(format, CTX, &mut fields, "modified_count")?;
    let affected_locales = take_str_list(format, CTX, &mut fields, "affected_locales")?;
    let digest_hex = take_str(format, CTX, &mut fields, "diff_digest_blake3")?;
    let diff_digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| I18nVariantHistoryCodecError::InvalidValue {
            format,
            field: "diff_digest_blake3",
            value: digest_hex,
        })?;
    let entries_raw = expect_list(
        format,
        "entries",
        take_field(format, CTX, &mut fields, "entries")?,
    )?;
    let mut entries = Vec::with_capacity(entries_raw.len());
    for item in entries_raw {
        entries.push(decode_diff_entry(format, item)?);
    }
    reject_unknown_fields(format, CTX, &fields)?;

    let diff = I18nVariantVersionDiffView {
        baseline_snapshot_id,
        target_snapshot_id,
        added_count,
        removed_count,
        modified_count,
        affected_locales,
        entries,
        diff_digest_blake3,
    };

    let computed = diff.compute_diff_digest_blake3();
    if computed != diff.diff_digest_blake3 {
        return Err(I18nVariantHistoryCodecError::DigestMismatch {
            context: CTX,
            declared_hex: hash_to_hex(&diff.diff_digest_blake3),
            computed_hex: hash_to_hex(&computed),
        });
    }

    Ok(diff)
}

fn decode_diff_entry(
    format: &'static str,
    val: WireValue,
) -> Result<VariantAssetDiffEntryView, I18nVariantHistoryCodecError> {
    const CTX: &str = "VariantAssetDiffEntryView";
    let mut fields = expect_map(format, CTX, val)?;
    let asset_key = take_str(format, CTX, &mut fields, "asset_key")?;
    let locale_tag = take_str(format, CTX, &mut fields, "locale_tag")?;
    let kind_raw = take_str(format, CTX, &mut fields, "asset_kind")?;
    let asset_kind = VariantAssetKind::from_str_strict(&kind_raw).ok_or_else(|| {
        I18nVariantHistoryCodecError::InvalidValue {
            format,
            field: "asset_kind",
            value: kind_raw,
        }
    })?;
    let change_raw = take_str(format, CTX, &mut fields, "change_kind")?;
    let change_kind = VariantDiffChangeKind::from_str_strict(&change_raw).ok_or_else(|| {
        I18nVariantHistoryCodecError::InvalidValue {
            format,
            field: "change_kind",
            value: change_raw,
        }
    })?;
    let baseline_path = take_opt_str(format, CTX, &mut fields, "baseline_path")?;
    let target_path = take_opt_str(format, CTX, &mut fields, "target_path")?;
    let baseline_digest_hex = take_opt_str(format, CTX, &mut fields, "baseline_digest_hex")?;
    let target_digest_hex = take_opt_str(format, CTX, &mut fields, "target_digest_hex")?;
    let baseline_bytes = take_opt_u64(format, CTX, &mut fields, "baseline_bytes")?;
    let target_bytes = take_opt_u64(format, CTX, &mut fields, "target_bytes")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(VariantAssetDiffEntryView {
        asset_key,
        locale_tag,
        asset_kind,
        change_kind,
        baseline_path,
        target_path,
        baseline_digest_hex,
        target_digest_hex,
        baseline_bytes,
        target_bytes,
    })
}

fn decode_quarantine_record(
    format: &'static str,
    val: WireValue,
) -> Result<VariantQuarantineRecordView, I18nVariantHistoryCodecError> {
    const CTX: &str = "VariantQuarantineRecordView";
    let mut fields = expect_map(format, CTX, val)?;
    let record_id = take_str(format, CTX, &mut fields, "record_id")?;
    let snapshot_id = take_str(format, CTX, &mut fields, "snapshot_id")?;
    let reason_code = take_str(format, CTX, &mut fields, "reason_code")?;
    let detail = take_str(format, CTX, &mut fields, "detail")?;
    let affected_locales = take_str_list(format, CTX, &mut fields, "affected_locales")?;
    let detected_tick = take_u64(format, CTX, &mut fields, "detected_tick")?;
    let is_shielded = take_bool(format, CTX, &mut fields, "is_shielded")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(VariantQuarantineRecordView {
        record_id,
        snapshot_id,
        reason_code,
        detail,
        affected_locales,
        detected_tick,
        is_shielded,
    })
}

fn reject_unknown_fields(
    format: &'static str,
    context: &'static str,
    fields: &BTreeMap<String, WireValue>,
) -> Result<(), I18nVariantHistoryCodecError> {
    if let Some(extra) = fields.keys().next() {
        return Err(I18nVariantHistoryCodecError::UnknownField {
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
) -> Result<WireValue, I18nVariantHistoryCodecError> {
    fields
        .remove(name)
        .ok_or(I18nVariantHistoryCodecError::MissingField {
            format,
            context,
            field: name,
        })
}

fn expect_map(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<BTreeMap<String, WireValue>, I18nVariantHistoryCodecError> {
    match val {
        WireValue::Map(map) => Ok(map),
        other => Err(I18nVariantHistoryCodecError::InvalidValue {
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
) -> Result<Vec<WireValue>, I18nVariantHistoryCodecError> {
    match val {
        WireValue::List(list) => Ok(list),
        other => Err(I18nVariantHistoryCodecError::InvalidValue {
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
) -> Result<String, I18nVariantHistoryCodecError> {
    match val {
        WireValue::Str(text) => Ok(text),
        other => Err(I18nVariantHistoryCodecError::InvalidValue {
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
) -> Result<u32, I18nVariantHistoryCodecError> {
    match val {
        WireValue::UInt(num) => {
            u32::try_from(num).map_err(|_| I18nVariantHistoryCodecError::InvalidValue {
                format,
                field,
                value: num.to_string(),
            })
        }
        other => Err(I18nVariantHistoryCodecError::InvalidValue {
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
) -> Result<String, I18nVariantHistoryCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_str(format, name, val)
}

fn take_opt_str(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Option<String>, I18nVariantHistoryCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Null => Ok(None),
        WireValue::Str(text) => Ok(Some(text)),
        other => Err(I18nVariantHistoryCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

fn take_str_list(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Vec<String>, I18nVariantHistoryCodecError> {
    let items = expect_list(format, name, take_field(format, context, fields, name)?)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(expect_str(format, name, item)?);
    }
    Ok(out)
}

fn take_u32(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<u32, I18nVariantHistoryCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_u32(format, name, val)
}

fn take_u64(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<u64, I18nVariantHistoryCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::UInt(num) => Ok(num),
        other => Err(I18nVariantHistoryCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

fn take_opt_u64(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Option<u64>, I18nVariantHistoryCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Null => Ok(None),
        WireValue::UInt(num) => Ok(Some(num)),
        other => Err(I18nVariantHistoryCodecError::InvalidValue {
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
) -> Result<bool, I18nVariantHistoryCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Bool(flag) => Ok(flag),
        other => Err(I18nVariantHistoryCodecError::InvalidValue {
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
    ) -> Result<WireValue, I18nVariantHistoryCodecError> {
        self.skip_ws();
        let Some(ch) = self.peek() else {
            return Err(I18nVariantHistoryCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_I18N_HISTORY_JSON_UNEXPECTED_EOF",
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
            _ => Err(I18nVariantHistoryCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_I18N_HISTORY_JSON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: WireValue,
    ) -> Result<WireValue, I18nVariantHistoryCodecError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(I18nVariantHistoryCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_I18N_HISTORY_JSON_INVALID_LITERAL",
            })
        }
    }

    fn parse_uint(&mut self) -> Result<u64, I18nVariantHistoryCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            I18nVariantHistoryCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_I18N_HISTORY_JSON_INVALID_NUMBER",
            }
        })?;
        slice
            .parse::<u64>()
            .map_err(|_| I18nVariantHistoryCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_I18N_HISTORY_JSON_NUMBER_OVERFLOW",
            })
    }

    fn parse_string(&mut self) -> Result<String, I18nVariantHistoryCodecError> {
        if self.peek() != Some(b'"') {
            return Err(I18nVariantHistoryCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_I18N_HISTORY_JSON_EXPECTED_STRING",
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
                        return Err(I18nVariantHistoryCodecError::SyntaxError {
                            format: "json",
                            offset: self.pos,
                            code: "E_UI_I18N_HISTORY_JSON_UNTERMINATED_ESCAPE",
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
                                I18nVariantHistoryCodecError::SyntaxError {
                                    format: "json",
                                    offset: self.pos,
                                    code: "E_UI_I18N_HISTORY_JSON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(I18nVariantHistoryCodecError::SyntaxError {
                                format: "json",
                                offset: self.pos,
                                code: "E_UI_I18N_HISTORY_JSON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(I18nVariantHistoryCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_I18N_HISTORY_JSON_UNESCAPED_CONTROL",
                    });
                }
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        I18nVariantHistoryCodecError::SyntaxError {
                            format: "json",
                            offset: start,
                            code: "E_UI_I18N_HISTORY_JSON_INVALID_UTF8",
                        }
                    })?;
                    let ch =
                        rest.chars()
                            .next()
                            .ok_or(I18nVariantHistoryCodecError::SyntaxError {
                                format: "json",
                                offset: start,
                                code: "E_UI_I18N_HISTORY_JSON_INVALID_UTF8",
                            })?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(I18nVariantHistoryCodecError::SyntaxError {
            format: "json",
            offset: self.pos,
            code: "E_UI_I18N_HISTORY_JSON_UNTERMINATED_STRING",
        })
    }

    fn parse_hex4(&mut self) -> Result<u16, I18nVariantHistoryCodecError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(I18nVariantHistoryCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_I18N_HISTORY_JSON_SHORT_UNICODE",
            });
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| {
            I18nVariantHistoryCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_I18N_HISTORY_JSON_INVALID_UNICODE",
            }
        })?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| I18nVariantHistoryCodecError::SyntaxError {
            format: "json",
            offset: self.pos,
            code: "E_UI_I18N_HISTORY_JSON_INVALID_UNICODE",
        })
    }

    fn parse_array(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, I18nVariantHistoryCodecError> {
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
                    return Err(I18nVariantHistoryCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_I18N_HISTORY_JSON_EXPECTED_ARRAY_DELIM",
                    });
                }
            }
        }
    }

    fn parse_object(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, I18nVariantHistoryCodecError> {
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
                return Err(I18nVariantHistoryCodecError::SyntaxError {
                    format: "json",
                    offset: self.pos,
                    code: "E_UI_I18N_HISTORY_JSON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(I18nVariantHistoryCodecError::DuplicateField {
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
                    return Err(I18nVariantHistoryCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_I18N_HISTORY_JSON_EXPECTED_OBJECT_DELIM",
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
    ) -> Result<WireValue, I18nVariantHistoryCodecError> {
        self.skip_ws_and_comments();
        let Some(ch) = self.peek() else {
            return Err(I18nVariantHistoryCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_I18N_HISTORY_RON_UNEXPECTED_EOF",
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
                            return Err(I18nVariantHistoryCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_I18N_HISTORY_RON_EXPECTED_SOME_LPAREN",
                            });
                        }
                        self.pos += 1;
                        let inner = self.parse_value(context)?;
                        self.skip_ws_and_comments();
                        if self.peek() != Some(b')') {
                            return Err(I18nVariantHistoryCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_I18N_HISTORY_RON_EXPECTED_SOME_RPAREN",
                            });
                        }
                        self.pos += 1;
                        Ok(inner)
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct_body(context)
                        } else {
                            Err(I18nVariantHistoryCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_I18N_HISTORY_RON_UNEXPECTED_IDENT",
                            })
                        }
                    }
                }
            }
            _ => Err(I18nVariantHistoryCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_I18N_HISTORY_RON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, I18nVariantHistoryCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(I18nVariantHistoryCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_I18N_HISTORY_RON_EXPECTED_IDENT",
            });
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| I18nVariantHistoryCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_I18N_HISTORY_RON_INVALID_UTF8",
            })
    }

    fn parse_uint(&mut self) -> Result<u64, I18nVariantHistoryCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            I18nVariantHistoryCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_I18N_HISTORY_RON_INVALID_NUMBER",
            }
        })?;
        slice
            .parse::<u64>()
            .map_err(|_| I18nVariantHistoryCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_I18N_HISTORY_RON_NUMBER_OVERFLOW",
            })
    }

    fn parse_string(&mut self) -> Result<String, I18nVariantHistoryCodecError> {
        if self.peek() != Some(b'"') {
            return Err(I18nVariantHistoryCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_I18N_HISTORY_RON_EXPECTED_STRING",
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
                        return Err(I18nVariantHistoryCodecError::SyntaxError {
                            format: "ron",
                            offset: self.pos,
                            code: "E_UI_I18N_HISTORY_RON_UNTERMINATED_ESCAPE",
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
                                return Err(I18nVariantHistoryCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_I18N_HISTORY_RON_INVALID_UNICODE",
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
                                return Err(I18nVariantHistoryCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_I18N_HISTORY_RON_INVALID_UNICODE",
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                                .map_err(|_| I18nVariantHistoryCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_I18N_HISTORY_RON_INVALID_UNICODE",
                                })?;
                            self.pos += 1;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                I18nVariantHistoryCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_I18N_HISTORY_RON_INVALID_UNICODE",
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or(
                                I18nVariantHistoryCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_I18N_HISTORY_RON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(I18nVariantHistoryCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_I18N_HISTORY_RON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        I18nVariantHistoryCodecError::SyntaxError {
                            format: "ron",
                            offset: start,
                            code: "E_UI_I18N_HISTORY_RON_INVALID_UTF8",
                        }
                    })?;
                    let ch =
                        rest.chars()
                            .next()
                            .ok_or(I18nVariantHistoryCodecError::SyntaxError {
                                format: "ron",
                                offset: start,
                                code: "E_UI_I18N_HISTORY_RON_INVALID_UTF8",
                            })?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(I18nVariantHistoryCodecError::SyntaxError {
            format: "ron",
            offset: self.pos,
            code: "E_UI_I18N_HISTORY_RON_UNTERMINATED_STRING",
        })
    }

    fn parse_list(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, I18nVariantHistoryCodecError> {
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
                    return Err(I18nVariantHistoryCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_I18N_HISTORY_RON_EXPECTED_LIST_DELIM",
                    });
                }
            }
        }
    }

    fn parse_map(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, I18nVariantHistoryCodecError> {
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
                return Err(I18nVariantHistoryCodecError::SyntaxError {
                    format: "ron",
                    offset: self.pos,
                    code: "E_UI_I18N_HISTORY_RON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(I18nVariantHistoryCodecError::DuplicateField {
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
                    return Err(I18nVariantHistoryCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_I18N_HISTORY_RON_EXPECTED_MAP_DELIM",
                    });
                }
            }
        }
    }

    fn parse_struct_body(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, I18nVariantHistoryCodecError> {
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
                return Err(I18nVariantHistoryCodecError::SyntaxError {
                    format: "ron",
                    offset: self.pos,
                    code: "E_UI_I18N_HISTORY_RON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(field.clone(), value).is_some() {
                return Err(I18nVariantHistoryCodecError::DuplicateField {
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
                    return Err(I18nVariantHistoryCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_I18N_HISTORY_RON_EXPECTED_STRUCT_DELIM",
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

fn push_json_opt_u64(out: &mut String, value: Option<u64>) {
    match value {
        Some(num) => push_u64_into(out, num),
        None => out.push_str("null"),
    }
}

fn push_json_str_list(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, item);
    }
    out.push(']');
}

fn push_status_counts_json(out: &mut String, counts: &BTreeMap<VariantIntegrityStatus, u32>) {
    out.push('{');
    for (idx, (status, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, status.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

fn push_risk_counts_json(out: &mut String, counts: &BTreeMap<VariantRollbackRisk, u32>) {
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

fn push_ron_opt_u64(out: &mut String, value: Option<u64>) {
    match value {
        Some(num) => {
            out.push_str("Some(");
            push_u64_into(out, num);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn push_ron_str_list(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, item);
    }
    out.push(']');
}

fn push_status_counts_ron(out: &mut String, counts: &BTreeMap<VariantIntegrityStatus, u32>) {
    out.push('{');
    for (idx, (status, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, status.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

fn push_risk_counts_ron(out: &mut String, counts: &BTreeMap<VariantRollbackRisk, u32>) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshots() -> Vec<I18nVariantSnapshotInput> {
        vec![
            I18nVariantSnapshotInput::new("snap.v1", "1.0.0", 1, VariantIntegrityStatus::Verified)
                .with_recorded_tick(100)
                .with_manifest_checksum_hex("aaaa1111")
                .with_label("initial_release")
                .with_variant(VariantAssetEntryInput::new(
                    "vo/ch1/intro",
                    "en-US",
                    VariantAssetKind::AudioVoiceover,
                    "assets/vo/en-US/ch1_intro.ogg",
                    "1111",
                    12_000,
                ))
                .with_variant(VariantAssetEntryInput::new(
                    "vo/ch1/intro",
                    "zh-Hant",
                    VariantAssetKind::AudioVoiceover,
                    "assets/vo/zh-Hant/ch1_intro.ogg",
                    "2222",
                    13_000,
                )),
            I18nVariantSnapshotInput::new("snap.v2", "1.1.0", 2, VariantIntegrityStatus::Verified)
                .with_recorded_tick(200)
                .with_active(true)
                .with_manifest_checksum_hex("bbbb2222")
                .with_label("active_release")
                .with_variant(VariantAssetEntryInput::new(
                    "vo/ch1/intro",
                    "en-US",
                    VariantAssetKind::AudioVoiceover,
                    "assets/vo/en-US/ch1_intro_v2.ogg",
                    "3333",
                    12_500,
                ))
                .with_variant(VariantAssetEntryInput::new(
                    "vo/ch1/intro",
                    "zh-Hant",
                    VariantAssetKind::AudioVoiceover,
                    "assets/vo/zh-Hant/ch1_intro.ogg",
                    "2222",
                    13_000,
                )),
            I18nVariantSnapshotInput::new(
                "snap.v3_tampered",
                "1.2.0-rc1",
                3,
                VariantIntegrityStatus::Tampered,
            )
            .with_recorded_tick(300)
            .with_manifest_checksum_hex("deadbeef")
            .with_label("tampered_candidate")
            .with_quarantine_record(
                VariantQuarantineRecordInput::new(
                    "qr.tamper_01",
                    "E_I18N_MANIFEST_BLAKE3_MISMATCH",
                    "payload_digest_mismatch",
                    301,
                )
                .with_affected_locales(["ja-JP"]),
            ),
        ]
    }

    #[test]
    fn basic_projection_rollback_guard_and_roundtrip_work() {
        let mut vm =
            I18nVariantHistoryViewModel::from_snapshots(&sample_snapshots()).expect("build model");
        let selected = vm
            .dispatch(I18nVariantHistoryAction::SelectSnapshot {
                snapshot_id: "snap.v1".to_owned(),
            })
            .expect("select snap.v1");
        let diff = selected
            .view
            .version_diff
            .as_ref()
            .expect("diff against active baseline");
        assert_eq!(diff.modified_count, 1);

        let err = vm
            .dispatch(I18nVariantHistoryAction::ConfirmRollbackPrecheck {
                target_snapshot_id: "snap.v3_tampered".to_owned(),
            })
            .expect_err("tampered snapshot must be blocked");
        assert!(matches!(
            err,
            I18nVariantHistoryError::RollbackBlockedForUnsafeSnapshot { .. }
        ));

        let precheck = vm
            .dispatch(I18nVariantHistoryAction::ConfirmRollbackPrecheck {
                target_snapshot_id: "snap.v1".to_owned(),
            })
            .expect("safe rollback precheck");
        assert!(matches!(
            precheck.intent,
            I18nVariantHistoryIntent::SafeRollbackPrechecked { .. }
        ));

        let json = precheck.view.to_json();
        let ron = precheck.view.to_ron();
        assert_eq!(
            parse_i18n_variant_history_view_json_strict(&json).expect("json roundtrip"),
            precheck.view
        );
        assert_eq!(
            parse_i18n_variant_history_view_ron_strict(&ron).expect("ron roundtrip"),
            precheck.view
        );
    }
}

//! 确定性 UI 层叙事对话与任务追踪 HUD 视图模型及本地化键绑定审计。
//!
//! 面向 Spec #297（叙事对话与任务追踪 UI 投影）的非渲染视图状态层，提供纯整数、跨平台确定性的
//! 对话面板投影、任务追踪卡片投影、受控交互意图输出、本地化键绑定审计与规范化 RON/JSON 导出：
//! - 对话面板投影（[`DialoguePanelView`]）：绑定当前说话人键、正文键与确定性有序选项列表
//!   （[`DialogueChoiceView`]），携带可用/锁定状态、条件提示键、语言回退命中与缺失键降级标记；
//! - 任务追踪卡片投影（[`QuestTrackerCardView`]）：支持 `Inactive | Active | Completed | Failed | Abandoned`
//!   五态、目标条目进度 `current / target`（纯整数千分比）、置顶与优先级确定性排序及 [`NarrativeHudFilter`]；
//! - 受控交互意图输出（[`NarrativeHudAction`] / [`NarrativeHudIntent`]）：支持选择对话选项、切换追踪任务、
//!   展开/折叠目标、置顶任务、更新筛选器与按新语言重投影，严格拦截不可用选项与越界索引；
//! - 本地化键绑定审计（[`NarrativeLocAuditReport`]）：对视图内全部可见键执行确定性审计，统计缺键、
//!   语言回退键、疑似裸键泄露与非法键格式，并计算域隔离 BLAKE3 指纹；
//! - 规范化 RON / JSON 导出（含 `*_into(&mut String)` 缓冲复用版本）与严格往返解析校验
//!   （等价于 `#[serde(deny_unknown_fields)]`，拒绝未知字段、重复字段、缺失字段、版本不匹配与指纹篡改）。

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};
use unbound_i18n::Locale;

use crate::dialogue::DialogueView;
use crate::localization::{
    LocalizationStatus, LocalizationTable, LocalizedResolution, is_raw_key_leak,
};
use crate::quest::{QuestStatus, ResolvedQuestView, validate_identifier, validate_loc_key};

/// 叙事对话与任务追踪 HUD 视图快照的模式版本号。
pub const NARRATIVE_HUD_VIEW_SCHEMA_VERSION: u32 = 1;

/// [`NarrativeHudViewModel`] 内部状态哈希的 BLAKE3 域隔离前缀。
pub const NARRATIVE_HUD_STATE_DIGEST_DOMAIN: &str = "unbound-engine-ui.narrative-hud-state.v1";

/// [`NarrativeHudViewSnapshot`] 视图快照指纹的 BLAKE3 域隔离前缀。
pub const NARRATIVE_HUD_SNAPSHOT_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.narrative-hud-snapshot.v1";

/// [`NarrativeLocAuditReport`] 审计报告指纹的 BLAKE3 域隔离前缀。
pub const NARRATIVE_HUD_AUDIT_DIGEST_DOMAIN: &str = "unbound-engine-ui.narrative-hud-audit.v1";

/// 视图内本地化键解析状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeLocStatus {
    /// 目标语言精确命中。
    Exact,
    /// 回退至备用语言命中。
    FallbackLocale,
    /// 键在语言链中缺失，触发降级占位输出。
    MissingKey,
}

impl NarrativeLocStatus {
    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::FallbackLocale => "fallback_locale",
            Self::MissingKey => "missing_key",
        }
    }

    /// 严格从规范小写蛇形标识符解析本地化状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "exact" => Some(Self::Exact),
            "fallback_locale" => Some(Self::FallbackLocale),
            "missing_key" => Some(Self::MissingKey),
            _ => None,
        }
    }

    /// 返回稳定整数判别值用于确定性摘要。
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Exact => 1,
            Self::FallbackLocale => 2,
            Self::MissingKey => 3,
        }
    }
}

impl From<LocalizationStatus> for NarrativeLocStatus {
    fn from(value: LocalizationStatus) -> Self {
        match value {
            LocalizationStatus::Exact => Self::Exact,
            LocalizationStatus::FallbackLocale => Self::FallbackLocale,
            LocalizationStatus::MissingKey => Self::MissingKey,
        }
    }
}

/// 视图内单个可见文本槽位的本地化键绑定与解析投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeLocBinding {
    pub key: String,
    pub requested_locale: String,
    pub resolved_locale: Option<String>,
    pub status: NarrativeLocStatus,
    pub rendered_text: String,
    pub fallback_hit: bool,
    pub missing_degraded: bool,
    pub raw_key_leak_suspected: bool,
}

impl NarrativeLocBinding {
    /// 从已解析的 [`LocalizedResolution`] 构造绑定投影。
    #[must_use]
    pub fn from_resolution(resolution: &LocalizedResolution) -> Self {
        let status = NarrativeLocStatus::from(resolution.status);
        let fallback_hit = matches!(status, NarrativeLocStatus::FallbackLocale);
        let missing_degraded = matches!(status, NarrativeLocStatus::MissingKey);
        let raw_key_leak_suspected = is_raw_key_leak(&resolution.text);
        Self {
            key: resolution.key.clone(),
            requested_locale: resolution.requested_locale.tag().to_owned(),
            resolved_locale: resolution.resolved_locale.map(|loc| loc.tag().to_owned()),
            status,
            rendered_text: resolution.text.clone(),
            fallback_hit,
            missing_degraded,
            raw_key_leak_suspected,
        }
    }

    /// 通过 [`LocalizationTable`] 按指定语言解析 `key`。
    #[must_use]
    pub fn resolve(table: &LocalizationTable, locale: Locale, key: &str) -> Self {
        let resolution = table.lookup(locale, key);
        Self::from_resolution(&resolution)
    }

    /// 返回该绑定是否存在任何本地化告警（缺键、回退、疑似裸键泄露或非法键格式）。
    #[must_use]
    pub fn has_warning(&self) -> bool {
        self.fallback_hit
            || self.missing_degraded
            || self.raw_key_leak_suspected
            || validate_loc_key(&self.key).is_err()
    }
}

/// 任务追踪阶段状态枚举（与 [`QuestStatus`] 一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestStatus {
    Inactive,
    Active,
    Completed,
    Failed,
    Abandoned,
}

impl NarrativeQuestStatus {
    /// 按规范顺序排列的全部任务状态。
    pub const ALL: [Self; 5] = [
        Self::Inactive,
        Self::Active,
        Self::Completed,
        Self::Failed,
        Self::Abandoned,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Abandoned => "abandoned",
        }
    }

    /// 严格从规范小写蛇形标识符解析任务状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "inactive" => Some(Self::Inactive),
            "active" => Some(Self::Active),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "abandoned" => Some(Self::Abandoned),
            _ => None,
        }
    }

    /// 返回确定性排序权重（数值越小越靠前：`Active` 最优先）。
    #[must_use]
    pub const fn sort_rank(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::Inactive => 1,
            Self::Completed => 2,
            Self::Failed => 3,
            Self::Abandoned => 4,
        }
    }

    /// 返回对应的状态展示本地化键（`LocKey`）。
    #[must_use]
    pub const fn loc_key(self) -> &'static str {
        match self {
            Self::Inactive => "ui.narrative.quest.status.inactive",
            Self::Active => "ui.narrative.quest.status.active",
            Self::Completed => "ui.narrative.quest.status.completed",
            Self::Failed => "ui.narrative.quest.status.failed",
            Self::Abandoned => "ui.narrative.quest.status.abandoned",
        }
    }
}

impl From<QuestStatus> for NarrativeQuestStatus {
    fn from(value: QuestStatus) -> Self {
        match value {
            QuestStatus::Inactive => Self::Inactive,
            QuestStatus::Active => Self::Active,
            QuestStatus::Completed => Self::Completed,
            QuestStatus::Failed => Self::Failed,
            QuestStatus::Abandoned => Self::Abandoned,
        }
    }
}

impl From<NarrativeQuestStatus> for QuestStatus {
    fn from(value: NarrativeQuestStatus) -> Self {
        match value {
            NarrativeQuestStatus::Inactive => Self::Inactive,
            NarrativeQuestStatus::Active => Self::Active,
            NarrativeQuestStatus::Completed => Self::Completed,
            NarrativeQuestStatus::Failed => Self::Failed,
            NarrativeQuestStatus::Abandoned => Self::Abandoned,
        }
    }
}

/// 对话选项原始输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogueChoiceInput {
    pub option_index: u16,
    pub option_id: String,
    pub label_key: String,
    pub available: bool,
    pub lock_hint_key: Option<String>,
}

impl DialogueChoiceInput {
    /// 创建可用对话选项输入。
    #[must_use]
    pub fn available(
        option_index: u16,
        option_id: impl Into<String>,
        label_key: impl Into<String>,
    ) -> Self {
        Self {
            option_index,
            option_id: option_id.into(),
            label_key: label_key.into(),
            available: true,
            lock_hint_key: None,
        }
    }

    /// 创建锁定对话选项输入（附带条件提示键）。
    #[must_use]
    pub fn locked(
        option_index: u16,
        option_id: impl Into<String>,
        label_key: impl Into<String>,
        lock_hint_key: impl Into<String>,
    ) -> Self {
        Self {
            option_index,
            option_id: option_id.into(),
            label_key: label_key.into(),
            available: false,
            lock_hint_key: Some(lock_hint_key.into()),
        }
    }
}

/// 对话面板原始输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialoguePanelInput {
    pub dialogue_id: String,
    pub node_id: String,
    pub speaker_id: String,
    pub speaker_key: String,
    pub body_key: String,
    pub is_choice_node: bool,
    pub choices: Vec<DialogueChoiceInput>,
}

impl DialoguePanelInput {
    /// 构造纯台词节点对话面板输入。
    #[must_use]
    pub fn line(
        dialogue_id: impl Into<String>,
        node_id: impl Into<String>,
        speaker_id: impl Into<String>,
        speaker_key: impl Into<String>,
        body_key: impl Into<String>,
    ) -> Self {
        Self {
            dialogue_id: dialogue_id.into(),
            node_id: node_id.into(),
            speaker_id: speaker_id.into(),
            speaker_key: speaker_key.into(),
            body_key: body_key.into(),
            is_choice_node: false,
            choices: Vec::new(),
        }
    }

    /// 构造选项节点对话面板输入。
    #[must_use]
    pub fn choice(
        dialogue_id: impl Into<String>,
        node_id: impl Into<String>,
        speaker_id: impl Into<String>,
        speaker_key: impl Into<String>,
        prompt_key: impl Into<String>,
        choices: Vec<DialogueChoiceInput>,
    ) -> Self {
        Self {
            dialogue_id: dialogue_id.into(),
            node_id: node_id.into(),
            speaker_id: speaker_id.into(),
            speaker_key: speaker_key.into(),
            body_key: prompt_key.into(),
            is_choice_node: true,
            choices,
        }
    }

    /// 从运行时 [`DialogueView`] 提取键绑定输入，便于按任意语言重投影。
    #[must_use]
    pub fn from_dialogue_view(view: &DialogueView) -> Self {
        match view {
            DialogueView::Line {
                dialogue_id,
                node_id,
                speaker_id,
                speaker_name,
                text,
                ..
            } => Self::line(
                dialogue_id.clone(),
                node_id.clone(),
                speaker_id.clone(),
                speaker_name.key.clone(),
                text.key.clone(),
            ),
            DialogueView::Choice {
                dialogue_id,
                node_id,
                speaker_id,
                speaker_name,
                prompt,
                options,
            } => {
                let choices = options
                    .iter()
                    .map(|opt| DialogueChoiceInput {
                        option_index: opt.option_index,
                        option_id: opt.option_id.clone(),
                        label_key: opt.label.key.clone(),
                        available: opt.enabled,
                        lock_hint_key: opt.disabled_reason.as_ref().map(|r| r.key.clone()),
                    })
                    .collect();
                Self::choice(
                    dialogue_id.clone(),
                    node_id.clone(),
                    speaker_id.clone(),
                    speaker_name.key.clone(),
                    prompt.key.clone(),
                    choices,
                )
            }
        }
    }

    fn normalized(mut self) -> Result<Self, NarrativeHudActionError> {
        validate_id_field("dialogue_id", &self.dialogue_id)?;
        validate_id_field("node_id", &self.node_id)?;
        validate_id_field("speaker_id", &self.speaker_id)?;

        self.choices.sort_by(|a, b| {
            a.option_index
                .cmp(&b.option_index)
                .then_with(|| a.option_id.cmp(&b.option_id))
        });

        let mut seen_ids = BTreeSet::new();
        for choice in &self.choices {
            validate_id_field("option_id", &choice.option_id)?;
            if !seen_ids.insert(choice.option_id.clone()) {
                return Err(NarrativeHudActionError::DuplicateChoiceId {
                    dialogue_id: self.dialogue_id.clone(),
                    option_id: choice.option_id.clone(),
                });
            }
        }

        Ok(self)
    }
}

/// 投影后的对话选项视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogueChoiceView {
    pub option_index: u16,
    pub option_id: String,
    pub label: NarrativeLocBinding,
    pub available: bool,
    pub lock_hint: Option<NarrativeLocBinding>,
    pub fallback_hit: bool,
    pub missing_degraded: bool,
}

/// 投影后的对话面板视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialoguePanelView {
    pub dialogue_id: String,
    pub node_id: String,
    pub speaker_id: String,
    pub speaker: NarrativeLocBinding,
    pub body: NarrativeLocBinding,
    pub is_choice_node: bool,
    pub choices: Vec<DialogueChoiceView>,
    pub fallback_hit: bool,
    pub missing_degraded: bool,
    pub raw_key_leak_detected: bool,
}

/// 任务目标原始输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestObjectiveInput {
    pub objective_id: String,
    pub description_key: String,
    pub current: u32,
    pub target: u32,
    pub optional: bool,
}

impl QuestObjectiveInput {
    /// 创建任务目标输入。
    #[must_use]
    pub fn new(
        objective_id: impl Into<String>,
        description_key: impl Into<String>,
        current: u32,
        target: u32,
    ) -> Self {
        Self {
            objective_id: objective_id.into(),
            description_key: description_key.into(),
            current,
            target,
            optional: false,
        }
    }

    /// 标记目标是否为可选目标。
    #[must_use]
    pub const fn with_optional(mut self, optional: bool) -> Self {
        self.optional = optional;
        self
    }
}

/// 任务追踪卡片原始输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestTrackerInput {
    pub quest_id: String,
    pub title_key: String,
    pub stage_id: String,
    pub stage_title_key: Option<String>,
    pub status: NarrativeQuestStatus,
    pub priority: u16,
    pub pinned: bool,
    pub objectives: Vec<QuestObjectiveInput>,
}

impl QuestTrackerInput {
    /// 创建任务追踪输入。
    #[must_use]
    pub fn new(
        quest_id: impl Into<String>,
        title_key: impl Into<String>,
        stage_id: impl Into<String>,
        status: NarrativeQuestStatus,
    ) -> Self {
        Self {
            quest_id: quest_id.into(),
            title_key: title_key.into(),
            stage_id: stage_id.into(),
            stage_title_key: None,
            status,
            priority: 100,
            pinned: false,
            objectives: Vec::new(),
        }
    }

    /// 设置当前阶段标题键。
    #[must_use]
    pub fn with_stage_title_key(mut self, key: impl Into<String>) -> Self {
        self.stage_title_key = Some(key.into());
        self
    }

    /// 设置任务优先级（数值越大排序越靠前）。
    #[must_use]
    pub const fn with_priority(mut self, priority: u16) -> Self {
        self.priority = priority;
        self
    }

    /// 设置任务置顶状态。
    #[must_use]
    pub const fn with_pinned(mut self, pinned: bool) -> Self {
        self.pinned = pinned;
        self
    }

    /// 追加单个目标条目。
    #[must_use]
    pub fn with_objective(mut self, objective: QuestObjectiveInput) -> Self {
        self.objectives.push(objective);
        self
    }

    /// 从运行时 [`ResolvedQuestView`] 构建任务追踪输入。
    #[must_use]
    pub fn from_resolved_quest_view(view: &ResolvedQuestView, priority: u16, pinned: bool) -> Self {
        let objectives = view
            .objectives
            .iter()
            .map(|obj| QuestObjectiveInput {
                objective_id: obj.objective_id.clone(),
                description_key: obj.description.key.clone(),
                current: obj.current_count,
                target: obj.required_count,
                optional: obj.optional,
            })
            .collect();
        Self {
            quest_id: view.quest_id.clone(),
            title_key: view.title.key.clone(),
            stage_id: view.stage_id.clone(),
            stage_title_key: Some(view.stage_title.key.clone()),
            status: NarrativeQuestStatus::from(view.status),
            priority,
            pinned,
            objectives,
        }
    }

    fn normalized(mut self) -> Result<Self, NarrativeHudActionError> {
        validate_id_field("quest_id", &self.quest_id)?;
        validate_id_field("stage_id", &self.stage_id)?;

        self.objectives
            .sort_by(|a, b| a.objective_id.cmp(&b.objective_id));

        let mut seen_ids = BTreeSet::new();
        for obj in &self.objectives {
            validate_id_field("objective_id", &obj.objective_id)?;
            if !seen_ids.insert(obj.objective_id.clone()) {
                return Err(NarrativeHudActionError::DuplicateObjectiveId {
                    quest_id: self.quest_id.clone(),
                    objective_id: obj.objective_id.clone(),
                });
            }
        }

        Ok(self)
    }
}

/// 投影后的任务目标条目视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestObjectiveView {
    pub objective_id: String,
    pub description: NarrativeLocBinding,
    pub current: u32,
    pub target: u32,
    pub completed: bool,
    pub optional: bool,
    pub progress_permille: u16,
}

/// 投影后的任务追踪卡片视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestTrackerCardView {
    pub quest_id: String,
    pub title: NarrativeLocBinding,
    pub stage_id: String,
    pub stage_title: Option<NarrativeLocBinding>,
    pub status: NarrativeQuestStatus,
    pub status_label: NarrativeLocBinding,
    pub priority: u16,
    pub pinned: bool,
    pub tracked: bool,
    pub objectives_expanded: bool,
    pub objectives: Vec<QuestObjectiveView>,
    pub completed_required_objectives: u32,
    pub total_required_objectives: u32,
    pub progress_permille: u16,
    pub fallback_hit: bool,
    pub missing_degraded: bool,
}

/// 任务追踪 HUD 确定性过滤条件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeHudFilter {
    /// 允许显示的任务状态集合；为空表示显示全部状态。
    pub statuses: BTreeSet<NarrativeQuestStatus>,
    /// 仅显示置顶任务。
    pub pinned_only: bool,
    /// 仅显示当前追踪任务。
    pub tracked_only: bool,
    /// 关键字过滤（按 `quest_id`、`stage_id`、标题键或标题渲染文本不区分大小写子串匹配）。
    pub keyword: String,
    /// 是否在卡片中保留已完成的目标条目。
    pub include_completed_objectives: bool,
}

impl Default for NarrativeHudFilter {
    fn default() -> Self {
        Self {
            statuses: BTreeSet::new(),
            pinned_only: false,
            tracked_only: false,
            keyword: String::new(),
            include_completed_objectives: true,
        }
    }
}

impl NarrativeHudFilter {
    /// 仅显示进行中任务。
    #[must_use]
    pub fn active_only() -> Self {
        let mut statuses = BTreeSet::new();
        statuses.insert(NarrativeQuestStatus::Active);
        Self {
            statuses,
            ..Self::default()
        }
    }

    /// 附加允许的状态过滤。
    #[must_use]
    pub fn with_status(mut self, status: NarrativeQuestStatus) -> Self {
        self.statuses.insert(status);
        self
    }

    /// 设置仅显示置顶任务。
    #[must_use]
    pub const fn with_pinned_only(mut self, pinned_only: bool) -> Self {
        self.pinned_only = pinned_only;
        self
    }

    /// 设置仅显示追踪任务。
    #[must_use]
    pub const fn with_tracked_only(mut self, tracked_only: bool) -> Self {
        self.tracked_only = tracked_only;
        self
    }

    /// 设置关键字过滤。
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.keyword = keyword.into();
        self
    }

    /// 设置是否包含已完成目标。
    #[must_use]
    pub const fn with_include_completed_objectives(mut self, include: bool) -> Self {
        self.include_completed_objectives = include;
        self
    }
}

/// 本地化键绑定审计告警类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeLocAuditKind {
    /// 键在语言链中缺失，触发降级占位符。
    MissingKey,
    /// 目标语言缺失，命中备用语言回退。
    FallbackLocale,
    /// 渲染后的可见文本疑似发生裸键泄露。
    RawKeyLeak,
    /// 键本身不符合 `LocKey` 规范格式。
    InvalidKeyFormat,
}

impl NarrativeLocAuditKind {
    /// 返回规范小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingKey => "missing_key",
            Self::FallbackLocale => "fallback_locale",
            Self::RawKeyLeak => "raw_key_leak",
            Self::InvalidKeyFormat => "invalid_key_format",
        }
    }

    /// 严格从规范小写蛇形标识符解析审计告警类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "missing_key" => Some(Self::MissingKey),
            "fallback_locale" => Some(Self::FallbackLocale),
            "raw_key_leak" => Some(Self::RawKeyLeak),
            "invalid_key_format" => Some(Self::InvalidKeyFormat),
            _ => None,
        }
    }

    /// 返回机器可读诊断码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingKey => "E_UI_NARRATIVE_LOC_MISSING_KEY",
            Self::FallbackLocale => "W_UI_NARRATIVE_LOC_FALLBACK",
            Self::RawKeyLeak => "E_UI_NARRATIVE_LOC_RAW_KEY_LEAK",
            Self::InvalidKeyFormat => "E_UI_NARRATIVE_LOC_INVALID_KEY",
        }
    }
}

/// 单条本地化键绑定审计告警。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeLocAuditFinding {
    pub slot_path: String,
    pub key: String,
    pub kind: NarrativeLocAuditKind,
    pub code: String,
    pub requested_locale: String,
    pub resolved_locale: Option<String>,
}

/// 叙事 HUD 视图内所有可见本地化键的确定性审计报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeLocAuditReport {
    pub requested_locale: String,
    pub total_bindings_audited: u32,
    pub exact_count: u32,
    pub fallback_count: u32,
    pub missing_key_count: u32,
    pub raw_key_leak_count: u32,
    pub invalid_key_count: u32,
    pub findings: Vec<NarrativeLocAuditFinding>,
    pub digest_blake3: [u8; 32],
}

impl NarrativeLocAuditReport {
    /// 返回十六进制 BLAKE3 指纹。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        hash_to_hex(&self.digest_blake3)
    }

    /// 返回是否存在任何缺键、裸键泄露或非法键格式问题。
    #[must_use]
    pub const fn has_errors(&self) -> bool {
        self.missing_key_count > 0 || self.raw_key_leak_count > 0 || self.invalid_key_count > 0
    }

    /// 返回是否完全干净（无任何告警，包括语言回退）。
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// 重新计算审计报告的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn recompute_digest(&self) -> [u8; 32] {
        compute_loc_audit_digest(self)
    }

    /// 校验审计报告内嵌 BLAKE3 指纹是否一致。
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.digest_blake3 == self.recompute_digest()
    }
}

/// 受控交互操作枚举。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeHudAction {
    /// 选择对话选项（拒绝不可用选项或越界索引）。
    SelectDialogueChoice { choice_index: u16 },
    /// 切换当前追踪的任务（`None` 表示取消追踪）。
    SetTrackedQuest { quest_id: Option<String> },
    /// 切换指定任务的目标列表展开/折叠状态。
    ToggleQuestObjectivesExpanded { quest_id: String },
    /// 显式设定指定任务的目标列表展开/折叠状态。
    SetQuestObjectivesExpanded { quest_id: String, expanded: bool },
    /// 显式设定指定任务的置顶状态。
    SetQuestPinned { quest_id: String, pinned: bool },
    /// 更新任务追踪过滤条件。
    SetFilter(NarrativeHudFilter),
    /// 切换视图语言并按新语言重投影。
    ReprojectLocale { locale: Locale },
}

/// 受控交互执行后输出的显式意图（供外层叙事运行时消费）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeHudIntent {
    /// 已校验通过的对话选项提交意图。
    CommitDialogueChoice {
        dialogue_id: String,
        node_id: String,
        choice_index: u16,
        option_id: String,
    },
    /// 当前追踪任务已变更。
    TrackedQuestChanged {
        previous_quest_id: Option<String>,
        current_quest_id: Option<String>,
    },
    /// 指定任务目标列表展开/折叠状态已变更。
    QuestObjectivesToggled { quest_id: String, expanded: bool },
    /// 指定任务置顶状态已变更。
    QuestPinnedChanged { quest_id: String, pinned: bool },
    /// 任务追踪过滤条件已更新。
    FilterUpdated,
    /// 视图已按新语言重投影。
    LocaleReprojected {
        previous_locale: String,
        current_locale: String,
    },
}

/// 交互操作执行结果（包含显式意图与最新快照）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeHudActionOutcome {
    pub intent: NarrativeHudIntent,
    pub snapshot: NarrativeHudViewSnapshot,
}

/// 叙事 HUD 视图模型构建与交互错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeHudActionError {
    NoActiveDialogue,
    DialogueNotAtChoiceNode {
        dialogue_id: String,
        node_id: String,
    },
    ChoiceIndexOutOfBounds {
        index: u16,
        available: usize,
    },
    ChoiceUnavailable {
        option_index: u16,
        option_id: String,
        lock_hint_key: Option<String>,
    },
    QuestNotFound {
        quest_id: String,
    },
    InvalidIdentifier {
        kind: &'static str,
        value: String,
    },
    DuplicateQuestId {
        quest_id: String,
    },
    DuplicateObjectiveId {
        quest_id: String,
        objective_id: String,
    },
    DuplicateChoiceId {
        dialogue_id: String,
        option_id: String,
    },
}

impl NarrativeHudActionError {
    /// 返回稳定机器可读诊断码。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NoActiveDialogue => "E_UI_NARRATIVE_NO_ACTIVE_DIALOGUE",
            Self::DialogueNotAtChoiceNode { .. } => "E_UI_NARRATIVE_NOT_CHOICE_NODE",
            Self::ChoiceIndexOutOfBounds { .. } => "E_UI_NARRATIVE_CHOICE_OUT_OF_BOUNDS",
            Self::ChoiceUnavailable { .. } => "E_UI_NARRATIVE_CHOICE_UNAVAILABLE",
            Self::QuestNotFound { .. } => "E_UI_NARRATIVE_QUEST_NOT_FOUND",
            Self::InvalidIdentifier { .. } => "E_UI_NARRATIVE_INVALID_IDENTIFIER",
            Self::DuplicateQuestId { .. } => "E_UI_NARRATIVE_DUPLICATE_QUEST_ID",
            Self::DuplicateObjectiveId { .. } => "E_UI_NARRATIVE_DUPLICATE_OBJECTIVE_ID",
            Self::DuplicateChoiceId { .. } => "E_UI_NARRATIVE_DUPLICATE_CHOICE_ID",
        }
    }
}

impl fmt::Display for NarrativeHudActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoActiveDialogue => write!(f, "no active dialogue panel"),
            Self::DialogueNotAtChoiceNode {
                dialogue_id,
                node_id,
            } => write!(
                f,
                "dialogue '{dialogue_id}' node '{node_id}' is not a choice node"
            ),
            Self::ChoiceIndexOutOfBounds { index, available } => {
                write!(
                    f,
                    "dialogue choice index {index} out of bounds for {available} options"
                )
            }
            Self::ChoiceUnavailable {
                option_index,
                option_id,
                ..
            } => write!(
                f,
                "dialogue choice '{option_id}' at index {option_index} is locked/unavailable"
            ),
            Self::QuestNotFound { quest_id } => write!(f, "quest '{quest_id}' not found in HUD"),
            Self::InvalidIdentifier { kind, value } => {
                write!(f, "invalid {kind} identifier: '{value}'")
            }
            Self::DuplicateQuestId { quest_id } => write!(f, "duplicate quest_id '{quest_id}'"),
            Self::DuplicateObjectiveId {
                quest_id,
                objective_id,
            } => write!(
                f,
                "duplicate objective_id '{objective_id}' in quest '{quest_id}'"
            ),
            Self::DuplicateChoiceId {
                dialogue_id,
                option_id,
            } => write!(
                f,
                "duplicate option_id '{option_id}' in dialogue '{dialogue_id}'"
            ),
        }
    }
}

impl Error for NarrativeHudActionError {}

/// 严格 JSON/RON 编解码与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeHudCodecError {
    SyntaxError {
        format: &'static str,
        offset: usize,
        code: &'static str,
    },
    UnexpectedType {
        format: &'static str,
        field: String,
        expected: &'static str,
    },
    UnknownField {
        format: &'static str,
        object: &'static str,
        field: String,
    },
    DuplicateField {
        format: &'static str,
        object: &'static str,
        field: String,
    },
    MissingField {
        format: &'static str,
        object: &'static str,
        field: &'static str,
    },
    UnsupportedSchemaVersion {
        format: &'static str,
        found: u32,
        expected: u32,
    },
    InvalidEnumValue {
        format: &'static str,
        field: String,
        value: String,
    },
    InvalidIntegerRange {
        format: &'static str,
        field: String,
        value: u64,
    },
    InvalidDigestHex {
        format: &'static str,
        field: &'static str,
        value: String,
    },
    DigestMismatch {
        format: &'static str,
        field: &'static str,
        expected_hex: String,
        found_hex: String,
    },
}

impl fmt::Display for NarrativeHudCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SyntaxError {
                format,
                offset,
                code,
            } => write!(f, "{format} syntax error ({code}) at byte offset {offset}"),
            Self::UnexpectedType {
                format,
                field,
                expected,
            } => write!(f, "{format} field '{field}' expected {expected}"),
            Self::UnknownField {
                format,
                object,
                field,
            } => write!(f, "{format} unknown field '{field}' in {object}"),
            Self::DuplicateField {
                format,
                object,
                field,
            } => write!(f, "{format} duplicate field '{field}' in {object}"),
            Self::MissingField {
                format,
                object,
                field,
            } => write!(f, "{format} missing required field '{field}' in {object}"),
            Self::UnsupportedSchemaVersion {
                format,
                found,
                expected,
            } => write!(
                f,
                "{format} unsupported schema_version {found} (expected {expected})"
            ),
            Self::InvalidEnumValue {
                format,
                field,
                value,
            } => write!(f, "{format} invalid enum value '{value}' for '{field}'"),
            Self::InvalidIntegerRange {
                format,
                field,
                value,
            } => write!(f, "{format} integer {value} out of range for '{field}'"),
            Self::InvalidDigestHex {
                format,
                field,
                value,
            } => write!(f, "{format} invalid hex digest for '{field}': '{value}'"),
            Self::DigestMismatch {
                format,
                field,
                expected_hex,
                found_hex,
            } => write!(
                f,
                "{format} digest mismatch for '{field}': expected {expected_hex}, found {found_hex}"
            ),
        }
    }
}

impl Error for NarrativeHudCodecError {}

/// 叙事对话与任务追踪 HUD 视图快照（确定性可导出与往返校验）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeHudViewSnapshot {
    pub schema_version: u32,
    pub view_revision: u64,
    pub active_locale: String,
    pub tracked_quest_id: Option<String>,
    pub filter: NarrativeHudFilter,
    pub dialogue: Option<DialoguePanelView>,
    pub quests: Vec<QuestTrackerCardView>,
    pub total_quests: u32,
    pub visible_quests: u32,
    pub loc_audit: NarrativeLocAuditReport,
    pub digest_blake3: [u8; 32],
}

impl NarrativeHudViewSnapshot {
    /// 返回快照的十六进制 BLAKE3 指纹。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        hash_to_hex(&self.digest_blake3)
    }

    /// 重新计算快照的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn recompute_digest(&self) -> [u8; 32] {
        compute_snapshot_digest(self)
    }

    /// 校验快照指纹及内嵌本地化审计指纹是否均一致。
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.loc_audit.verify_digest() && self.digest_blake3 == self.recompute_digest()
    }
}

/// 叙事对话与任务追踪 HUD 视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeHudViewModel {
    locale: Locale,
    dialogue: Option<DialoguePanelInput>,
    quests: BTreeMap<String, QuestTrackerInput>,
    tracked_quest_id: Option<String>,
    expanded_quests: BTreeSet<String>,
    filter: NarrativeHudFilter,
    view_revision: u64,
}

impl NarrativeHudViewModel {
    /// 创建空的叙事 HUD 视图模型。
    #[must_use]
    pub fn new(locale: Locale) -> Self {
        Self {
            locale,
            dialogue: None,
            quests: BTreeMap::new(),
            tracked_quest_id: None,
            expanded_quests: BTreeSet::new(),
            filter: NarrativeHudFilter::default(),
            view_revision: 0,
        }
    }

    /// 从对话面板输入与任务列表构建规范化的视图模型（跨输入顺序确定性）。
    pub fn from_inputs(
        locale: Locale,
        dialogue: Option<DialoguePanelInput>,
        quests: &[QuestTrackerInput],
    ) -> Result<Self, NarrativeHudActionError> {
        let mut model = Self::new(locale);
        if let Some(panel) = dialogue {
            model.dialogue = Some(panel.normalized()?);
        }
        for quest in quests {
            let normalized = quest.clone().normalized()?;
            let id = normalized.quest_id.clone();
            if model.quests.contains_key(&id) {
                return Err(NarrativeHudActionError::DuplicateQuestId { quest_id: id });
            }
            if matches!(normalized.status, NarrativeQuestStatus::Active) {
                model.expanded_quests.insert(id.clone());
            }
            model.quests.insert(id, normalized);
        }
        model.tracked_quest_id = model.default_tracked_quest_id();
        Ok(model)
    }

    /// 返回当前活动语言。
    #[must_use]
    pub const fn locale(&self) -> Locale {
        self.locale
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回当前任务总数。
    #[must_use]
    pub fn quest_count(&self) -> usize {
        self.quests.len()
    }

    /// 返回当前追踪任务 ID。
    #[must_use]
    pub fn tracked_quest_id(&self) -> Option<&str> {
        self.tracked_quest_id.as_deref()
    }

    /// 返回当前任务过滤条件。
    #[must_use]
    pub const fn filter(&self) -> &NarrativeHudFilter {
        &self.filter
    }

    /// 设置或清空当前对话面板输入。
    pub fn set_dialogue(
        &mut self,
        dialogue: Option<DialoguePanelInput>,
    ) -> Result<(), NarrativeHudActionError> {
        self.dialogue = match dialogue {
            Some(panel) => Some(panel.normalized()?),
            None => None,
        };
        self.view_revision = self.view_revision.saturating_add(1);
        Ok(())
    }

    /// 插入或更新任务追踪条目。
    pub fn upsert_quest(
        &mut self,
        quest: QuestTrackerInput,
    ) -> Result<(), NarrativeHudActionError> {
        let normalized = quest.normalized()?;
        let id = normalized.quest_id.clone();
        let is_new = !self.quests.contains_key(&id);
        if is_new && matches!(normalized.status, NarrativeQuestStatus::Active) {
            self.expanded_quests.insert(id.clone());
        }
        self.quests.insert(id, normalized);
        if self.tracked_quest_id.is_none() {
            self.tracked_quest_id = self.default_tracked_quest_id();
        }
        self.view_revision = self.view_revision.saturating_add(1);
        Ok(())
    }

    /// 移除指定任务；若该任务处于追踪状态，自动回退至默认追踪任务。
    pub fn remove_quest(&mut self, quest_id: &str) -> bool {
        let removed = self.quests.remove(quest_id).is_some();
        if removed {
            self.expanded_quests.remove(quest_id);
            if self.tracked_quest_id.as_deref() == Some(quest_id) {
                self.tracked_quest_id = self.default_tracked_quest_id();
            }
            self.view_revision = self.view_revision.saturating_add(1);
        }
        removed
    }

    /// 执行受控交互操作，返回显式意图与最新投影快照。
    pub fn apply_action(
        &mut self,
        action: NarrativeHudAction,
        table: &LocalizationTable,
    ) -> Result<NarrativeHudActionOutcome, NarrativeHudActionError> {
        let intent = match action {
            NarrativeHudAction::SelectDialogueChoice { choice_index } => {
                let Some(panel) = &self.dialogue else {
                    return Err(NarrativeHudActionError::NoActiveDialogue);
                };
                if !panel.is_choice_node {
                    return Err(NarrativeHudActionError::DialogueNotAtChoiceNode {
                        dialogue_id: panel.dialogue_id.clone(),
                        node_id: panel.node_id.clone(),
                    });
                }
                let idx = usize::from(choice_index);
                let Some(choice) = panel.choices.get(idx) else {
                    return Err(NarrativeHudActionError::ChoiceIndexOutOfBounds {
                        index: choice_index,
                        available: panel.choices.len(),
                    });
                };
                if !choice.available {
                    return Err(NarrativeHudActionError::ChoiceUnavailable {
                        option_index: choice.option_index,
                        option_id: choice.option_id.clone(),
                        lock_hint_key: choice.lock_hint_key.clone(),
                    });
                }
                NarrativeHudIntent::CommitDialogueChoice {
                    dialogue_id: panel.dialogue_id.clone(),
                    node_id: panel.node_id.clone(),
                    choice_index,
                    option_id: choice.option_id.clone(),
                }
            }
            NarrativeHudAction::SetTrackedQuest { quest_id } => {
                if let Some(ref target) = quest_id
                    && !self.quests.contains_key(target)
                {
                    return Err(NarrativeHudActionError::QuestNotFound {
                        quest_id: target.clone(),
                    });
                }
                let previous_quest_id = self.tracked_quest_id.clone();
                self.tracked_quest_id = quest_id.clone();
                self.view_revision = self.view_revision.saturating_add(1);
                NarrativeHudIntent::TrackedQuestChanged {
                    previous_quest_id,
                    current_quest_id: quest_id,
                }
            }
            NarrativeHudAction::ToggleQuestObjectivesExpanded { quest_id } => {
                if !self.quests.contains_key(&quest_id) {
                    return Err(NarrativeHudActionError::QuestNotFound { quest_id });
                }
                let expanded = if self.expanded_quests.contains(&quest_id) {
                    self.expanded_quests.remove(&quest_id);
                    false
                } else {
                    self.expanded_quests.insert(quest_id.clone());
                    true
                };
                self.view_revision = self.view_revision.saturating_add(1);
                NarrativeHudIntent::QuestObjectivesToggled { quest_id, expanded }
            }
            NarrativeHudAction::SetQuestObjectivesExpanded { quest_id, expanded } => {
                if !self.quests.contains_key(&quest_id) {
                    return Err(NarrativeHudActionError::QuestNotFound { quest_id });
                }
                if expanded {
                    self.expanded_quests.insert(quest_id.clone());
                } else {
                    self.expanded_quests.remove(&quest_id);
                }
                self.view_revision = self.view_revision.saturating_add(1);
                NarrativeHudIntent::QuestObjectivesToggled { quest_id, expanded }
            }
            NarrativeHudAction::SetQuestPinned { quest_id, pinned } => {
                let Some(entry) = self.quests.get_mut(&quest_id) else {
                    return Err(NarrativeHudActionError::QuestNotFound { quest_id });
                };
                entry.pinned = pinned;
                self.view_revision = self.view_revision.saturating_add(1);
                NarrativeHudIntent::QuestPinnedChanged { quest_id, pinned }
            }
            NarrativeHudAction::SetFilter(filter) => {
                self.filter = filter;
                self.view_revision = self.view_revision.saturating_add(1);
                NarrativeHudIntent::FilterUpdated
            }
            NarrativeHudAction::ReprojectLocale { locale } => {
                let previous_locale = self.locale.tag().to_owned();
                self.locale = locale;
                self.view_revision = self.view_revision.saturating_add(1);
                NarrativeHudIntent::LocaleReprojected {
                    previous_locale,
                    current_locale: locale.tag().to_owned(),
                }
            }
        };

        let snapshot = self.snapshot(table);
        Ok(NarrativeHudActionOutcome { intent, snapshot })
    }

    /// 切换语言并立即重投影视图快照。
    pub fn reproject_locale(
        &mut self,
        locale: Locale,
        table: &LocalizationTable,
    ) -> NarrativeHudViewSnapshot {
        self.locale = locale;
        self.view_revision = self.view_revision.saturating_add(1);
        self.snapshot(table)
    }

    /// 生成当前视图模型的确定性投影快照（含本地化键绑定审计与 BLAKE3 指纹）。
    #[must_use]
    pub fn snapshot(&self, table: &LocalizationTable) -> NarrativeHudViewSnapshot {
        let dialogue = self
            .dialogue
            .as_ref()
            .map(|panel| project_dialogue_panel(panel, self.locale, table));

        let keyword_lower = self.filter.keyword.trim().to_ascii_lowercase();
        let mut quest_cards = Vec::new();
        for quest in self.quests.values() {
            if !self.filter.statuses.is_empty() && !self.filter.statuses.contains(&quest.status) {
                continue;
            }
            if self.filter.pinned_only && !quest.pinned {
                continue;
            }
            let tracked = self.tracked_quest_id.as_deref() == Some(quest.quest_id.as_str());
            if self.filter.tracked_only && !tracked {
                continue;
            }

            let card = project_quest_card(
                quest,
                tracked,
                self.expanded_quests.contains(&quest.quest_id),
                self.filter.include_completed_objectives,
                self.locale,
                table,
            );

            if !keyword_lower.is_empty() && !quest_card_matches_keyword(&card, &keyword_lower) {
                continue;
            }
            quest_cards.push(card);
        }

        // 确定性排序：置顶优先 -> 优先级降序 -> 追踪优先 -> 状态排序 -> quest_id 字典序升序
        quest_cards.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| b.tracked.cmp(&a.tracked))
                .then_with(|| a.status.sort_rank().cmp(&b.status.sort_rank()))
                .then_with(|| a.quest_id.cmp(&b.quest_id))
        });

        let loc_audit = audit_projected_bindings(self.locale, dialogue.as_ref(), &quest_cards);
        let total_quests = u32::try_from(self.quests.len()).unwrap_or(u32::MAX);
        let visible_quests = u32::try_from(quest_cards.len()).unwrap_or(u32::MAX);

        let mut snapshot = NarrativeHudViewSnapshot {
            schema_version: NARRATIVE_HUD_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            active_locale: self.locale.tag().to_owned(),
            tracked_quest_id: self.tracked_quest_id.clone(),
            filter: self.filter.clone(),
            dialogue,
            quests: quest_cards,
            total_quests,
            visible_quests,
            loc_audit,
            digest_blake3: [0u8; 32],
        };
        snapshot.digest_blake3 = compute_snapshot_digest(&snapshot);
        snapshot
    }

    /// 计算内部状态的确定性域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        hash_str(&mut h, NARRATIVE_HUD_STATE_DIGEST_DOMAIN);
        h.write_u32(NARRATIVE_HUD_VIEW_SCHEMA_VERSION);
        h.write_u64(self.view_revision);
        hash_str(&mut h, self.locale.tag());
        hash_opt_str(&mut h, self.tracked_quest_id.as_deref());
        hash_filter(&mut h, &self.filter);

        h.write_u32(u32::try_from(self.expanded_quests.len()).unwrap_or(u32::MAX));
        for id in &self.expanded_quests {
            hash_str(&mut h, id);
        }

        match &self.dialogue {
            Some(panel) => {
                h.write_bytes(&[1]);
                hash_str(&mut h, &panel.dialogue_id);
                hash_str(&mut h, &panel.node_id);
                hash_str(&mut h, &panel.speaker_id);
                hash_str(&mut h, &panel.speaker_key);
                hash_str(&mut h, &panel.body_key);
                h.write_bytes(&[u8::from(panel.is_choice_node)]);
                h.write_u32(u32::try_from(panel.choices.len()).unwrap_or(u32::MAX));
                for ch in &panel.choices {
                    h.write_bytes(&ch.option_index.to_le_bytes());
                    hash_str(&mut h, &ch.option_id);
                    hash_str(&mut h, &ch.label_key);
                    h.write_bytes(&[u8::from(ch.available)]);
                    hash_opt_str(&mut h, ch.lock_hint_key.as_deref());
                }
            }
            None => h.write_bytes(&[0]),
        }

        h.write_u32(u32::try_from(self.quests.len()).unwrap_or(u32::MAX));
        for quest in self.quests.values() {
            hash_str(&mut h, &quest.quest_id);
            hash_str(&mut h, &quest.title_key);
            hash_str(&mut h, &quest.stage_id);
            hash_opt_str(&mut h, quest.stage_title_key.as_deref());
            h.write_bytes(&[quest.status.sort_rank()]);
            h.write_bytes(&quest.priority.to_le_bytes());
            h.write_bytes(&[u8::from(quest.pinned)]);
            h.write_u32(u32::try_from(quest.objectives.len()).unwrap_or(u32::MAX));
            for obj in &quest.objectives {
                hash_str(&mut h, &obj.objective_id);
                hash_str(&mut h, &obj.description_key);
                h.write_u32(obj.current);
                h.write_u32(obj.target);
                h.write_bytes(&[u8::from(obj.optional)]);
            }
        }

        h.finalize()
    }

    /// 返回内部状态的十六进制 BLAKE3 指纹。
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest())
    }

    fn default_tracked_quest_id(&self) -> Option<String> {
        self.quests
            .values()
            .filter(|q| matches!(q.status, NarrativeQuestStatus::Active))
            .min_by(|a, b| {
                b.pinned
                    .cmp(&a.pinned)
                    .then_with(|| b.priority.cmp(&a.priority))
                    .then_with(|| a.quest_id.cmp(&b.quest_id))
            })
            .map(|q| q.quest_id.clone())
    }
}

fn validate_id_field(kind: &'static str, value: &str) -> Result<(), NarrativeHudActionError> {
    validate_identifier(kind, value).map_err(|_| NarrativeHudActionError::InvalidIdentifier {
        kind,
        value: value.to_owned(),
    })
}

fn compute_progress_permille(current: u32, target: u32) -> u16 {
    if target == 0 {
        return 1_000;
    }
    let clamped = current.min(target);
    let permille = u64::from(clamped) * 1_000 / u64::from(target);
    u16::try_from(permille.min(1_000)).unwrap_or(1_000)
}

fn project_dialogue_panel(
    panel: &DialoguePanelInput,
    locale: Locale,
    table: &LocalizationTable,
) -> DialoguePanelView {
    let speaker = NarrativeLocBinding::resolve(table, locale, &panel.speaker_key);
    let body = NarrativeLocBinding::resolve(table, locale, &panel.body_key);

    let mut fallback_hit = speaker.fallback_hit || body.fallback_hit;
    let mut missing_degraded = speaker.missing_degraded || body.missing_degraded;
    let mut raw_key_leak_detected = speaker.raw_key_leak_suspected || body.raw_key_leak_suspected;

    let mut choices = Vec::with_capacity(panel.choices.len());
    for choice in &panel.choices {
        let label = NarrativeLocBinding::resolve(table, locale, &choice.label_key);
        let lock_hint = choice
            .lock_hint_key
            .as_deref()
            .map(|key| NarrativeLocBinding::resolve(table, locale, key));

        let ch_fallback =
            label.fallback_hit || lock_hint.as_ref().is_some_and(|hint| hint.fallback_hit);
        let ch_missing =
            label.missing_degraded || lock_hint.as_ref().is_some_and(|hint| hint.missing_degraded);
        let ch_raw_leak = label.raw_key_leak_suspected
            || lock_hint
                .as_ref()
                .is_some_and(|hint| hint.raw_key_leak_suspected);

        fallback_hit |= ch_fallback;
        missing_degraded |= ch_missing;
        raw_key_leak_detected |= ch_raw_leak;

        choices.push(DialogueChoiceView {
            option_index: choice.option_index,
            option_id: choice.option_id.clone(),
            label,
            available: choice.available,
            lock_hint,
            fallback_hit: ch_fallback,
            missing_degraded: ch_missing,
        });
    }

    DialoguePanelView {
        dialogue_id: panel.dialogue_id.clone(),
        node_id: panel.node_id.clone(),
        speaker_id: panel.speaker_id.clone(),
        speaker,
        body,
        is_choice_node: panel.is_choice_node,
        choices,
        fallback_hit,
        missing_degraded,
        raw_key_leak_detected,
    }
}

fn project_quest_card(
    quest: &QuestTrackerInput,
    tracked: bool,
    objectives_expanded: bool,
    include_completed_objectives: bool,
    locale: Locale,
    table: &LocalizationTable,
) -> QuestTrackerCardView {
    let title = NarrativeLocBinding::resolve(table, locale, &quest.title_key);
    let stage_title = quest
        .stage_title_key
        .as_deref()
        .map(|key| NarrativeLocBinding::resolve(table, locale, key));
    let status_label = NarrativeLocBinding::resolve(table, locale, quest.status.loc_key());

    let mut fallback_hit = title.fallback_hit
        || status_label.fallback_hit
        || stage_title.as_ref().is_some_and(|st| st.fallback_hit);
    let mut missing_degraded = title.missing_degraded
        || status_label.missing_degraded
        || stage_title.as_ref().is_some_and(|st| st.missing_degraded);

    let mut total_required_objectives: u32 = 0;
    let mut completed_required_objectives: u32 = 0;
    let mut required_permille_sum: u64 = 0;
    let mut objectives = Vec::new();

    for obj in &quest.objectives {
        let completed = obj.target == 0 || obj.current >= obj.target;
        let obj_permille = compute_progress_permille(obj.current, obj.target);
        if !obj.optional {
            total_required_objectives = total_required_objectives.saturating_add(1);
            if completed {
                completed_required_objectives = completed_required_objectives.saturating_add(1);
            }
            required_permille_sum = required_permille_sum.saturating_add(u64::from(obj_permille));
        }

        if !include_completed_objectives && completed {
            continue;
        }

        let description = NarrativeLocBinding::resolve(table, locale, &obj.description_key);
        fallback_hit |= description.fallback_hit;
        missing_degraded |= description.missing_degraded;

        objectives.push(QuestObjectiveView {
            objective_id: obj.objective_id.clone(),
            description,
            current: obj.current,
            target: obj.target,
            completed,
            optional: obj.optional,
            progress_permille: obj_permille,
        });
    }

    let progress_permille = if matches!(quest.status, NarrativeQuestStatus::Completed) {
        1_000
    } else if total_required_objectives == 0 {
        0
    } else {
        let avg = required_permille_sum / u64::from(total_required_objectives);
        u16::try_from(avg.min(1_000)).unwrap_or(1_000)
    };

    QuestTrackerCardView {
        quest_id: quest.quest_id.clone(),
        title,
        stage_id: quest.stage_id.clone(),
        stage_title,
        status: quest.status,
        status_label,
        priority: quest.priority,
        pinned: quest.pinned,
        tracked,
        objectives_expanded,
        objectives,
        completed_required_objectives,
        total_required_objectives,
        progress_permille,
        fallback_hit,
        missing_degraded,
    }
}

fn quest_card_matches_keyword(card: &QuestTrackerCardView, keyword_lower: &str) -> bool {
    card.quest_id.to_ascii_lowercase().contains(keyword_lower)
        || card.stage_id.to_ascii_lowercase().contains(keyword_lower)
        || card.title.key.to_ascii_lowercase().contains(keyword_lower)
        || card
            .title
            .rendered_text
            .to_ascii_lowercase()
            .contains(keyword_lower)
}

fn audit_projected_bindings(
    locale: Locale,
    dialogue: Option<&DialoguePanelView>,
    quests: &[QuestTrackerCardView],
) -> NarrativeLocAuditReport {
    let mut total_bindings_audited: u32 = 0;
    let mut exact_count: u32 = 0;
    let mut fallback_count: u32 = 0;
    let mut missing_key_count: u32 = 0;
    let mut raw_key_leak_count: u32 = 0;
    let mut invalid_key_count: u32 = 0;
    let mut findings = Vec::new();

    let mut inspect_binding = |slot_path: String, binding: &NarrativeLocBinding| {
        total_bindings_audited = total_bindings_audited.saturating_add(1);
        match binding.status {
            NarrativeLocStatus::Exact => {
                exact_count = exact_count.saturating_add(1);
            }
            NarrativeLocStatus::FallbackLocale => {
                fallback_count = fallback_count.saturating_add(1);
                findings.push(NarrativeLocAuditFinding {
                    slot_path: slot_path.clone(),
                    key: binding.key.clone(),
                    kind: NarrativeLocAuditKind::FallbackLocale,
                    code: NarrativeLocAuditKind::FallbackLocale.code().to_owned(),
                    requested_locale: binding.requested_locale.clone(),
                    resolved_locale: binding.resolved_locale.clone(),
                });
            }
            NarrativeLocStatus::MissingKey => {
                missing_key_count = missing_key_count.saturating_add(1);
                findings.push(NarrativeLocAuditFinding {
                    slot_path: slot_path.clone(),
                    key: binding.key.clone(),
                    kind: NarrativeLocAuditKind::MissingKey,
                    code: NarrativeLocAuditKind::MissingKey.code().to_owned(),
                    requested_locale: binding.requested_locale.clone(),
                    resolved_locale: binding.resolved_locale.clone(),
                });
            }
        }

        if binding.raw_key_leak_suspected {
            raw_key_leak_count = raw_key_leak_count.saturating_add(1);
            findings.push(NarrativeLocAuditFinding {
                slot_path: slot_path.clone(),
                key: binding.key.clone(),
                kind: NarrativeLocAuditKind::RawKeyLeak,
                code: NarrativeLocAuditKind::RawKeyLeak.code().to_owned(),
                requested_locale: binding.requested_locale.clone(),
                resolved_locale: binding.resolved_locale.clone(),
            });
        }

        if validate_loc_key(&binding.key).is_err() {
            invalid_key_count = invalid_key_count.saturating_add(1);
            findings.push(NarrativeLocAuditFinding {
                slot_path,
                key: binding.key.clone(),
                kind: NarrativeLocAuditKind::InvalidKeyFormat,
                code: NarrativeLocAuditKind::InvalidKeyFormat.code().to_owned(),
                requested_locale: binding.requested_locale.clone(),
                resolved_locale: binding.resolved_locale.clone(),
            });
        }
    };

    if let Some(panel) = dialogue {
        inspect_binding("dialogue.speaker".to_owned(), &panel.speaker);
        inspect_binding("dialogue.body".to_owned(), &panel.body);
        for choice in &panel.choices {
            inspect_binding(
                format!("dialogue.choice[{}].label", choice.option_index),
                &choice.label,
            );
            if let Some(hint) = &choice.lock_hint {
                inspect_binding(
                    format!("dialogue.choice[{}].lock_hint", choice.option_index),
                    hint,
                );
            }
        }
    }

    for quest in quests {
        inspect_binding(format!("quest[{}].title", quest.quest_id), &quest.title);
        if let Some(stage_title) = &quest.stage_title {
            inspect_binding(
                format!("quest[{}].stage_title", quest.quest_id),
                stage_title,
            );
        }
        inspect_binding(
            format!("quest[{}].status_label", quest.quest_id),
            &quest.status_label,
        );
        for obj in &quest.objectives {
            inspect_binding(
                format!(
                    "quest[{}].objective[{}].description",
                    quest.quest_id, obj.objective_id
                ),
                &obj.description,
            );
        }
    }

    findings.sort_by(|a, b| {
        a.slot_path
            .cmp(&b.slot_path)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.key.cmp(&b.key))
    });

    let mut report = NarrativeLocAuditReport {
        requested_locale: locale.tag().to_owned(),
        total_bindings_audited,
        exact_count,
        fallback_count,
        missing_key_count,
        raw_key_leak_count,
        invalid_key_count,
        findings,
        digest_blake3: [0u8; 32],
    };
    report.digest_blake3 = compute_loc_audit_digest(&report);
    report
}

// ============================================================================
// 域隔离 BLAKE3 摘要计算
// ============================================================================

fn hash_str(h: &mut Blake3Hasher, value: &str) {
    h.write_u64(u64::try_from(value.len()).unwrap_or(u64::MAX));
    h.write_bytes(value.as_bytes());
}

fn hash_opt_str(h: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            h.write_bytes(&[1]);
            hash_str(h, v);
        }
        None => h.write_bytes(&[0]),
    }
}

fn hash_loc_binding(h: &mut Blake3Hasher, binding: &NarrativeLocBinding) {
    hash_str(h, &binding.key);
    hash_str(h, &binding.requested_locale);
    hash_opt_str(h, binding.resolved_locale.as_deref());
    h.write_bytes(&[binding.status.code()]);
    hash_str(h, &binding.rendered_text);
    h.write_bytes(&[
        u8::from(binding.fallback_hit),
        u8::from(binding.missing_degraded),
        u8::from(binding.raw_key_leak_suspected),
    ]);
}

fn hash_filter(h: &mut Blake3Hasher, filter: &NarrativeHudFilter) {
    h.write_u32(u32::try_from(filter.statuses.len()).unwrap_or(u32::MAX));
    for status in &filter.statuses {
        h.write_bytes(&[status.sort_rank()]);
    }
    h.write_bytes(&[
        u8::from(filter.pinned_only),
        u8::from(filter.tracked_only),
        u8::from(filter.include_completed_objectives),
    ]);
    hash_str(h, &filter.keyword);
}

fn compute_loc_audit_digest(report: &NarrativeLocAuditReport) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, NARRATIVE_HUD_AUDIT_DIGEST_DOMAIN);
    h.write_u32(NARRATIVE_HUD_VIEW_SCHEMA_VERSION);
    hash_str(&mut h, &report.requested_locale);
    h.write_u32(report.total_bindings_audited);
    h.write_u32(report.exact_count);
    h.write_u32(report.fallback_count);
    h.write_u32(report.missing_key_count);
    h.write_u32(report.raw_key_leak_count);
    h.write_u32(report.invalid_key_count);
    h.write_u32(u32::try_from(report.findings.len()).unwrap_or(u32::MAX));
    for finding in &report.findings {
        hash_str(&mut h, &finding.slot_path);
        hash_str(&mut h, &finding.key);
        hash_str(&mut h, finding.kind.as_str());
        hash_str(&mut h, &finding.code);
        hash_str(&mut h, &finding.requested_locale);
        hash_opt_str(&mut h, finding.resolved_locale.as_deref());
    }
    h.finalize()
}

fn compute_snapshot_digest(snapshot: &NarrativeHudViewSnapshot) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    hash_str(&mut h, NARRATIVE_HUD_SNAPSHOT_DIGEST_DOMAIN);
    h.write_u32(snapshot.schema_version);
    h.write_u64(snapshot.view_revision);
    hash_str(&mut h, &snapshot.active_locale);
    hash_opt_str(&mut h, snapshot.tracked_quest_id.as_deref());
    hash_filter(&mut h, &snapshot.filter);
    h.write_u32(snapshot.total_quests);
    h.write_u32(snapshot.visible_quests);

    match &snapshot.dialogue {
        Some(panel) => {
            h.write_bytes(&[1]);
            hash_str(&mut h, &panel.dialogue_id);
            hash_str(&mut h, &panel.node_id);
            hash_str(&mut h, &panel.speaker_id);
            hash_loc_binding(&mut h, &panel.speaker);
            hash_loc_binding(&mut h, &panel.body);
            h.write_bytes(&[
                u8::from(panel.is_choice_node),
                u8::from(panel.fallback_hit),
                u8::from(panel.missing_degraded),
                u8::from(panel.raw_key_leak_detected),
            ]);
            h.write_u32(u32::try_from(panel.choices.len()).unwrap_or(u32::MAX));
            for choice in &panel.choices {
                h.write_bytes(&choice.option_index.to_le_bytes());
                hash_str(&mut h, &choice.option_id);
                hash_loc_binding(&mut h, &choice.label);
                h.write_bytes(&[
                    u8::from(choice.available),
                    u8::from(choice.fallback_hit),
                    u8::from(choice.missing_degraded),
                ]);
                match &choice.lock_hint {
                    Some(hint) => {
                        h.write_bytes(&[1]);
                        hash_loc_binding(&mut h, hint);
                    }
                    None => h.write_bytes(&[0]),
                }
            }
        }
        None => h.write_bytes(&[0]),
    }

    h.write_u32(u32::try_from(snapshot.quests.len()).unwrap_or(u32::MAX));
    for quest in &snapshot.quests {
        hash_str(&mut h, &quest.quest_id);
        hash_loc_binding(&mut h, &quest.title);
        hash_str(&mut h, &quest.stage_id);
        match &quest.stage_title {
            Some(st) => {
                h.write_bytes(&[1]);
                hash_loc_binding(&mut h, st);
            }
            None => h.write_bytes(&[0]),
        }
        hash_str(&mut h, quest.status.as_str());
        hash_loc_binding(&mut h, &quest.status_label);
        h.write_bytes(&quest.priority.to_le_bytes());
        h.write_bytes(&[
            u8::from(quest.pinned),
            u8::from(quest.tracked),
            u8::from(quest.objectives_expanded),
            u8::from(quest.fallback_hit),
            u8::from(quest.missing_degraded),
        ]);
        h.write_u32(quest.completed_required_objectives);
        h.write_u32(quest.total_required_objectives);
        h.write_bytes(&quest.progress_permille.to_le_bytes());
        h.write_u32(u32::try_from(quest.objectives.len()).unwrap_or(u32::MAX));
        for obj in &quest.objectives {
            hash_str(&mut h, &obj.objective_id);
            hash_loc_binding(&mut h, &obj.description);
            h.write_u32(obj.current);
            h.write_u32(obj.target);
            h.write_bytes(&[u8::from(obj.completed), u8::from(obj.optional)]);
            h.write_bytes(&obj.progress_permille.to_le_bytes());
        }
    }

    h.write_bytes(&snapshot.loc_audit.digest_blake3);
    h.finalize()
}

// ============================================================================
// 规范化 JSON 导出（含 *_into 复用缓冲版本）
// ============================================================================

/// 将 [`NarrativeHudViewSnapshot`] 格式化为确定性 LF 换行规范 JSON 字符串。
#[must_use]
pub fn format_narrative_hud_snapshot_json(snapshot: &NarrativeHudViewSnapshot) -> String {
    let mut out = String::new();
    format_narrative_hud_snapshot_json_into(snapshot, &mut out);
    out
}

/// 将 [`NarrativeHudViewSnapshot`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_narrative_hud_snapshot_json_into(
    snapshot: &NarrativeHudViewSnapshot,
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

    out.push_str("  \"active_locale\": ");
    push_json_str(out, &snapshot.active_locale);
    out.push_str(",\n");

    out.push_str("  \"tracked_quest_id\": ");
    push_json_opt_str(out, snapshot.tracked_quest_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"total_quests\": ");
    push_u32_into(out, snapshot.total_quests);
    out.push_str(",\n");

    out.push_str("  \"visible_quests\": ");
    push_u32_into(out, snapshot.visible_quests);
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_str(out, &snapshot.digest_hex());
    out.push_str(",\n");

    out.push_str("  \"filter\": {\n");
    out.push_str("    \"statuses\": [");
    for (idx, status) in snapshot.filter.statuses.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, status.as_str());
    }
    out.push_str("],\n");
    out.push_str("    \"pinned_only\": ");
    push_bool_into(out, snapshot.filter.pinned_only);
    out.push_str(",\n");
    out.push_str("    \"tracked_only\": ");
    push_bool_into(out, snapshot.filter.tracked_only);
    out.push_str(",\n");
    out.push_str("    \"keyword\": ");
    push_json_str(out, &snapshot.filter.keyword);
    out.push_str(",\n");
    out.push_str("    \"include_completed_objectives\": ");
    push_bool_into(out, snapshot.filter.include_completed_objectives);
    out.push_str("\n  },\n");

    out.push_str("  \"dialogue\": ");
    match &snapshot.dialogue {
        None => out.push_str("null,\n"),
        Some(panel) => {
            out.push_str("{\n");
            out.push_str("    \"dialogue_id\": ");
            push_json_str(out, &panel.dialogue_id);
            out.push_str(",\n");
            out.push_str("    \"node_id\": ");
            push_json_str(out, &panel.node_id);
            out.push_str(",\n");
            out.push_str("    \"speaker_id\": ");
            push_json_str(out, &panel.speaker_id);
            out.push_str(",\n");
            out.push_str("    \"speaker\": ");
            push_json_loc_binding(out, &panel.speaker, 4);
            out.push_str(",\n");
            out.push_str("    \"body\": ");
            push_json_loc_binding(out, &panel.body, 4);
            out.push_str(",\n");
            out.push_str("    \"is_choice_node\": ");
            push_bool_into(out, panel.is_choice_node);
            out.push_str(",\n");
            out.push_str("    \"fallback_hit\": ");
            push_bool_into(out, panel.fallback_hit);
            out.push_str(",\n");
            out.push_str("    \"missing_degraded\": ");
            push_bool_into(out, panel.missing_degraded);
            out.push_str(",\n");
            out.push_str("    \"raw_key_leak_detected\": ");
            push_bool_into(out, panel.raw_key_leak_detected);
            out.push_str(",\n");
            out.push_str("    \"choices\": [");
            if !panel.choices.is_empty() {
                out.push('\n');
                for (idx, choice) in panel.choices.iter().enumerate() {
                    out.push_str("      {\n");
                    out.push_str("        \"option_index\": ");
                    push_u32_into(out, u32::from(choice.option_index));
                    out.push_str(",\n");
                    out.push_str("        \"option_id\": ");
                    push_json_str(out, &choice.option_id);
                    out.push_str(",\n");
                    out.push_str("        \"label\": ");
                    push_json_loc_binding(out, &choice.label, 8);
                    out.push_str(",\n");
                    out.push_str("        \"available\": ");
                    push_bool_into(out, choice.available);
                    out.push_str(",\n");
                    out.push_str("        \"lock_hint\": ");
                    match &choice.lock_hint {
                        Some(hint) => push_json_loc_binding(out, hint, 8),
                        None => out.push_str("null"),
                    }
                    out.push_str(",\n");
                    out.push_str("        \"fallback_hit\": ");
                    push_bool_into(out, choice.fallback_hit);
                    out.push_str(",\n");
                    out.push_str("        \"missing_degraded\": ");
                    push_bool_into(out, choice.missing_degraded);
                    out.push_str("\n      }");
                    if idx + 1 < panel.choices.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("    ");
            }
            out.push_str("]\n  },\n");
        }
    }

    out.push_str("  \"quests\": [");
    if !snapshot.quests.is_empty() {
        out.push('\n');
        for (q_idx, quest) in snapshot.quests.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"quest_id\": ");
            push_json_str(out, &quest.quest_id);
            out.push_str(",\n");
            out.push_str("      \"title\": ");
            push_json_loc_binding(out, &quest.title, 6);
            out.push_str(",\n");
            out.push_str("      \"stage_id\": ");
            push_json_str(out, &quest.stage_id);
            out.push_str(",\n");
            out.push_str("      \"stage_title\": ");
            match &quest.stage_title {
                Some(st) => push_json_loc_binding(out, st, 6),
                None => out.push_str("null"),
            }
            out.push_str(",\n");
            out.push_str("      \"status\": ");
            push_json_str(out, quest.status.as_str());
            out.push_str(",\n");
            out.push_str("      \"status_label\": ");
            push_json_loc_binding(out, &quest.status_label, 6);
            out.push_str(",\n");
            out.push_str("      \"priority\": ");
            push_u32_into(out, u32::from(quest.priority));
            out.push_str(",\n");
            out.push_str("      \"pinned\": ");
            push_bool_into(out, quest.pinned);
            out.push_str(",\n");
            out.push_str("      \"tracked\": ");
            push_bool_into(out, quest.tracked);
            out.push_str(",\n");
            out.push_str("      \"objectives_expanded\": ");
            push_bool_into(out, quest.objectives_expanded);
            out.push_str(",\n");
            out.push_str("      \"completed_required_objectives\": ");
            push_u32_into(out, quest.completed_required_objectives);
            out.push_str(",\n");
            out.push_str("      \"total_required_objectives\": ");
            push_u32_into(out, quest.total_required_objectives);
            out.push_str(",\n");
            out.push_str("      \"progress_permille\": ");
            push_u32_into(out, u32::from(quest.progress_permille));
            out.push_str(",\n");
            out.push_str("      \"fallback_hit\": ");
            push_bool_into(out, quest.fallback_hit);
            out.push_str(",\n");
            out.push_str("      \"missing_degraded\": ");
            push_bool_into(out, quest.missing_degraded);
            out.push_str(",\n");
            out.push_str("      \"objectives\": [");
            if !quest.objectives.is_empty() {
                out.push('\n');
                for (o_idx, obj) in quest.objectives.iter().enumerate() {
                    out.push_str("        {\n");
                    out.push_str("          \"objective_id\": ");
                    push_json_str(out, &obj.objective_id);
                    out.push_str(",\n");
                    out.push_str("          \"description\": ");
                    push_json_loc_binding(out, &obj.description, 10);
                    out.push_str(",\n");
                    out.push_str("          \"current\": ");
                    push_u32_into(out, obj.current);
                    out.push_str(",\n");
                    out.push_str("          \"target\": ");
                    push_u32_into(out, obj.target);
                    out.push_str(",\n");
                    out.push_str("          \"completed\": ");
                    push_bool_into(out, obj.completed);
                    out.push_str(",\n");
                    out.push_str("          \"optional\": ");
                    push_bool_into(out, obj.optional);
                    out.push_str(",\n");
                    out.push_str("          \"progress_permille\": ");
                    push_u32_into(out, u32::from(obj.progress_permille));
                    out.push_str("\n        }");
                    if o_idx + 1 < quest.objectives.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("      ");
            }
            out.push_str("]\n    }");
            if q_idx + 1 < snapshot.quests.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"loc_audit\": {\n");
    out.push_str("    \"requested_locale\": ");
    push_json_str(out, &snapshot.loc_audit.requested_locale);
    out.push_str(",\n");
    out.push_str("    \"total_bindings_audited\": ");
    push_u32_into(out, snapshot.loc_audit.total_bindings_audited);
    out.push_str(",\n");
    out.push_str("    \"exact_count\": ");
    push_u32_into(out, snapshot.loc_audit.exact_count);
    out.push_str(",\n");
    out.push_str("    \"fallback_count\": ");
    push_u32_into(out, snapshot.loc_audit.fallback_count);
    out.push_str(",\n");
    out.push_str("    \"missing_key_count\": ");
    push_u32_into(out, snapshot.loc_audit.missing_key_count);
    out.push_str(",\n");
    out.push_str("    \"raw_key_leak_count\": ");
    push_u32_into(out, snapshot.loc_audit.raw_key_leak_count);
    out.push_str(",\n");
    out.push_str("    \"invalid_key_count\": ");
    push_u32_into(out, snapshot.loc_audit.invalid_key_count);
    out.push_str(",\n");
    out.push_str("    \"digest_blake3\": ");
    push_json_str(out, &snapshot.loc_audit.digest_hex());
    out.push_str(",\n");
    out.push_str("    \"findings\": [");
    if !snapshot.loc_audit.findings.is_empty() {
        out.push('\n');
        for (idx, finding) in snapshot.loc_audit.findings.iter().enumerate() {
            out.push_str("      {\n");
            out.push_str("        \"slot_path\": ");
            push_json_str(out, &finding.slot_path);
            out.push_str(",\n");
            out.push_str("        \"key\": ");
            push_json_str(out, &finding.key);
            out.push_str(",\n");
            out.push_str("        \"kind\": ");
            push_json_str(out, finding.kind.as_str());
            out.push_str(",\n");
            out.push_str("        \"code\": ");
            push_json_str(out, &finding.code);
            out.push_str(",\n");
            out.push_str("        \"requested_locale\": ");
            push_json_str(out, &finding.requested_locale);
            out.push_str(",\n");
            out.push_str("        \"resolved_locale\": ");
            push_json_opt_str(out, finding.resolved_locale.as_deref());
            out.push_str("\n      }");
            if idx + 1 < snapshot.loc_audit.findings.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("    ");
    }
    out.push_str("]\n  }\n}\n");
}

fn push_json_loc_binding(out: &mut String, binding: &NarrativeLocBinding, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 2);
    out.push_str("{\n");
    out.push_str(&inner);
    out.push_str("\"key\": ");
    push_json_str(out, &binding.key);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"requested_locale\": ");
    push_json_str(out, &binding.requested_locale);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"resolved_locale\": ");
    push_json_opt_str(out, binding.resolved_locale.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"status\": ");
    push_json_str(out, binding.status.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"rendered_text\": ");
    push_json_str(out, &binding.rendered_text);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"fallback_hit\": ");
    push_bool_into(out, binding.fallback_hit);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"missing_degraded\": ");
    push_bool_into(out, binding.missing_degraded);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("\"raw_key_leak_suspected\": ");
    push_bool_into(out, binding.raw_key_leak_suspected);
    out.push('\n');
    out.push_str(&pad);
    out.push('}');
}

// ============================================================================
// 规范化 RON 导出（含 *_into 复用缓冲版本）
// ============================================================================

/// 将 [`NarrativeHudViewSnapshot`] 格式化为确定性 LF 换行规范 RON 字符串。
#[must_use]
pub fn format_narrative_hud_snapshot_ron(snapshot: &NarrativeHudViewSnapshot) -> String {
    let mut out = String::new();
    format_narrative_hud_snapshot_ron_into(snapshot, &mut out);
    out
}

/// 将 [`NarrativeHudViewSnapshot`] 写入复用缓冲区 `out`（清空后输出确定性 LF RON）。
pub fn format_narrative_hud_snapshot_ron_into(
    snapshot: &NarrativeHudViewSnapshot,
    out: &mut String,
) {
    out.clear();
    out.push_str("(\n");

    out.push_str("  schema_version: ");
    push_u32_into(out, snapshot.schema_version);
    out.push_str(",\n");

    out.push_str("  view_revision: ");
    push_u64_into(out, snapshot.view_revision);
    out.push_str(",\n");

    out.push_str("  active_locale: ");
    push_json_str(out, &snapshot.active_locale);
    out.push_str(",\n");

    out.push_str("  tracked_quest_id: ");
    push_ron_opt_str(out, snapshot.tracked_quest_id.as_deref());
    out.push_str(",\n");

    out.push_str("  total_quests: ");
    push_u32_into(out, snapshot.total_quests);
    out.push_str(",\n");

    out.push_str("  visible_quests: ");
    push_u32_into(out, snapshot.visible_quests);
    out.push_str(",\n");

    out.push_str("  digest_blake3: ");
    push_json_str(out, &snapshot.digest_hex());
    out.push_str(",\n");

    out.push_str("  filter: (\n");
    out.push_str("    statuses: [");
    for (idx, status) in snapshot.filter.statuses.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, status.as_str());
    }
    out.push_str("],\n");
    out.push_str("    pinned_only: ");
    push_bool_into(out, snapshot.filter.pinned_only);
    out.push_str(",\n");
    out.push_str("    tracked_only: ");
    push_bool_into(out, snapshot.filter.tracked_only);
    out.push_str(",\n");
    out.push_str("    keyword: ");
    push_json_str(out, &snapshot.filter.keyword);
    out.push_str(",\n");
    out.push_str("    include_completed_objectives: ");
    push_bool_into(out, snapshot.filter.include_completed_objectives);
    out.push_str(",\n  ),\n");

    out.push_str("  dialogue: ");
    match &snapshot.dialogue {
        None => out.push_str("None,\n"),
        Some(panel) => {
            out.push_str("Some((\n");
            out.push_str("    dialogue_id: ");
            push_json_str(out, &panel.dialogue_id);
            out.push_str(",\n");
            out.push_str("    node_id: ");
            push_json_str(out, &panel.node_id);
            out.push_str(",\n");
            out.push_str("    speaker_id: ");
            push_json_str(out, &panel.speaker_id);
            out.push_str(",\n");
            out.push_str("    speaker: ");
            push_ron_loc_binding(out, &panel.speaker, 4);
            out.push_str(",\n");
            out.push_str("    body: ");
            push_ron_loc_binding(out, &panel.body, 4);
            out.push_str(",\n");
            out.push_str("    is_choice_node: ");
            push_bool_into(out, panel.is_choice_node);
            out.push_str(",\n");
            out.push_str("    fallback_hit: ");
            push_bool_into(out, panel.fallback_hit);
            out.push_str(",\n");
            out.push_str("    missing_degraded: ");
            push_bool_into(out, panel.missing_degraded);
            out.push_str(",\n");
            out.push_str("    raw_key_leak_detected: ");
            push_bool_into(out, panel.raw_key_leak_detected);
            out.push_str(",\n");
            out.push_str("    choices: [");
            if !panel.choices.is_empty() {
                out.push('\n');
                for choice in &panel.choices {
                    out.push_str("      (\n");
                    out.push_str("        option_index: ");
                    push_u32_into(out, u32::from(choice.option_index));
                    out.push_str(",\n");
                    out.push_str("        option_id: ");
                    push_json_str(out, &choice.option_id);
                    out.push_str(",\n");
                    out.push_str("        label: ");
                    push_ron_loc_binding(out, &choice.label, 8);
                    out.push_str(",\n");
                    out.push_str("        available: ");
                    push_bool_into(out, choice.available);
                    out.push_str(",\n");
                    out.push_str("        lock_hint: ");
                    match &choice.lock_hint {
                        Some(hint) => {
                            out.push_str("Some(");
                            push_ron_loc_binding(out, hint, 8);
                            out.push(')');
                        }
                        None => out.push_str("None"),
                    }
                    out.push_str(",\n");
                    out.push_str("        fallback_hit: ");
                    push_bool_into(out, choice.fallback_hit);
                    out.push_str(",\n");
                    out.push_str("        missing_degraded: ");
                    push_bool_into(out, choice.missing_degraded);
                    out.push_str(",\n      ),\n");
                }
                out.push_str("    ");
            }
            out.push_str("],\n  )),\n");
        }
    }

    out.push_str("  quests: [");
    if !snapshot.quests.is_empty() {
        out.push('\n');
        for quest in &snapshot.quests {
            out.push_str("    (\n");
            out.push_str("      quest_id: ");
            push_json_str(out, &quest.quest_id);
            out.push_str(",\n");
            out.push_str("      title: ");
            push_ron_loc_binding(out, &quest.title, 6);
            out.push_str(",\n");
            out.push_str("      stage_id: ");
            push_json_str(out, &quest.stage_id);
            out.push_str(",\n");
            out.push_str("      stage_title: ");
            match &quest.stage_title {
                Some(st) => {
                    out.push_str("Some(");
                    push_ron_loc_binding(out, st, 6);
                    out.push(')');
                }
                None => out.push_str("None"),
            }
            out.push_str(",\n");
            out.push_str("      status: ");
            push_json_str(out, quest.status.as_str());
            out.push_str(",\n");
            out.push_str("      status_label: ");
            push_ron_loc_binding(out, &quest.status_label, 6);
            out.push_str(",\n");
            out.push_str("      priority: ");
            push_u32_into(out, u32::from(quest.priority));
            out.push_str(",\n");
            out.push_str("      pinned: ");
            push_bool_into(out, quest.pinned);
            out.push_str(",\n");
            out.push_str("      tracked: ");
            push_bool_into(out, quest.tracked);
            out.push_str(",\n");
            out.push_str("      objectives_expanded: ");
            push_bool_into(out, quest.objectives_expanded);
            out.push_str(",\n");
            out.push_str("      completed_required_objectives: ");
            push_u32_into(out, quest.completed_required_objectives);
            out.push_str(",\n");
            out.push_str("      total_required_objectives: ");
            push_u32_into(out, quest.total_required_objectives);
            out.push_str(",\n");
            out.push_str("      progress_permille: ");
            push_u32_into(out, u32::from(quest.progress_permille));
            out.push_str(",\n");
            out.push_str("      fallback_hit: ");
            push_bool_into(out, quest.fallback_hit);
            out.push_str(",\n");
            out.push_str("      missing_degraded: ");
            push_bool_into(out, quest.missing_degraded);
            out.push_str(",\n");
            out.push_str("      objectives: [");
            if !quest.objectives.is_empty() {
                out.push('\n');
                for obj in &quest.objectives {
                    out.push_str("        (\n");
                    out.push_str("          objective_id: ");
                    push_json_str(out, &obj.objective_id);
                    out.push_str(",\n");
                    out.push_str("          description: ");
                    push_ron_loc_binding(out, &obj.description, 10);
                    out.push_str(",\n");
                    out.push_str("          current: ");
                    push_u32_into(out, obj.current);
                    out.push_str(",\n");
                    out.push_str("          target: ");
                    push_u32_into(out, obj.target);
                    out.push_str(",\n");
                    out.push_str("          completed: ");
                    push_bool_into(out, obj.completed);
                    out.push_str(",\n");
                    out.push_str("          optional: ");
                    push_bool_into(out, obj.optional);
                    out.push_str(",\n");
                    out.push_str("          progress_permille: ");
                    push_u32_into(out, u32::from(obj.progress_permille));
                    out.push_str(",\n        ),\n");
                }
                out.push_str("      ");
            }
            out.push_str("],\n    ),\n");
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  loc_audit: (\n");
    out.push_str("    requested_locale: ");
    push_json_str(out, &snapshot.loc_audit.requested_locale);
    out.push_str(",\n");
    out.push_str("    total_bindings_audited: ");
    push_u32_into(out, snapshot.loc_audit.total_bindings_audited);
    out.push_str(",\n");
    out.push_str("    exact_count: ");
    push_u32_into(out, snapshot.loc_audit.exact_count);
    out.push_str(",\n");
    out.push_str("    fallback_count: ");
    push_u32_into(out, snapshot.loc_audit.fallback_count);
    out.push_str(",\n");
    out.push_str("    missing_key_count: ");
    push_u32_into(out, snapshot.loc_audit.missing_key_count);
    out.push_str(",\n");
    out.push_str("    raw_key_leak_count: ");
    push_u32_into(out, snapshot.loc_audit.raw_key_leak_count);
    out.push_str(",\n");
    out.push_str("    invalid_key_count: ");
    push_u32_into(out, snapshot.loc_audit.invalid_key_count);
    out.push_str(",\n");
    out.push_str("    digest_blake3: ");
    push_json_str(out, &snapshot.loc_audit.digest_hex());
    out.push_str(",\n");
    out.push_str("    findings: [");
    if !snapshot.loc_audit.findings.is_empty() {
        out.push('\n');
        for finding in &snapshot.loc_audit.findings {
            out.push_str("      (\n");
            out.push_str("        slot_path: ");
            push_json_str(out, &finding.slot_path);
            out.push_str(",\n");
            out.push_str("        key: ");
            push_json_str(out, &finding.key);
            out.push_str(",\n");
            out.push_str("        kind: ");
            push_json_str(out, finding.kind.as_str());
            out.push_str(",\n");
            out.push_str("        code: ");
            push_json_str(out, &finding.code);
            out.push_str(",\n");
            out.push_str("        requested_locale: ");
            push_json_str(out, &finding.requested_locale);
            out.push_str(",\n");
            out.push_str("        resolved_locale: ");
            push_ron_opt_str(out, finding.resolved_locale.as_deref());
            out.push_str(",\n      ),\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n  ),\n)\n");
}

fn push_ron_loc_binding(out: &mut String, binding: &NarrativeLocBinding, indent: usize) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 2);
    out.push_str("(\n");
    out.push_str(&inner);
    out.push_str("key: ");
    push_json_str(out, &binding.key);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("requested_locale: ");
    push_json_str(out, &binding.requested_locale);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("resolved_locale: ");
    push_ron_opt_str(out, binding.resolved_locale.as_deref());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("status: ");
    push_json_str(out, binding.status.as_str());
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("rendered_text: ");
    push_json_str(out, &binding.rendered_text);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("fallback_hit: ");
    push_bool_into(out, binding.fallback_hit);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("missing_degraded: ");
    push_bool_into(out, binding.missing_degraded);
    out.push_str(",\n");
    out.push_str(&inner);
    out.push_str("raw_key_leak_suspected: ");
    push_bool_into(out, binding.raw_key_leak_suspected);
    out.push_str(",\n");
    out.push_str(&pad);
    out.push(')');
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

fn push_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(v) => push_json_str(out, v),
        None => out.push_str("null"),
    }
}

fn push_ron_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(v) => {
            out.push_str("Some(");
            push_json_str(out, v);
            out.push(')');
        }
        None => out.push_str("None"),
    }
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

// ============================================================================
// 严格 JSON / RON 解析与往返校验（等价于 #[serde(deny_unknown_fields)]）
// ============================================================================

/// 严格解析规范 JSON 为 [`NarrativeHudViewSnapshot`] 并校验版本、未知字段与 BLAKE3 指纹。
pub fn parse_narrative_hud_snapshot_json_strict(
    source: &str,
) -> Result<NarrativeHudViewSnapshot, NarrativeHudCodecError> {
    let mut parser = JsonParser::new(source);
    let root = parser.parse_value("NarrativeHudViewSnapshot")?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(NarrativeHudCodecError::SyntaxError {
            format: "json",
            offset: parser.pos,
            code: "E_UI_NARRATIVE_JSON_TRAILING_TOKENS",
        });
    }
    decode_snapshot_value("json", root)
}

/// 严格解析规范 RON 为 [`NarrativeHudViewSnapshot`] 并校验版本、未知字段与 BLAKE3 指纹。
pub fn parse_narrative_hud_snapshot_ron_strict(
    source: &str,
) -> Result<NarrativeHudViewSnapshot, NarrativeHudCodecError> {
    let mut parser = RonParser::new(source);
    let root = parser.parse_value("NarrativeHudViewSnapshot")?;
    parser.skip_ws_and_comments();
    if !parser.is_eof() {
        return Err(NarrativeHudCodecError::SyntaxError {
            format: "ron",
            offset: parser.pos,
            code: "E_UI_NARRATIVE_RON_TRAILING_TOKENS",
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

fn expect_map(
    format: &'static str,
    field: &str,
    value: WireValue,
) -> Result<BTreeMap<String, WireValue>, NarrativeHudCodecError> {
    match value {
        WireValue::Map(map) => Ok(map),
        _ => Err(NarrativeHudCodecError::UnexpectedType {
            format,
            field: field.to_owned(),
            expected: "object/struct",
        }),
    }
}

fn expect_list(
    format: &'static str,
    field: &str,
    value: WireValue,
) -> Result<Vec<WireValue>, NarrativeHudCodecError> {
    match value {
        WireValue::List(list) => Ok(list),
        _ => Err(NarrativeHudCodecError::UnexpectedType {
            format,
            field: field.to_owned(),
            expected: "list",
        }),
    }
}

fn expect_str(
    format: &'static str,
    field: &str,
    value: WireValue,
) -> Result<String, NarrativeHudCodecError> {
    match value {
        WireValue::Str(s) => Ok(s),
        _ => Err(NarrativeHudCodecError::UnexpectedType {
            format,
            field: field.to_owned(),
            expected: "string",
        }),
    }
}

fn expect_opt_str(
    format: &'static str,
    field: &str,
    value: WireValue,
) -> Result<Option<String>, NarrativeHudCodecError> {
    match value {
        WireValue::Null => Ok(None),
        WireValue::Str(s) => Ok(Some(s)),
        _ => Err(NarrativeHudCodecError::UnexpectedType {
            format,
            field: field.to_owned(),
            expected: "optional string",
        }),
    }
}

fn expect_bool(
    format: &'static str,
    field: &str,
    value: WireValue,
) -> Result<bool, NarrativeHudCodecError> {
    match value {
        WireValue::Bool(b) => Ok(b),
        _ => Err(NarrativeHudCodecError::UnexpectedType {
            format,
            field: field.to_owned(),
            expected: "bool",
        }),
    }
}

fn expect_u64(
    format: &'static str,
    field: &str,
    value: WireValue,
) -> Result<u64, NarrativeHudCodecError> {
    match value {
        WireValue::UInt(v) => Ok(v),
        _ => Err(NarrativeHudCodecError::UnexpectedType {
            format,
            field: field.to_owned(),
            expected: "unsigned integer",
        }),
    }
}

fn expect_u32(
    format: &'static str,
    field: &str,
    value: WireValue,
) -> Result<u32, NarrativeHudCodecError> {
    let raw = expect_u64(format, field, value)?;
    u32::try_from(raw).map_err(|_| NarrativeHudCodecError::InvalidIntegerRange {
        format,
        field: field.to_owned(),
        value: raw,
    })
}

fn expect_u16(
    format: &'static str,
    field: &str,
    value: WireValue,
) -> Result<u16, NarrativeHudCodecError> {
    let raw = expect_u64(format, field, value)?;
    u16::try_from(raw).map_err(|_| NarrativeHudCodecError::InvalidIntegerRange {
        format,
        field: field.to_owned(),
        value: raw,
    })
}

fn take_required(
    format: &'static str,
    object: &'static str,
    map: &mut BTreeMap<String, WireValue>,
    field: &'static str,
) -> Result<WireValue, NarrativeHudCodecError> {
    map.remove(field)
        .ok_or(NarrativeHudCodecError::MissingField {
            format,
            object,
            field,
        })
}

fn reject_unknown_fields(
    format: &'static str,
    object: &'static str,
    map: &BTreeMap<String, WireValue>,
) -> Result<(), NarrativeHudCodecError> {
    if let Some(unknown) = map.keys().next() {
        return Err(NarrativeHudCodecError::UnknownField {
            format,
            object,
            field: unknown.clone(),
        });
    }
    Ok(())
}

fn decode_snapshot_value(
    format: &'static str,
    root: WireValue,
) -> Result<NarrativeHudViewSnapshot, NarrativeHudCodecError> {
    const OBJ: &str = "NarrativeHudViewSnapshot";
    let mut map = expect_map(format, OBJ, root)?;

    let schema_version = expect_u32(
        format,
        "schema_version",
        take_required(format, OBJ, &mut map, "schema_version")?,
    )?;
    if schema_version != NARRATIVE_HUD_VIEW_SCHEMA_VERSION {
        return Err(NarrativeHudCodecError::UnsupportedSchemaVersion {
            format,
            found: schema_version,
            expected: NARRATIVE_HUD_VIEW_SCHEMA_VERSION,
        });
    }

    let view_revision = expect_u64(
        format,
        "view_revision",
        take_required(format, OBJ, &mut map, "view_revision")?,
    )?;
    let active_locale = expect_str(
        format,
        "active_locale",
        take_required(format, OBJ, &mut map, "active_locale")?,
    )?;
    let tracked_quest_id = expect_opt_str(
        format,
        "tracked_quest_id",
        take_required(format, OBJ, &mut map, "tracked_quest_id")?,
    )?;
    let total_quests = expect_u32(
        format,
        "total_quests",
        take_required(format, OBJ, &mut map, "total_quests")?,
    )?;
    let visible_quests = expect_u32(
        format,
        "visible_quests",
        take_required(format, OBJ, &mut map, "visible_quests")?,
    )?;
    let digest_hex = expect_str(
        format,
        "digest_blake3",
        take_required(format, OBJ, &mut map, "digest_blake3")?,
    )?;
    let digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| NarrativeHudCodecError::InvalidDigestHex {
            format,
            field: "digest_blake3",
            value: digest_hex.clone(),
        })?;

    let filter = decode_filter(format, take_required(format, OBJ, &mut map, "filter")?)?;
    let dialogue = match take_required(format, OBJ, &mut map, "dialogue")? {
        WireValue::Null => None,
        other => Some(decode_dialogue_panel(format, other)?),
    };

    let quests_raw = expect_list(
        format,
        "quests",
        take_required(format, OBJ, &mut map, "quests")?,
    )?;
    let mut quests = Vec::with_capacity(quests_raw.len());
    for item in quests_raw {
        quests.push(decode_quest_card(format, item)?);
    }

    let loc_audit = decode_loc_audit(format, take_required(format, OBJ, &mut map, "loc_audit")?)?;
    reject_unknown_fields(format, OBJ, &map)?;

    let snapshot = NarrativeHudViewSnapshot {
        schema_version,
        view_revision,
        active_locale,
        tracked_quest_id,
        filter,
        dialogue,
        quests,
        total_quests,
        visible_quests,
        loc_audit,
        digest_blake3,
    };

    let expected_digest = snapshot.recompute_digest();
    if snapshot.digest_blake3 != expected_digest {
        return Err(NarrativeHudCodecError::DigestMismatch {
            format,
            field: "digest_blake3",
            expected_hex: hash_to_hex(&expected_digest),
            found_hex: hash_to_hex(&snapshot.digest_blake3),
        });
    }

    Ok(snapshot)
}

fn decode_filter(
    format: &'static str,
    value: WireValue,
) -> Result<NarrativeHudFilter, NarrativeHudCodecError> {
    const OBJ: &str = "NarrativeHudFilter";
    let mut map = expect_map(format, OBJ, value)?;

    let statuses_list = expect_list(
        format,
        "statuses",
        take_required(format, OBJ, &mut map, "statuses")?,
    )?;
    let mut statuses = BTreeSet::new();
    for item in statuses_list {
        let raw = expect_str(format, "statuses[]", item)?;
        let parsed = NarrativeQuestStatus::from_str_strict(&raw).ok_or_else(|| {
            NarrativeHudCodecError::InvalidEnumValue {
                format,
                field: "statuses".to_owned(),
                value: raw,
            }
        })?;
        statuses.insert(parsed);
    }

    let pinned_only = expect_bool(
        format,
        "pinned_only",
        take_required(format, OBJ, &mut map, "pinned_only")?,
    )?;
    let tracked_only = expect_bool(
        format,
        "tracked_only",
        take_required(format, OBJ, &mut map, "tracked_only")?,
    )?;
    let keyword = expect_str(
        format,
        "keyword",
        take_required(format, OBJ, &mut map, "keyword")?,
    )?;
    let include_completed_objectives = expect_bool(
        format,
        "include_completed_objectives",
        take_required(format, OBJ, &mut map, "include_completed_objectives")?,
    )?;
    reject_unknown_fields(format, OBJ, &map)?;

    Ok(NarrativeHudFilter {
        statuses,
        pinned_only,
        tracked_only,
        keyword,
        include_completed_objectives,
    })
}

fn decode_loc_binding(
    format: &'static str,
    value: WireValue,
) -> Result<NarrativeLocBinding, NarrativeHudCodecError> {
    const OBJ: &str = "NarrativeLocBinding";
    let mut map = expect_map(format, OBJ, value)?;

    let key = expect_str(format, "key", take_required(format, OBJ, &mut map, "key")?)?;
    let requested_locale = expect_str(
        format,
        "requested_locale",
        take_required(format, OBJ, &mut map, "requested_locale")?,
    )?;
    let resolved_locale = expect_opt_str(
        format,
        "resolved_locale",
        take_required(format, OBJ, &mut map, "resolved_locale")?,
    )?;
    let status_raw = expect_str(
        format,
        "status",
        take_required(format, OBJ, &mut map, "status")?,
    )?;
    let status = NarrativeLocStatus::from_str_strict(&status_raw).ok_or_else(|| {
        NarrativeHudCodecError::InvalidEnumValue {
            format,
            field: "status".to_owned(),
            value: status_raw,
        }
    })?;
    let rendered_text = expect_str(
        format,
        "rendered_text",
        take_required(format, OBJ, &mut map, "rendered_text")?,
    )?;
    let fallback_hit = expect_bool(
        format,
        "fallback_hit",
        take_required(format, OBJ, &mut map, "fallback_hit")?,
    )?;
    let missing_degraded = expect_bool(
        format,
        "missing_degraded",
        take_required(format, OBJ, &mut map, "missing_degraded")?,
    )?;
    let raw_key_leak_suspected = expect_bool(
        format,
        "raw_key_leak_suspected",
        take_required(format, OBJ, &mut map, "raw_key_leak_suspected")?,
    )?;
    reject_unknown_fields(format, OBJ, &map)?;

    Ok(NarrativeLocBinding {
        key,
        requested_locale,
        resolved_locale,
        status,
        rendered_text,
        fallback_hit,
        missing_degraded,
        raw_key_leak_suspected,
    })
}

fn decode_dialogue_panel(
    format: &'static str,
    value: WireValue,
) -> Result<DialoguePanelView, NarrativeHudCodecError> {
    const OBJ: &str = "DialoguePanelView";
    let mut map = expect_map(format, OBJ, value)?;

    let dialogue_id = expect_str(
        format,
        "dialogue_id",
        take_required(format, OBJ, &mut map, "dialogue_id")?,
    )?;
    let node_id = expect_str(
        format,
        "node_id",
        take_required(format, OBJ, &mut map, "node_id")?,
    )?;
    let speaker_id = expect_str(
        format,
        "speaker_id",
        take_required(format, OBJ, &mut map, "speaker_id")?,
    )?;
    let speaker = decode_loc_binding(format, take_required(format, OBJ, &mut map, "speaker")?)?;
    let body = decode_loc_binding(format, take_required(format, OBJ, &mut map, "body")?)?;
    let is_choice_node = expect_bool(
        format,
        "is_choice_node",
        take_required(format, OBJ, &mut map, "is_choice_node")?,
    )?;
    let fallback_hit = expect_bool(
        format,
        "fallback_hit",
        take_required(format, OBJ, &mut map, "fallback_hit")?,
    )?;
    let missing_degraded = expect_bool(
        format,
        "missing_degraded",
        take_required(format, OBJ, &mut map, "missing_degraded")?,
    )?;
    let raw_key_leak_detected = expect_bool(
        format,
        "raw_key_leak_detected",
        take_required(format, OBJ, &mut map, "raw_key_leak_detected")?,
    )?;

    let choices_raw = expect_list(
        format,
        "choices",
        take_required(format, OBJ, &mut map, "choices")?,
    )?;
    let mut choices = Vec::with_capacity(choices_raw.len());
    for item in choices_raw {
        choices.push(decode_dialogue_choice(format, item)?);
    }
    reject_unknown_fields(format, OBJ, &map)?;

    Ok(DialoguePanelView {
        dialogue_id,
        node_id,
        speaker_id,
        speaker,
        body,
        is_choice_node,
        choices,
        fallback_hit,
        missing_degraded,
        raw_key_leak_detected,
    })
}

fn decode_dialogue_choice(
    format: &'static str,
    value: WireValue,
) -> Result<DialogueChoiceView, NarrativeHudCodecError> {
    const OBJ: &str = "DialogueChoiceView";
    let mut map = expect_map(format, OBJ, value)?;

    let option_index = expect_u16(
        format,
        "option_index",
        take_required(format, OBJ, &mut map, "option_index")?,
    )?;
    let option_id = expect_str(
        format,
        "option_id",
        take_required(format, OBJ, &mut map, "option_id")?,
    )?;
    let label = decode_loc_binding(format, take_required(format, OBJ, &mut map, "label")?)?;
    let available = expect_bool(
        format,
        "available",
        take_required(format, OBJ, &mut map, "available")?,
    )?;
    let lock_hint = match take_required(format, OBJ, &mut map, "lock_hint")? {
        WireValue::Null => None,
        other => Some(decode_loc_binding(format, other)?),
    };
    let fallback_hit = expect_bool(
        format,
        "fallback_hit",
        take_required(format, OBJ, &mut map, "fallback_hit")?,
    )?;
    let missing_degraded = expect_bool(
        format,
        "missing_degraded",
        take_required(format, OBJ, &mut map, "missing_degraded")?,
    )?;
    reject_unknown_fields(format, OBJ, &map)?;

    Ok(DialogueChoiceView {
        option_index,
        option_id,
        label,
        available,
        lock_hint,
        fallback_hit,
        missing_degraded,
    })
}

fn decode_quest_card(
    format: &'static str,
    value: WireValue,
) -> Result<QuestTrackerCardView, NarrativeHudCodecError> {
    const OBJ: &str = "QuestTrackerCardView";
    let mut map = expect_map(format, OBJ, value)?;

    let quest_id = expect_str(
        format,
        "quest_id",
        take_required(format, OBJ, &mut map, "quest_id")?,
    )?;
    let title = decode_loc_binding(format, take_required(format, OBJ, &mut map, "title")?)?;
    let stage_id = expect_str(
        format,
        "stage_id",
        take_required(format, OBJ, &mut map, "stage_id")?,
    )?;
    let stage_title = match take_required(format, OBJ, &mut map, "stage_title")? {
        WireValue::Null => None,
        other => Some(decode_loc_binding(format, other)?),
    };
    let status_raw = expect_str(
        format,
        "status",
        take_required(format, OBJ, &mut map, "status")?,
    )?;
    let status = NarrativeQuestStatus::from_str_strict(&status_raw).ok_or_else(|| {
        NarrativeHudCodecError::InvalidEnumValue {
            format,
            field: "status".to_owned(),
            value: status_raw,
        }
    })?;
    let status_label = decode_loc_binding(
        format,
        take_required(format, OBJ, &mut map, "status_label")?,
    )?;
    let priority = expect_u16(
        format,
        "priority",
        take_required(format, OBJ, &mut map, "priority")?,
    )?;
    let pinned = expect_bool(
        format,
        "pinned",
        take_required(format, OBJ, &mut map, "pinned")?,
    )?;
    let tracked = expect_bool(
        format,
        "tracked",
        take_required(format, OBJ, &mut map, "tracked")?,
    )?;
    let objectives_expanded = expect_bool(
        format,
        "objectives_expanded",
        take_required(format, OBJ, &mut map, "objectives_expanded")?,
    )?;
    let completed_required_objectives = expect_u32(
        format,
        "completed_required_objectives",
        take_required(format, OBJ, &mut map, "completed_required_objectives")?,
    )?;
    let total_required_objectives = expect_u32(
        format,
        "total_required_objectives",
        take_required(format, OBJ, &mut map, "total_required_objectives")?,
    )?;
    let progress_permille = expect_u16(
        format,
        "progress_permille",
        take_required(format, OBJ, &mut map, "progress_permille")?,
    )?;
    let fallback_hit = expect_bool(
        format,
        "fallback_hit",
        take_required(format, OBJ, &mut map, "fallback_hit")?,
    )?;
    let missing_degraded = expect_bool(
        format,
        "missing_degraded",
        take_required(format, OBJ, &mut map, "missing_degraded")?,
    )?;

    let objectives_raw = expect_list(
        format,
        "objectives",
        take_required(format, OBJ, &mut map, "objectives")?,
    )?;
    let mut objectives = Vec::with_capacity(objectives_raw.len());
    for item in objectives_raw {
        objectives.push(decode_quest_objective(format, item)?);
    }
    reject_unknown_fields(format, OBJ, &map)?;

    Ok(QuestTrackerCardView {
        quest_id,
        title,
        stage_id,
        stage_title,
        status,
        status_label,
        priority,
        pinned,
        tracked,
        objectives_expanded,
        objectives,
        completed_required_objectives,
        total_required_objectives,
        progress_permille,
        fallback_hit,
        missing_degraded,
    })
}

fn decode_quest_objective(
    format: &'static str,
    value: WireValue,
) -> Result<QuestObjectiveView, NarrativeHudCodecError> {
    const OBJ: &str = "QuestObjectiveView";
    let mut map = expect_map(format, OBJ, value)?;

    let objective_id = expect_str(
        format,
        "objective_id",
        take_required(format, OBJ, &mut map, "objective_id")?,
    )?;
    let description =
        decode_loc_binding(format, take_required(format, OBJ, &mut map, "description")?)?;
    let current = expect_u32(
        format,
        "current",
        take_required(format, OBJ, &mut map, "current")?,
    )?;
    let target = expect_u32(
        format,
        "target",
        take_required(format, OBJ, &mut map, "target")?,
    )?;
    let completed = expect_bool(
        format,
        "completed",
        take_required(format, OBJ, &mut map, "completed")?,
    )?;
    let optional = expect_bool(
        format,
        "optional",
        take_required(format, OBJ, &mut map, "optional")?,
    )?;
    let progress_permille = expect_u16(
        format,
        "progress_permille",
        take_required(format, OBJ, &mut map, "progress_permille")?,
    )?;
    reject_unknown_fields(format, OBJ, &map)?;

    Ok(QuestObjectiveView {
        objective_id,
        description,
        current,
        target,
        completed,
        optional,
        progress_permille,
    })
}

fn decode_loc_audit(
    format: &'static str,
    value: WireValue,
) -> Result<NarrativeLocAuditReport, NarrativeHudCodecError> {
    const OBJ: &str = "NarrativeLocAuditReport";
    let mut map = expect_map(format, OBJ, value)?;

    let requested_locale = expect_str(
        format,
        "requested_locale",
        take_required(format, OBJ, &mut map, "requested_locale")?,
    )?;
    let total_bindings_audited = expect_u32(
        format,
        "total_bindings_audited",
        take_required(format, OBJ, &mut map, "total_bindings_audited")?,
    )?;
    let exact_count = expect_u32(
        format,
        "exact_count",
        take_required(format, OBJ, &mut map, "exact_count")?,
    )?;
    let fallback_count = expect_u32(
        format,
        "fallback_count",
        take_required(format, OBJ, &mut map, "fallback_count")?,
    )?;
    let missing_key_count = expect_u32(
        format,
        "missing_key_count",
        take_required(format, OBJ, &mut map, "missing_key_count")?,
    )?;
    let raw_key_leak_count = expect_u32(
        format,
        "raw_key_leak_count",
        take_required(format, OBJ, &mut map, "raw_key_leak_count")?,
    )?;
    let invalid_key_count = expect_u32(
        format,
        "invalid_key_count",
        take_required(format, OBJ, &mut map, "invalid_key_count")?,
    )?;
    let digest_hex = expect_str(
        format,
        "digest_blake3",
        take_required(format, OBJ, &mut map, "digest_blake3")?,
    )?;
    let digest_blake3 =
        hex_to_hash(&digest_hex).ok_or_else(|| NarrativeHudCodecError::InvalidDigestHex {
            format,
            field: "loc_audit.digest_blake3",
            value: digest_hex,
        })?;

    let findings_raw = expect_list(
        format,
        "findings",
        take_required(format, OBJ, &mut map, "findings")?,
    )?;
    let mut findings = Vec::with_capacity(findings_raw.len());
    for item in findings_raw {
        findings.push(decode_loc_audit_finding(format, item)?);
    }
    reject_unknown_fields(format, OBJ, &map)?;

    let report = NarrativeLocAuditReport {
        requested_locale,
        total_bindings_audited,
        exact_count,
        fallback_count,
        missing_key_count,
        raw_key_leak_count,
        invalid_key_count,
        findings,
        digest_blake3,
    };

    let expected_digest = report.recompute_digest();
    if report.digest_blake3 != expected_digest {
        return Err(NarrativeHudCodecError::DigestMismatch {
            format,
            field: "loc_audit.digest_blake3",
            expected_hex: hash_to_hex(&expected_digest),
            found_hex: hash_to_hex(&report.digest_blake3),
        });
    }

    Ok(report)
}

fn decode_loc_audit_finding(
    format: &'static str,
    value: WireValue,
) -> Result<NarrativeLocAuditFinding, NarrativeHudCodecError> {
    const OBJ: &str = "NarrativeLocAuditFinding";
    let mut map = expect_map(format, OBJ, value)?;

    let slot_path = expect_str(
        format,
        "slot_path",
        take_required(format, OBJ, &mut map, "slot_path")?,
    )?;
    let key = expect_str(format, "key", take_required(format, OBJ, &mut map, "key")?)?;
    let kind_raw = expect_str(
        format,
        "kind",
        take_required(format, OBJ, &mut map, "kind")?,
    )?;
    let kind = NarrativeLocAuditKind::from_str_strict(&kind_raw).ok_or_else(|| {
        NarrativeHudCodecError::InvalidEnumValue {
            format,
            field: "kind".to_owned(),
            value: kind_raw,
        }
    })?;
    let code = expect_str(
        format,
        "code",
        take_required(format, OBJ, &mut map, "code")?,
    )?;
    let requested_locale = expect_str(
        format,
        "requested_locale",
        take_required(format, OBJ, &mut map, "requested_locale")?,
    )?;
    let resolved_locale = expect_opt_str(
        format,
        "resolved_locale",
        take_required(format, OBJ, &mut map, "resolved_locale")?,
    )?;
    reject_unknown_fields(format, OBJ, &map)?;

    Ok(NarrativeLocAuditFinding {
        slot_path,
        key,
        kind,
        code,
        requested_locale,
        resolved_locale,
    })
}

// ============================================================================
// 轻量级确定性 JSON 与 RON 解析器
// ============================================================================

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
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
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, object: &'static str) -> Result<WireValue, NarrativeHudCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(NarrativeHudCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_JSON_EOF",
            });
        };
        match b {
            b'{' => self.parse_object(object),
            b'[' => self.parse_list(object),
            b'"' => Ok(WireValue::Str(self.parse_string()?)),
            b't' => {
                self.expect_literal("true")?;
                Ok(WireValue::Bool(true))
            }
            b'f' => {
                self.expect_literal("false")?;
                Ok(WireValue::Bool(false))
            }
            b'n' => {
                self.expect_literal("null")?;
                Ok(WireValue::Null)
            }
            b'0'..=b'9' => Ok(WireValue::UInt(self.parse_uint()?)),
            _ => Err(NarrativeHudCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_JSON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_object(&mut self, object: &'static str) -> Result<WireValue, NarrativeHudCodecError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(WireValue::Map(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(NarrativeHudCodecError::SyntaxError {
                    format: "json",
                    offset: self.pos,
                    code: "E_UI_NARRATIVE_JSON_EXPECTED_KEY",
                });
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(NarrativeHudCodecError::SyntaxError {
                    format: "json",
                    offset: self.pos,
                    code: "E_UI_NARRATIVE_JSON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let val = self.parse_value(object)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(NarrativeHudCodecError::DuplicateField {
                    format: "json",
                    object,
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
                    break;
                }
                _ => {
                    return Err(NarrativeHudCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_JSON_EXPECTED_COMMA_OR_BRACE",
                    });
                }
            }
        }
        Ok(WireValue::Map(map))
    }

    fn parse_list(&mut self, object: &'static str) -> Result<WireValue, NarrativeHudCodecError> {
        self.pos += 1; // '['
        let mut list = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(WireValue::List(list));
        }
        loop {
            list.push(self.parse_value(object)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(NarrativeHudCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_JSON_EXPECTED_COMMA_OR_BRACKET",
                    });
                }
            }
        }
        Ok(WireValue::List(list))
    }

    fn parse_string(&mut self) -> Result<String, NarrativeHudCodecError> {
        parse_quoted_string("json", self.src, &mut self.pos)
    }

    fn parse_uint(&mut self) -> Result<u64, NarrativeHudCodecError> {
        parse_uint_digits("json", self.src, &mut self.pos)
    }

    fn expect_literal(&mut self, lit: &str) -> Result<(), NarrativeHudCodecError> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(NarrativeHudCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_JSON_INVALID_LITERAL",
            })
        }
    }
}

struct RonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RonParser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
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
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.src[self.pos..].starts_with("//") {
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

    fn parse_value(&mut self, object: &'static str) -> Result<WireValue, NarrativeHudCodecError> {
        self.skip_ws_and_comments();
        let Some(b) = self.peek() else {
            return Err(NarrativeHudCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_NARRATIVE_RON_EOF",
            });
        };
        match b {
            b'(' => self.parse_struct(object),
            b'[' => self.parse_list(object),
            b'"' => Ok(WireValue::Str(parse_quoted_string(
                "ron",
                self.src,
                &mut self.pos,
            )?)),
            b'0'..=b'9' => Ok(WireValue::UInt(parse_uint_digits(
                "ron",
                self.src,
                &mut self.pos,
            )?)),
            _ => {
                let ident = self.parse_ident()?;
                match ident.as_str() {
                    "true" => Ok(WireValue::Bool(true)),
                    "false" => Ok(WireValue::Bool(false)),
                    "None" => Ok(WireValue::Null),
                    "Some" => {
                        self.skip_ws_and_comments();
                        if self.peek() != Some(b'(') {
                            return Err(NarrativeHudCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_RON_EXPECTED_SOME_LPAREN",
                            });
                        }
                        self.pos += 1;
                        let inner = self.parse_value(object)?;
                        self.skip_ws_and_comments();
                        if self.peek() != Some(b')') {
                            return Err(NarrativeHudCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_RON_EXPECTED_SOME_RPAREN",
                            });
                        }
                        self.pos += 1;
                        Ok(inner)
                    }
                    _ => Err(NarrativeHudCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_RON_UNKNOWN_IDENT",
                    }),
                }
            }
        }
    }

    fn parse_struct(&mut self, object: &'static str) -> Result<WireValue, NarrativeHudCodecError> {
        self.pos += 1; // '('
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments();
            if self.peek() != Some(b':') {
                return Err(NarrativeHudCodecError::SyntaxError {
                    format: "ron",
                    offset: self.pos,
                    code: "E_UI_NARRATIVE_RON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let val = self.parse_value(object)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(NarrativeHudCodecError::DuplicateField {
                    format: "ron",
                    object,
                    field: key,
                });
            }
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(NarrativeHudCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_RON_EXPECTED_COMMA_OR_RPAREN",
                    });
                }
            }
        }
        Ok(WireValue::Map(map))
    }

    fn parse_list(&mut self, object: &'static str) -> Result<WireValue, NarrativeHudCodecError> {
        self.pos += 1; // '['
        let mut list = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            list.push(self.parse_value(object)?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(NarrativeHudCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_RON_EXPECTED_COMMA_OR_BRACKET",
                    });
                }
            }
        }
        Ok(WireValue::List(list))
    }

    fn parse_ident(&mut self) -> Result<String, NarrativeHudCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(NarrativeHudCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_NARRATIVE_RON_EXPECTED_IDENT",
            });
        }
        Ok(self.src[start..self.pos].to_owned())
    }
}

fn parse_quoted_string(
    format: &'static str,
    src: &str,
    pos: &mut usize,
) -> Result<String, NarrativeHudCodecError> {
    let bytes = src.as_bytes();
    if bytes.get(*pos) != Some(&b'"') {
        return Err(NarrativeHudCodecError::SyntaxError {
            format,
            offset: *pos,
            code: "E_UI_NARRATIVE_EXPECTED_QUOTE",
        });
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'"' {
            *pos += 1;
            return Ok(out);
        }
        if b == b'\\' {
            *pos += 1;
            let Some(&esc) = bytes.get(*pos) else {
                return Err(NarrativeHudCodecError::SyntaxError {
                    format,
                    offset: *pos,
                    code: "E_UI_NARRATIVE_UNTERMINATED_ESCAPE",
                });
            };
            *pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if *pos + 4 > bytes.len() {
                        return Err(NarrativeHudCodecError::SyntaxError {
                            format,
                            offset: *pos,
                            code: "E_UI_NARRATIVE_INVALID_UNICODE_ESCAPE",
                        });
                    }
                    let hex = &src[*pos..*pos + 4];
                    let code_unit = u32::from_str_radix(hex, 16).map_err(|_| {
                        NarrativeHudCodecError::SyntaxError {
                            format,
                            offset: *pos,
                            code: "E_UI_NARRATIVE_INVALID_UNICODE_ESCAPE",
                        }
                    })?;
                    let ch =
                        char::from_u32(code_unit).ok_or(NarrativeHudCodecError::SyntaxError {
                            format,
                            offset: *pos,
                            code: "E_UI_NARRATIVE_INVALID_UNICODE_SCALAR",
                        })?;
                    out.push(ch);
                    *pos += 4;
                }
                _ => {
                    return Err(NarrativeHudCodecError::SyntaxError {
                        format,
                        offset: *pos,
                        code: "E_UI_NARRATIVE_UNKNOWN_ESCAPE",
                    });
                }
            }
            continue;
        }
        let ch = src[*pos..]
            .chars()
            .next()
            .ok_or(NarrativeHudCodecError::SyntaxError {
                format,
                offset: *pos,
                code: "E_UI_NARRATIVE_INVALID_UTF8",
            })?;
        out.push(ch);
        *pos += ch.len_utf8();
    }
    Err(NarrativeHudCodecError::SyntaxError {
        format,
        offset: *pos,
        code: "E_UI_NARRATIVE_UNTERMINATED_STRING",
    })
}

fn parse_uint_digits(
    format: &'static str,
    src: &str,
    pos: &mut usize,
) -> Result<u64, NarrativeHudCodecError> {
    let bytes = src.as_bytes();
    let start = *pos;
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos == start {
        return Err(NarrativeHudCodecError::SyntaxError {
            format,
            offset: *pos,
            code: "E_UI_NARRATIVE_EXPECTED_UINT",
        });
    }
    src[start..*pos]
        .parse::<u64>()
        .map_err(|_| NarrativeHudCodecError::SyntaxError {
            format,
            offset: start,
            code: "E_UI_NARRATIVE_UINT_OVERFLOW",
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::localization::TableMissingKeyPolicy;

    fn sample_table() -> LocalizationTable {
        let mut table = LocalizationTable::with_fallback_locale(Locale::EnUs);
        table.set_missing_key_policy(TableMissingKeyPolicy::Marker);
        table.insert_batch(
            Locale::EnUs,
            [
                ("npc.warden.name", "Warden Aria"),
                (
                    "dlg.gate.prompt",
                    "The northern seal trembles. How do we act?",
                ),
                ("dlg.gate.opt.reinforce", "Reinforce the seal"),
                ("dlg.gate.opt.breach", "Shatter the ancient lock"),
                ("dlg.gate.lock.need_rune", "Requires Runestone of Dawn"),
                ("quest.main.title", "Whispers of the Spire"),
                ("quest.main.stage.gate", "Approach the Gate"),
                ("quest.main.obj.shards", "Collect resonance shards"),
                ("quest.main.obj.scout", "Scout the western watchtower"),
                ("quest.side.title", "Lost Lanterns"),
                ("quest.side.stage.find", "Recover lanterns"),
                ("quest.side.obj.lantern", "Return lanterns to the keeper"),
                ("ui.narrative.quest.status.inactive", "Inactive"),
                ("ui.narrative.quest.status.active", "Active"),
                ("ui.narrative.quest.status.completed", "Completed"),
                ("ui.narrative.quest.status.failed", "Failed"),
                ("ui.narrative.quest.status.abandoned", "Abandoned"),
            ],
        );
        table.insert_batch(
            Locale::ZhCn,
            [
                ("npc.warden.name", "守望者艾莉亚"),
                ("dlg.gate.prompt", "北方封印正在震颤，我们该如何行动？"),
                ("dlg.gate.opt.reinforce", "加固封印"),
                ("quest.main.title", "尖塔低语"),
                ("quest.main.stage.gate", "抵达北门"),
                ("quest.main.obj.shards", "收集共鸣碎片"),
                ("quest.side.title", "遗失的提灯"),
                ("ui.narrative.quest.status.active", "进行中"),
                ("ui.narrative.quest.status.completed", "已完成"),
            ],
        );
        table
    }

    fn sample_dialogue() -> DialoguePanelInput {
        DialoguePanelInput::choice(
            "dlg_northern_gate",
            "node_decision",
            "npc_warden",
            "npc.warden.name",
            "dlg.gate.prompt",
            vec![
                DialogueChoiceInput::locked(
                    1,
                    "opt_breach",
                    "dlg.gate.opt.breach",
                    "dlg.gate.lock.need_rune",
                ),
                DialogueChoiceInput::available(0, "opt_reinforce", "dlg.gate.opt.reinforce"),
            ],
        )
    }

    fn sample_quests() -> Vec<QuestTrackerInput> {
        vec![
            QuestTrackerInput::new(
                "q_side_lantern",
                "quest.side.title",
                "stage_find",
                NarrativeQuestStatus::Completed,
            )
            .with_stage_title_key("quest.side.stage.find")
            .with_priority(20)
            .with_objective(QuestObjectiveInput::new(
                "obj_lantern",
                "quest.side.obj.lantern",
                3,
                3,
            )),
            QuestTrackerInput::new(
                "q_main_spire",
                "quest.main.title",
                "stage_gate",
                NarrativeQuestStatus::Active,
            )
            .with_stage_title_key("quest.main.stage.gate")
            .with_priority(100)
            .with_pinned(true)
            .with_objective(QuestObjectiveInput::new(
                "obj_shards",
                "quest.main.obj.shards",
                2,
                5,
            ))
            .with_objective(
                QuestObjectiveInput::new("obj_scout", "quest.main.obj.scout", 0, 1)
                    .with_optional(true),
            ),
        ]
    }

    #[test]
    fn dialogue_choice_projection_and_guardrails_reject_locked_and_oob() {
        let table = sample_table();
        let mut vm = NarrativeHudViewModel::from_inputs(
            Locale::EnUs,
            Some(sample_dialogue()),
            &sample_quests(),
        )
        .expect("build model");

        let snap = vm.snapshot(&table);
        let dlg = snap.dialogue.as_ref().expect("dialogue present");
        assert_eq!(dlg.choices.len(), 2);
        assert_eq!(dlg.choices[0].option_index, 0);
        assert_eq!(dlg.choices[0].option_id, "opt_reinforce");
        assert!(dlg.choices[0].available);
        assert_eq!(dlg.choices[1].option_index, 1);
        assert!(!dlg.choices[1].available);
        assert!(dlg.choices[1].lock_hint.is_some());

        let locked_err = vm
            .apply_action(
                NarrativeHudAction::SelectDialogueChoice { choice_index: 1 },
                &table,
            )
            .expect_err("locked choice must be rejected");
        assert_eq!(locked_err.code(), "E_UI_NARRATIVE_CHOICE_UNAVAILABLE");

        let oob_err = vm
            .apply_action(
                NarrativeHudAction::SelectDialogueChoice { choice_index: 9 },
                &table,
            )
            .expect_err("oob choice must be rejected");
        assert_eq!(oob_err.code(), "E_UI_NARRATIVE_CHOICE_OUT_OF_BOUNDS");

        let ok = vm
            .apply_action(
                NarrativeHudAction::SelectDialogueChoice { choice_index: 0 },
                &table,
            )
            .expect("available choice succeeds");
        assert_eq!(
            ok.intent,
            NarrativeHudIntent::CommitDialogueChoice {
                dialogue_id: "dlg_northern_gate".to_owned(),
                node_id: "node_decision".to_owned(),
                choice_index: 0,
                option_id: "opt_reinforce".to_owned(),
            }
        );
    }

    #[test]
    fn locale_switch_and_audit_detect_fallback_missing_and_raw_key_leak() {
        let mut table = sample_table();
        table.insert(Locale::ZhCn, "quest.main.obj.scout", "quest.main.obj.scout");

        let mut dlg = sample_dialogue();
        dlg.body_key = "dlg.gate.missing_key".to_owned();

        let mut vm = NarrativeHudViewModel::from_inputs(Locale::EnUs, Some(dlg), &sample_quests())
            .expect("build model");
        let zh_snap = vm.reproject_locale(Locale::ZhCn, &table);

        assert_eq!(zh_snap.active_locale, "zh-CN");
        assert!(zh_snap.dialogue.as_ref().expect("dlg").missing_degraded);
        assert!(zh_snap.loc_audit.missing_key_count >= 1);
        assert!(zh_snap.loc_audit.fallback_count >= 1);
        assert!(zh_snap.loc_audit.raw_key_leak_count >= 1);
        assert!(zh_snap.loc_audit.has_errors());
        assert!(zh_snap.verify_digest());
    }

    #[test]
    fn ron_and_json_roundtrip_and_into_buffer_byte_identity() {
        let table = sample_table();
        let vm = NarrativeHudViewModel::from_inputs(
            Locale::ZhCn,
            Some(sample_dialogue()),
            &sample_quests(),
        )
        .expect("build model");
        let snap = vm.snapshot(&table);

        let json_alloc = format_narrative_hud_snapshot_json(&snap);
        let mut json_buf = String::from("dirty-prefix");
        format_narrative_hud_snapshot_json_into(&snap, &mut json_buf);
        assert_eq!(json_alloc, json_buf);

        let ron_alloc = format_narrative_hud_snapshot_ron(&snap);
        let mut ron_buf = String::from("dirty-prefix");
        format_narrative_hud_snapshot_ron_into(&snap, &mut ron_buf);
        assert_eq!(ron_alloc, ron_buf);

        let parsed_json =
            parse_narrative_hud_snapshot_json_strict(&json_alloc).expect("parse json");
        let parsed_ron = parse_narrative_hud_snapshot_ron_strict(&ron_alloc).expect("parse ron");
        assert_eq!(parsed_json, snap);
        assert_eq!(parsed_ron, snap);

        let bad_unknown = json_alloc.replacen(
            "\"schema_version\": 1,",
            "\"schema_version\": 1,\n  \"rogue\": true,",
            1,
        );
        assert!(matches!(
            parse_narrative_hud_snapshot_json_strict(&bad_unknown),
            Err(NarrativeHudCodecError::UnknownField { .. })
        ));
    }
}

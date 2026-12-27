//! L3 引擎运行时多语言叙事会话与本地化资产变体桥接器（Spec #297）。
//!
//! 本模块在 `unbound-engine` L3 编排层统一桥接：
//! 1. 多语言词库快照（[`ModI18nOverlaySnapshot`]）与本地化资产变体目录（[`I18nAssetVariantCatalog`]），
//!    基于当前激活语言及规范化 BCP-47 回退链确定性解析叙事节点说话人、正文、分支选项与本地化资产变体引用
//!    （配音、字幕、立绘等）；
//! 2. 维护有界叙事会话历史、当前说话人、任务标签集合以及缺键/回退/类型失配诊断统计；
//! 3. 支持运行期实时切换语言与热更新词库/变体目录，原子刷新活跃叙事投影且不丢失当前对话进度；
//! 4. 实现 [`PieParticipant`] 与显式 `enter_pie_session` / `exit_pie_session` 快照隔离，
//!    退出 PIE 零残留恢复进入前叙事状态、语言覆盖与状态指纹；
//! 5. 提供域隔离 BLAKE3 状态指纹与规范化 LF RON / JSON 快照往返导出（含 `*_into(&mut String)` 复用缓冲版本）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::{
    AssetVariantKind, AssetVariantPolicy, BaseI18nCatalog, I18nAssetVariantCatalog,
    I18nAssetVariantError, I18nAssetVariantResolver, I18nMergeOptions, I18nOverlayError,
    ModI18nOverlay, ModI18nOverlaySnapshot, build_locale_fallback_chain, merge_mod_i18n_overlays,
    normalize_locale_tag,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

/// 叙事运行时桥接器模式版本号。
pub const NARRATIVE_BRIDGE_SCHEMA_VERSION: u32 = 1;

/// PIE 参与者稳定名称。
pub const NARRATIVE_BRIDGE_PARTICIPANT_NAME: &str = "narrative_runtime_bridge";

/// 叙事运行态 BLAKE3 指纹域隔离标签。
pub const NARRATIVE_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:narrative-runtime-state:v1\0";

/// 叙事快照 BLAKE3 指纹域隔离标签。
pub const NARRATIVE_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:narrative-runtime-snapshot:v1\0";

/// 活跃叙事投影 BLAKE3 指纹域隔离标签。
pub const NARRATIVE_BRIDGE_PROJECTION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:narrative-runtime-projection:v1\0";

/// 默认有界会话历史条目上限。
pub const DEFAULT_MAX_NARRATIVE_HISTORY_LEN: usize = 64;

/// 叙事运行时桥接器策略配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeRuntimePolicy {
    /// 本地化资产变体解析回退策略。
    pub variant_policy: AssetVariantPolicy,
    /// 缺失本地化键时的确定性占位标记前缀（输出 `<marker>:<key>`）。
    pub missing_text_marker: String,
    /// 有界会话历史最多保留的条目数（0 表示不记录历史，默认 64）。
    pub max_history_len: usize,
    /// 是否将回退命中同步记录到诊断列表（统计计数始终累加）。
    pub record_fallback_diagnostics: bool,
}

impl Default for NarrativeRuntimePolicy {
    fn default() -> Self {
        Self {
            variant_policy: AssetVariantPolicy::AllowFallback,
            missing_text_marker: String::from("[MISSING]"),
            max_history_len: DEFAULT_MAX_NARRATIVE_HISTORY_LEN,
            record_fallback_diagnostics: true,
        }
    }
}

impl NarrativeRuntimePolicy {
    /// 设置本地化资产变体回退策略。
    #[must_use]
    pub const fn with_variant_policy(mut self, policy: AssetVariantPolicy) -> Self {
        self.variant_policy = policy;
        self
    }

    /// 设置缺失文本键的占位标记前缀。
    #[must_use]
    pub fn with_missing_text_marker(mut self, marker: impl Into<String>) -> Self {
        self.missing_text_marker = marker.into();
        self
    }

    /// 设置有界会话历史条目上限。
    #[must_use]
    pub const fn with_max_history_len(mut self, max_history_len: usize) -> Self {
        self.max_history_len = max_history_len;
        self
    }

    /// 设置是否将回退事件写入诊断条目列表。
    #[must_use]
    pub const fn with_record_fallback_diagnostics(mut self, record: bool) -> Self {
        self.record_fallback_diagnostics = record;
        self
    }
}

/// 叙事节点绑定的本地化资产变体槽位引用（如配音、字幕、立绘）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NarrativeAssetSlotRef {
    pub slot_name: String,
    pub logical_path: String,
    pub expected_kind: AssetVariantKind,
}

impl NarrativeAssetSlotRef {
    /// 构造本地化资产变体槽位引用。
    #[must_use]
    pub fn new(
        slot_name: impl Into<String>,
        logical_path: impl Into<String>,
        expected_kind: AssetVariantKind,
    ) -> Self {
        Self {
            slot_name: slot_name.into(),
            logical_path: logical_path.into(),
            expected_kind,
        }
    }
}

/// 叙事节点上的单个分支选项定义。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeChoiceSpec {
    pub choice_id: String,
    pub label_key: String,
    pub next_node_id: Option<String>,
    pub required_quest_tags: BTreeSet<String>,
    pub grant_quest_tags: BTreeSet<String>,
    pub clear_quest_tags: BTreeSet<String>,
}

impl NarrativeChoiceSpec {
    /// 构造叙事分支选项定义。
    #[must_use]
    pub fn new(
        choice_id: impl Into<String>,
        label_key: impl Into<String>,
        next_node_id: Option<String>,
    ) -> Self {
        Self {
            choice_id: choice_id.into(),
            label_key: label_key.into(),
            next_node_id,
            required_quest_tags: BTreeSet::new(),
            grant_quest_tags: BTreeSet::new(),
            clear_quest_tags: BTreeSet::new(),
        }
    }

    /// 添加选择该分支所需的前置任务标签。
    #[must_use]
    pub fn require_quest_tag(mut self, tag: impl Into<String>) -> Self {
        self.required_quest_tags.insert(tag.into());
        self
    }

    /// 添加选中该分支后授予的任务标签。
    #[must_use]
    pub fn grant_quest_tag(mut self, tag: impl Into<String>) -> Self {
        self.grant_quest_tags.insert(tag.into());
        self
    }

    /// 添加选中该分支后清除的任务标签。
    #[must_use]
    pub fn clear_quest_tag(mut self, tag: impl Into<String>) -> Self {
        self.clear_quest_tags.insert(tag.into());
        self
    }
}

/// 叙事图中的单个对话节点定义。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeNodeSpec {
    pub node_id: String,
    pub speaker_id: String,
    pub speaker_name_key: String,
    pub body_key: String,
    pub enter_quest_tags: BTreeSet<String>,
    pub asset_slots: Vec<NarrativeAssetSlotRef>,
    pub choices: Vec<NarrativeChoiceSpec>,
    pub auto_next_node_id: Option<String>,
}

impl NarrativeNodeSpec {
    /// 构造叙事节点定义。
    #[must_use]
    pub fn new(
        node_id: impl Into<String>,
        speaker_id: impl Into<String>,
        speaker_name_key: impl Into<String>,
        body_key: impl Into<String>,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            speaker_id: speaker_id.into(),
            speaker_name_key: speaker_name_key.into(),
            body_key: body_key.into(),
            enter_quest_tags: BTreeSet::new(),
            asset_slots: Vec::new(),
            choices: Vec::new(),
            auto_next_node_id: None,
        }
    }

    /// 添加进入该节点时自动标记的任务标签。
    #[must_use]
    pub fn with_enter_quest_tag(mut self, tag: impl Into<String>) -> Self {
        self.enter_quest_tags.insert(tag.into());
        self
    }

    /// 添加本地化资产变体槽位引用（构建图时自动按 `slot_name` 规范排序）。
    #[must_use]
    pub fn with_asset_slot(mut self, slot: NarrativeAssetSlotRef) -> Self {
        self.asset_slots.push(slot);
        self
    }

    /// 批量添加本地化资产变体槽位引用。
    #[must_use]
    pub fn with_asset_slots(
        mut self,
        slots: impl IntoIterator<Item = NarrativeAssetSlotRef>,
    ) -> Self {
        self.asset_slots.extend(slots);
        self
    }

    /// 添加分支选项。
    #[must_use]
    pub fn with_choice(mut self, choice: NarrativeChoiceSpec) -> Self {
        self.choices.push(choice);
        self
    }

    /// 设置无分支时的默认线性推进目标节点。
    #[must_use]
    pub fn with_auto_next(mut self, next_node_id: impl Into<String>) -> Self {
        self.auto_next_node_id = Some(next_node_id.into());
        self
    }

    fn canonicalize(&mut self) {
        self.asset_slots.sort();
    }
}

/// 声明式叙事图定义（节点按 `BTreeMap` 键确定性存储，插入顺序无关）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeGraphSpec {
    pub graph_id: String,
    pub entry_node_id: String,
    pub nodes: BTreeMap<String, NarrativeNodeSpec>,
}

impl NarrativeGraphSpec {
    /// 构造空叙事图定义。
    #[must_use]
    pub fn new(graph_id: impl Into<String>, entry_node_id: impl Into<String>) -> Self {
        Self {
            graph_id: graph_id.into(),
            entry_node_id: entry_node_id.into(),
            nodes: BTreeMap::new(),
        }
    }

    /// 添加单个节点（内部规范化槽位顺序，确保跨输入顺序确定性）。
    #[must_use]
    pub fn with_node(mut self, mut node: NarrativeNodeSpec) -> Self {
        node.canonicalize();
        self.nodes.insert(node.node_id.clone(), node);
        self
    }

    /// 批量添加节点。
    #[must_use]
    pub fn with_nodes(mut self, nodes: impl IntoIterator<Item = NarrativeNodeSpec>) -> Self {
        for mut node in nodes {
            node.canonicalize();
            self.nodes.insert(node.node_id.clone(), node);
        }
        self
    }

    /// 校验叙事图结构完整性。
    ///
    /// # Errors
    ///
    /// 当图 ID 为空、入口节点不存在、跳转目标悬空或节点内存在重复选项/槽位名时返回
    /// [`NarrativeRuntimeBridgeError::InvalidGraph`]。
    pub fn validate(&self) -> Result<(), NarrativeRuntimeBridgeError> {
        if self.graph_id.trim().is_empty() {
            return Err(NarrativeRuntimeBridgeError::InvalidGraph {
                message: String::from("graph_id must not be empty"),
            });
        }
        if !self.nodes.contains_key(&self.entry_node_id) {
            return Err(NarrativeRuntimeBridgeError::InvalidGraph {
                message: format!("entry node `{}` does not exist", self.entry_node_id),
            });
        }
        for (key, node) in &self.nodes {
            if key != &node.node_id || node.node_id.trim().is_empty() {
                return Err(NarrativeRuntimeBridgeError::InvalidGraph {
                    message: format!("mismatched or empty node_id `{}`", node.node_id),
                });
            }
            let mut seen_slots = BTreeSet::new();
            for slot in &node.asset_slots {
                if slot.slot_name.trim().is_empty() {
                    return Err(NarrativeRuntimeBridgeError::InvalidGraph {
                        message: format!("node `{}` contains empty asset slot_name", node.node_id),
                    });
                }
                if !seen_slots.insert(slot.slot_name.as_str()) {
                    return Err(NarrativeRuntimeBridgeError::InvalidGraph {
                        message: format!(
                            "node `{}` contains duplicate asset slot `{}`",
                            node.node_id, slot.slot_name
                        ),
                    });
                }
            }
            let mut seen_choices = BTreeSet::new();
            for choice in &node.choices {
                if choice.choice_id.trim().is_empty() {
                    return Err(NarrativeRuntimeBridgeError::InvalidGraph {
                        message: format!("node `{}` contains empty choice_id", node.node_id),
                    });
                }
                if !seen_choices.insert(choice.choice_id.as_str()) {
                    return Err(NarrativeRuntimeBridgeError::InvalidGraph {
                        message: format!(
                            "node `{}` contains duplicate choice_id `{}`",
                            node.node_id, choice.choice_id
                        ),
                    });
                }
                if let Some(target) = &choice.next_node_id
                    && !self.nodes.contains_key(target)
                {
                    return Err(NarrativeRuntimeBridgeError::InvalidGraph {
                        message: format!(
                            "node `{}` choice `{}` references missing target `{target}`",
                            node.node_id, choice.choice_id
                        ),
                    });
                }
            }
            if let Some(target) = &node.auto_next_node_id
                && !self.nodes.contains_key(target)
            {
                return Err(NarrativeRuntimeBridgeError::InvalidGraph {
                    message: format!(
                        "node `{}` auto_next_node_id references missing target `{target}`",
                        node.node_id
                    ),
                });
            }
        }
        Ok(())
    }
}

/// 叙事会话运行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum NarrativeSessionStatus {
    #[default]
    Idle,
    Active,
    Completed,
}

impl NarrativeSessionStatus {
    /// 返回规范小写蛇形状态名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Active => "active",
            Self::Completed => "completed",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::Active => 1,
            Self::Completed => 2,
        }
    }

    fn from_str_tag(value: &str) -> Result<Self, NarrativeRuntimeBridgeError> {
        match value {
            "idle" => Ok(Self::Idle),
            "active" => Ok(Self::Active),
            "completed" => Ok(Self::Completed),
            other => Err(parse_err(
                "enum",
                format!("unknown NarrativeSessionStatus `{other}`"),
            )),
        }
    }
}

/// 本地化文本或资产变体解析命中状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NarrativeResolutionStatus {
    Exact,
    Fallback,
    Missing,
}

impl NarrativeResolutionStatus {
    /// 返回规范小写蛇形状态名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Fallback => "fallback",
            Self::Missing => "missing",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Exact => 0,
            Self::Fallback => 1,
            Self::Missing => 2,
        }
    }

    fn from_str_tag(value: &str) -> Result<Self, NarrativeRuntimeBridgeError> {
        match value {
            "exact" => Ok(Self::Exact),
            "fallback" => Ok(Self::Fallback),
            "missing" => Ok(Self::Missing),
            other => Err(parse_err(
                "enum",
                format!("unknown NarrativeResolutionStatus `{other}`"),
            )),
        }
    }
}

/// 解析后的本地化叙事文本条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNarrativeText {
    pub key: String,
    pub text: String,
    pub resolved_locale: Option<String>,
    pub status: NarrativeResolutionStatus,
}

/// 解析后的本地化叙事资产变体引用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNarrativeAssetVariant {
    pub slot_name: String,
    pub logical_path: String,
    pub expected_kind: AssetVariantKind,
    pub status: NarrativeResolutionStatus,
    pub matched_locale: Option<String>,
    pub variant_path: Option<String>,
    pub blake3_hex: Option<String>,
    pub fallback_depth: u64,
}

/// 解析后的叙事分支选项视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNarrativeChoice {
    pub choice_id: String,
    pub label: ResolvedNarrativeText,
    pub next_node_id: Option<String>,
    pub available: bool,
}

/// 活跃叙事节点的确定性本地化投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeNodeProjection {
    pub graph_id: String,
    pub node_id: String,
    pub active_locale: String,
    pub fallback_chain: Vec<String>,
    pub speaker_id: String,
    pub speaker_name: ResolvedNarrativeText,
    pub body: ResolvedNarrativeText,
    pub asset_variants: Vec<ResolvedNarrativeAssetVariant>,
    pub choices: Vec<ResolvedNarrativeChoice>,
    pub projection_digest_hex: String,
}

/// 叙事本地化诊断分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NarrativeDiagnosticKind {
    MissingTextKey,
    FallbackTextKey,
    MissingAssetVariant,
    FallbackAssetVariant,
    AssetVariantKindMismatch,
}

impl NarrativeDiagnosticKind {
    /// 返回规范小写蛇形诊断分类名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingTextKey => "missing_text_key",
            Self::FallbackTextKey => "fallback_text_key",
            Self::MissingAssetVariant => "missing_asset_variant",
            Self::FallbackAssetVariant => "fallback_asset_variant",
            Self::AssetVariantKindMismatch => "asset_variant_kind_mismatch",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::MissingTextKey => 0,
            Self::FallbackTextKey => 1,
            Self::MissingAssetVariant => 2,
            Self::FallbackAssetVariant => 3,
            Self::AssetVariantKindMismatch => 4,
        }
    }

    fn from_str_tag(value: &str) -> Result<Self, NarrativeRuntimeBridgeError> {
        match value {
            "missing_text_key" => Ok(Self::MissingTextKey),
            "fallback_text_key" => Ok(Self::FallbackTextKey),
            "missing_asset_variant" => Ok(Self::MissingAssetVariant),
            "fallback_asset_variant" => Ok(Self::FallbackAssetVariant),
            "asset_variant_kind_mismatch" => Ok(Self::AssetVariantKindMismatch),
            other => Err(parse_err(
                "enum",
                format!("unknown NarrativeDiagnosticKind `{other}`"),
            )),
        }
    }
}

/// 结构化叙事本地化诊断条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NarrativeDiagnosticEntry {
    pub tick: u64,
    pub kind: NarrativeDiagnosticKind,
    pub node_id: String,
    pub target: String,
    pub requested_locale: String,
    pub resolved_locale: Option<String>,
    pub message: String,
}

/// 累计缺失键、回退命中与资产变体诊断统计。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NarrativeDiagnosticStats {
    pub missing_text_keys: u64,
    pub fallback_text_keys: u64,
    pub missing_asset_variants: u64,
    pub fallback_asset_variants: u64,
    pub kind_mismatch_variants: u64,
}

/// 有界叙事会话历史单条记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeHistoryEntry {
    pub sequence: u64,
    pub tick: u64,
    pub node_id: String,
    pub speaker_id: String,
    pub body_key: String,
    pub chosen_choice_id: Option<String>,
    pub locale_at_visit: String,
}

/// 叙事运行时桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeRuntimeBridgeError {
    InvalidLocale {
        locale: String,
        message: String,
    },
    OverlayError {
        message: String,
    },
    InvalidGraph {
        message: String,
    },
    NoActiveSession,
    NodeNotFound {
        node_id: String,
    },
    ChoiceNotFound {
        node_id: String,
        choice_id: String,
    },
    ChoiceLocked {
        node_id: String,
        choice_id: String,
        missing_tags: Vec<String>,
    },
    NoAutoAdvanceTarget {
        node_id: String,
    },
    PieSessionAlreadyActive,
    PieSessionNotActive,
    SerializationFormatError {
        format: String,
        message: String,
    },
}

impl fmt::Display for NarrativeRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLocale { locale, message } => {
                write!(f, "invalid narrative locale `{locale}`: {message}")
            }
            Self::OverlayError { message } => write!(f, "i18n overlay error: {message}"),
            Self::InvalidGraph { message } => write!(f, "invalid narrative graph: {message}"),
            Self::NoActiveSession => write!(f, "no active narrative session"),
            Self::NodeNotFound { node_id } => write!(f, "narrative node `{node_id}` not found"),
            Self::ChoiceNotFound { node_id, choice_id } => {
                write!(f, "choice `{choice_id}` not found on node `{node_id}`")
            }
            Self::ChoiceLocked {
                node_id,
                choice_id,
                missing_tags,
            } => write!(
                f,
                "choice `{choice_id}` on node `{node_id}` is locked; missing tags: [{}]",
                missing_tags.join(", ")
            ),
            Self::NoAutoAdvanceTarget { node_id } => {
                write!(
                    f,
                    "narrative node `{node_id}` has no auto_next_node_id for linear advance"
                )
            }
            Self::PieSessionAlreadyActive => {
                write!(f, "PIE session is already active on narrative bridge")
            }
            Self::PieSessionNotActive => {
                write!(f, "PIE session is not active on narrative bridge")
            }
            Self::SerializationFormatError { format, message } => {
                write!(f, "narrative snapshot {format} parse error: {message}")
            }
        }
    }
}

impl std::error::Error for NarrativeRuntimeBridgeError {}

impl From<I18nOverlayError> for NarrativeRuntimeBridgeError {
    fn from(err: I18nOverlayError) -> Self {
        Self::OverlayError {
            message: err.to_string(),
        }
    }
}

/// 叙事运行态的确定性快照，支持规范化 LF JSON / RON 往返与 `*_into` 复用缓冲导出。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub session_status: NarrativeSessionStatus,
    pub in_pie_session: bool,
    pub active_locale: String,
    pub default_locale: String,
    pub fallback_chain: Vec<String>,
    pub active_graph_id: Option<String>,
    pub current_node_id: Option<String>,
    pub active_speaker_id: Option<String>,
    pub quest_tags: Vec<String>,
    pub visited_nodes: Vec<String>,
    pub active_projection: Option<NarrativeNodeProjection>,
    pub history: Vec<NarrativeHistoryEntry>,
    pub diagnostic_stats: NarrativeDiagnosticStats,
    pub diagnostics: Vec<NarrativeDiagnosticEntry>,
    pub state_digest_hex: String,
    pub snapshot_digest_hex: String,
}

impl NarrativeRuntimeSnapshot {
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

    /// 从规范化 JSON 文本解析叙事运行时快照。
    ///
    /// # Errors
    ///
    /// 当 JSON 语法错误或缺少必需字段时返回 [`NarrativeRuntimeBridgeError::SerializationFormatError`]。
    pub fn from_canonical_json(input: &str) -> Result<Self, NarrativeRuntimeBridgeError> {
        let mut parser = JsonParser::new(input);
        let value = parser.parse_value()?;
        parser.expect_eof()?;
        decode_snapshot_from_value("json", &value)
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

    /// 从规范化 RON 文本解析叙事运行时快照。
    ///
    /// # Errors
    ///
    /// 当 RON 语法错误或缺少必需字段时返回 [`NarrativeRuntimeBridgeError::SerializationFormatError`]。
    pub fn from_canonical_ron(input: &str) -> Result<Self, NarrativeRuntimeBridgeError> {
        let mut parser = RonParser::new(input);
        let value = parser.parse_value()?;
        parser.expect_eof()?;
        decode_snapshot_from_value("ron", &value)
    }
}

#[derive(Debug, Clone)]
struct NarrativePieSnapshot {
    runtime_generation: u64,
    history_sequence: u64,
    active_locale: String,
    fallback_chain: Vec<String>,
    i18n_snapshot: ModI18nOverlaySnapshot,
    variant_catalog: I18nAssetVariantCatalog,
    policy: NarrativeRuntimePolicy,
    session_status: NarrativeSessionStatus,
    active_graph: Option<NarrativeGraphSpec>,
    current_node_id: Option<String>,
    active_speaker_id: Option<String>,
    quest_tags: BTreeSet<String>,
    visited_nodes: BTreeSet<String>,
    active_projection: Option<NarrativeNodeProjection>,
    history: Vec<NarrativeHistoryEntry>,
    diagnostic_stats: NarrativeDiagnosticStats,
    diagnostics: Vec<NarrativeDiagnosticEntry>,
    state_digest_blake3: [u8; 32],
}

/// L3 多语言叙事会话与本地化资产变体运行时桥接器。
#[derive(Debug, Clone)]
pub struct NarrativeRuntimeBridge {
    runtime_generation: u64,
    history_sequence: u64,
    active_locale: String,
    fallback_chain: Vec<String>,
    i18n_snapshot: ModI18nOverlaySnapshot,
    variant_catalog: I18nAssetVariantCatalog,
    policy: NarrativeRuntimePolicy,
    session_status: NarrativeSessionStatus,
    active_graph: Option<NarrativeGraphSpec>,
    current_node_id: Option<String>,
    active_speaker_id: Option<String>,
    quest_tags: BTreeSet<String>,
    visited_nodes: BTreeSet<String>,
    active_projection: Option<NarrativeNodeProjection>,
    history: Vec<NarrativeHistoryEntry>,
    diagnostic_stats: NarrativeDiagnosticStats,
    diagnostics: Vec<NarrativeDiagnosticEntry>,
    state_digest_blake3: [u8; 32],
    pie_snapshot: Option<NarrativePieSnapshot>,
}

impl NarrativeRuntimeBridge {
    /// 使用已合并的多语言词库快照与本地化资产变体目录构造叙事运行时桥接器。
    ///
    /// # Errors
    ///
    /// 当 `active_locale` 不是合法的 BCP-47 标签时返回 [`NarrativeRuntimeBridgeError::InvalidLocale`]。
    pub fn new(
        active_locale: &str,
        i18n_snapshot: ModI18nOverlaySnapshot,
        variant_catalog: I18nAssetVariantCatalog,
        policy: NarrativeRuntimePolicy,
    ) -> Result<Self, NarrativeRuntimeBridgeError> {
        let normalized_locale = normalize_locale_tag(active_locale).map_err(|err| {
            NarrativeRuntimeBridgeError::InvalidLocale {
                locale: active_locale.to_owned(),
                message: err.to_string(),
            }
        })?;
        let fallback_chain =
            build_locale_fallback_chain(&normalized_locale, &i18n_snapshot.default_locale)
                .map_err(|err| NarrativeRuntimeBridgeError::InvalidLocale {
                    locale: normalized_locale.clone(),
                    message: err.to_string(),
                })?;

        let mut bridge = Self {
            runtime_generation: 1,
            history_sequence: 0,
            active_locale: normalized_locale,
            fallback_chain,
            i18n_snapshot,
            variant_catalog,
            policy,
            session_status: NarrativeSessionStatus::Idle,
            active_graph: None,
            current_node_id: None,
            active_speaker_id: None,
            quest_tags: BTreeSet::new(),
            visited_nodes: BTreeSet::new(),
            active_projection: None,
            history: Vec::new(),
            diagnostic_stats: NarrativeDiagnosticStats::default(),
            diagnostics: Vec::new(),
            state_digest_blake3: [0_u8; 32],
            pie_snapshot: None,
        };
        bridge.refresh_state_digest();
        Ok(bridge)
    }

    /// 直接从基础词库、Mod 覆写层（自动按 `(priority, mod_id)` 规范排序）与变体目录构造桥接器。
    ///
    /// # Errors
    ///
    /// 当词库合并失败或语言标签非法时返回 [`NarrativeRuntimeBridgeError`]。
    pub fn from_catalogs(
        active_locale: &str,
        base_catalog: &BaseI18nCatalog,
        mod_overlays: Vec<ModI18nOverlay>,
        merge_options: &I18nMergeOptions,
        variant_catalog: I18nAssetVariantCatalog,
        policy: NarrativeRuntimePolicy,
    ) -> Result<Self, NarrativeRuntimeBridgeError> {
        let mut canonical_overlays = mod_overlays;
        canonical_overlays.sort_by(|a, b| (a.priority, &a.mod_id).cmp(&(b.priority, &b.mod_id)));
        let snapshot = merge_mod_i18n_overlays(base_catalog, &canonical_overlays, merge_options)?;
        Self::new(active_locale, snapshot, variant_catalog, policy)
    }

    /// 返回当前运行态逻辑世代号。
    #[must_use]
    pub const fn runtime_generation(&self) -> u64 {
        self.runtime_generation
    }

    /// 返回当前规范化 BCP-47 激活语言标签。
    #[must_use]
    pub fn active_locale(&self) -> &str {
        &self.active_locale
    }

    /// 返回当前默认兜底语言标签。
    #[must_use]
    pub fn default_locale(&self) -> &str {
        &self.i18n_snapshot.default_locale
    }

    /// 返回当前生效的规范化语言回退链。
    #[must_use]
    pub fn fallback_chain(&self) -> &[String] {
        &self.fallback_chain
    }

    /// 返回当前桥接器策略配置。
    #[must_use]
    pub const fn policy(&self) -> &NarrativeRuntimePolicy {
        &self.policy
    }

    /// 返回当前叙事会话状态。
    #[must_use]
    pub const fn session_status(&self) -> NarrativeSessionStatus {
        self.session_status
    }

    /// 返回当前活跃叙事图 ID。
    #[must_use]
    pub fn active_graph_id(&self) -> Option<&str> {
        self.active_graph
            .as_ref()
            .map(|graph| graph.graph_id.as_str())
    }

    /// 返回当前停留的叙事节点 ID。
    #[must_use]
    pub fn current_node_id(&self) -> Option<&str> {
        self.current_node_id.as_deref()
    }

    /// 返回当前节点说话人 ID。
    #[must_use]
    pub fn active_speaker_id(&self) -> Option<&str> {
        self.active_speaker_id.as_deref()
    }

    /// 返回当前已激活的任务标签集合。
    #[must_use]
    pub const fn quest_tags(&self) -> &BTreeSet<String> {
        &self.quest_tags
    }

    /// 检查是否持有指定任务标签。
    #[must_use]
    pub fn has_quest_tag(&self, tag: &str) -> bool {
        self.quest_tags.contains(tag)
    }

    /// 设置任务标签；若当前存在活跃会话则刷新选项可用性投影。
    pub fn set_quest_tag(&mut self, tick: u64, tag: impl Into<String>) {
        if self.quest_tags.insert(tag.into()) {
            self.runtime_generation = self.runtime_generation.saturating_add(1);
            if self.session_status == NarrativeSessionStatus::Active {
                let _ = self.refresh_active_projection(tick, false);
            }
            self.refresh_state_digest();
        }
    }

    /// 移除任务标签；若当前存在活跃会话则刷新选项可用性投影。
    pub fn remove_quest_tag(&mut self, tick: u64, tag: &str) -> bool {
        let removed = self.quest_tags.remove(tag);
        if removed {
            self.runtime_generation = self.runtime_generation.saturating_add(1);
            if self.session_status == NarrativeSessionStatus::Active {
                let _ = self.refresh_active_projection(tick, false);
            }
            self.refresh_state_digest();
        }
        removed
    }

    /// 返回当前活跃叙事节点投影。
    #[must_use]
    pub const fn active_projection(&self) -> Option<&NarrativeNodeProjection> {
        self.active_projection.as_ref()
    }

    /// 返回有界叙事会话历史记录切片。
    #[must_use]
    pub fn history(&self) -> &[NarrativeHistoryEntry] {
        &self.history
    }

    /// 返回累计缺键/回退/类型失配诊断统计。
    #[must_use]
    pub const fn diagnostic_stats(&self) -> &NarrativeDiagnosticStats {
        &self.diagnostic_stats
    }

    /// 返回记录的结构化诊断条目切片。
    #[must_use]
    pub fn diagnostics(&self) -> &[NarrativeDiagnosticEntry] {
        &self.diagnostics
    }

    /// 返回域隔离 BLAKE3 状态指纹（32 字节）。
    #[must_use]
    pub const fn state_digest_blake3(&self) -> [u8; 32] {
        self.state_digest_blake3
    }

    /// 返回域隔离 BLAKE3 状态指纹（64 字符小写十六进制）。
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    /// 当前是否处于 PIE 隔离会话中。
    #[must_use]
    pub const fn is_in_pie_session(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    /// 显式进入 PIE 隔离会话，捕获进入前完整叙事状态快照并返回进入前状态指纹。
    ///
    /// # Errors
    ///
    /// 若已处于 PIE 会话中则返回 [`NarrativeRuntimeBridgeError::PieSessionAlreadyActive`]。
    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], NarrativeRuntimeBridgeError> {
        if self.pie_snapshot.is_some() {
            return Err(NarrativeRuntimeBridgeError::PieSessionAlreadyActive);
        }
        let pre_pie = self.state_digest_blake3;
        self.capture_pie_snapshot();
        Ok(pre_pie)
    }

    /// 显式退出 PIE 隔离会话，零残留恢复进入前叙事状态、语言覆盖、任务标签、诊断与指纹。
    ///
    /// # Errors
    ///
    /// 若当前不在 PIE 会话中则返回 [`NarrativeRuntimeBridgeError::PieSessionNotActive`]。
    pub fn exit_pie_session(&mut self) -> Result<[u8; 32], NarrativeRuntimeBridgeError> {
        if self.pie_snapshot.is_none() {
            return Err(NarrativeRuntimeBridgeError::PieSessionNotActive);
        }
        self.restore_pie_snapshot();
        Ok(self.state_digest_blake3)
    }

    /// 启动新的叙事会话并解析入口节点投影。
    ///
    /// # Errors
    ///
    /// 当叙事图校验失败时返回 [`NarrativeRuntimeBridgeError::InvalidGraph`]。
    pub fn start_session(
        &mut self,
        tick: u64,
        graph: NarrativeGraphSpec,
    ) -> Result<NarrativeNodeProjection, NarrativeRuntimeBridgeError> {
        graph.validate()?;
        let entry_id = graph.entry_node_id.clone();
        self.active_graph = Some(graph);
        self.session_status = NarrativeSessionStatus::Active;
        self.current_node_id = Some(entry_id.clone());
        self.visited_nodes.clear();
        self.enter_current_node(tick)
    }

    /// 在当前活跃节点上选择一个分支选项，更新任务标签、记录有界历史并推进到目标节点（或结束会话）。
    ///
    /// # Errors
    ///
    /// 当无活跃会话、选项不存在或前置任务标签未满足时返回相应 [`NarrativeRuntimeBridgeError`]。
    pub fn select_choice(
        &mut self,
        tick: u64,
        choice_id: &str,
    ) -> Result<Option<NarrativeNodeProjection>, NarrativeRuntimeBridgeError> {
        if self.session_status != NarrativeSessionStatus::Active {
            return Err(NarrativeRuntimeBridgeError::NoActiveSession);
        }
        let current_id = self
            .current_node_id
            .clone()
            .ok_or(NarrativeRuntimeBridgeError::NoActiveSession)?;
        let (body_key, speaker_id, choice) = {
            let graph = self
                .active_graph
                .as_ref()
                .ok_or(NarrativeRuntimeBridgeError::NoActiveSession)?;
            let node = graph.nodes.get(&current_id).ok_or_else(|| {
                NarrativeRuntimeBridgeError::NodeNotFound {
                    node_id: current_id.clone(),
                }
            })?;
            let found = node
                .choices
                .iter()
                .find(|c| c.choice_id == choice_id)
                .cloned()
                .ok_or_else(|| NarrativeRuntimeBridgeError::ChoiceNotFound {
                    node_id: current_id.clone(),
                    choice_id: choice_id.to_owned(),
                })?;
            (node.body_key.clone(), node.speaker_id.clone(), found)
        };

        let missing_tags: Vec<String> = choice
            .required_quest_tags
            .iter()
            .filter(|tag| !self.quest_tags.contains(tag.as_str()))
            .cloned()
            .collect();
        if !missing_tags.is_empty() {
            return Err(NarrativeRuntimeBridgeError::ChoiceLocked {
                node_id: current_id,
                choice_id: choice_id.to_owned(),
                missing_tags,
            });
        }

        self.push_history_entry(
            tick,
            &current_id,
            &speaker_id,
            &body_key,
            Some(choice.choice_id.clone()),
        );

        for tag in &choice.clear_quest_tags {
            self.quest_tags.remove(tag);
        }
        for tag in &choice.grant_quest_tags {
            self.quest_tags.insert(tag.clone());
        }

        match choice.next_node_id {
            Some(next_id) => {
                self.current_node_id = Some(next_id);
                let proj = self.enter_current_node(tick)?;
                Ok(Some(proj))
            }
            None => {
                self.complete_session();
                Ok(None)
            }
        }
    }

    /// 沿当前节点的 `auto_next_node_id` 执行线性对话推进。
    ///
    /// # Errors
    ///
    /// 当无活跃会话或当前节点未配置 `auto_next_node_id` 时返回错误。
    pub fn advance_linear(
        &mut self,
        tick: u64,
    ) -> Result<Option<NarrativeNodeProjection>, NarrativeRuntimeBridgeError> {
        if self.session_status != NarrativeSessionStatus::Active {
            return Err(NarrativeRuntimeBridgeError::NoActiveSession);
        }
        let current_id = self
            .current_node_id
            .clone()
            .ok_or(NarrativeRuntimeBridgeError::NoActiveSession)?;
        let (body_key, speaker_id, next_id) = {
            let graph = self
                .active_graph
                .as_ref()
                .ok_or(NarrativeRuntimeBridgeError::NoActiveSession)?;
            let node = graph.nodes.get(&current_id).ok_or_else(|| {
                NarrativeRuntimeBridgeError::NodeNotFound {
                    node_id: current_id.clone(),
                }
            })?;
            let next = node.auto_next_node_id.clone().ok_or_else(|| {
                NarrativeRuntimeBridgeError::NoAutoAdvanceTarget {
                    node_id: current_id.clone(),
                }
            })?;
            (node.body_key.clone(), node.speaker_id.clone(), next)
        };

        self.push_history_entry(tick, &current_id, &speaker_id, &body_key, None);
        self.current_node_id = Some(next_id);
        let proj = self.enter_current_node(tick, None)?;
        Ok(Some(proj))
    }

    /// 显式结束当前叙事会话并保留任务标签与历史。
    pub fn end_session(&mut self) {
        self.complete_session();
    }

    /// 实时切换当前激活语言并原子刷新活跃叙事投影，且完全保留当前对话节点与历史进度。
    ///
    /// 若目标语言标签非法，原子拒绝切换并保持原有激活语言、投影与指纹零污染。
    ///
    /// # Errors
    ///
    /// 当 `requested_locale` 不是合法 BCP-47 标签时返回 [`NarrativeRuntimeBridgeError::InvalidLocale`]。
    pub fn switch_locale(
        &mut self,
        tick: u64,
        requested_locale: &str,
    ) -> Result<Option<NarrativeNodeProjection>, NarrativeRuntimeBridgeError> {
        let normalized = normalize_locale_tag(requested_locale).map_err(|err| {
            NarrativeRuntimeBridgeError::InvalidLocale {
                locale: requested_locale.to_owned(),
                message: err.to_string(),
            }
        })?;
        let new_chain =
            build_locale_fallback_chain(&normalized, &self.i18n_snapshot.default_locale).map_err(
                |err| NarrativeRuntimeBridgeError::InvalidLocale {
                    locale: normalized.clone(),
                    message: err.to_string(),
                },
            )?;

        self.active_locale = normalized;
        self.fallback_chain = new_chain;
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let refreshed = if self.session_status == NarrativeSessionStatus::Active {
            self.refresh_active_projection(tick, true)?
        } else {
            None
        };
        self.refresh_state_digest();
        Ok(refreshed)
    }

    /// 热更新多语言词库快照并原子刷新活跃叙事投影，保持当前对话进度不变。
    ///
    /// # Errors
    ///
    /// 当新词库默认语言无法构建有效回退链时返回 [`NarrativeRuntimeBridgeError::InvalidLocale`]。
    pub fn update_i18n_snapshot(
        &mut self,
        tick: u64,
        snapshot: ModI18nOverlaySnapshot,
    ) -> Result<Option<NarrativeNodeProjection>, NarrativeRuntimeBridgeError> {
        let new_chain = build_locale_fallback_chain(&self.active_locale, &snapshot.default_locale)
            .map_err(|err| NarrativeRuntimeBridgeError::InvalidLocale {
                locale: self.active_locale.clone(),
                message: err.to_string(),
            })?;
        self.i18n_snapshot = snapshot;
        self.fallback_chain = new_chain;
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let refreshed = if self.session_status == NarrativeSessionStatus::Active {
            self.refresh_active_projection(tick, true)?
        } else {
            None
        };
        self.refresh_state_digest();
        Ok(refreshed)
    }

    /// 热更新本地化资产变体目录并原子刷新活跃叙事投影，保持当前对话进度不变。
    ///
    /// # Errors
    ///
    /// 当当前节点在活跃图中不可用时返回错误。
    pub fn update_variant_catalog(
        &mut self,
        tick: u64,
        catalog: I18nAssetVariantCatalog,
    ) -> Result<Option<NarrativeNodeProjection>, NarrativeRuntimeBridgeError> {
        self.variant_catalog = catalog;
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let refreshed = if self.session_status == NarrativeSessionStatus::Active {
            self.refresh_active_projection(tick, true)?
        } else {
            None
        };
        self.refresh_state_digest();
        Ok(refreshed)
    }

    /// 导出完整确定性叙事运行时快照。
    #[must_use]
    pub fn export_snapshot(&self) -> NarrativeRuntimeSnapshot {
        let state_digest_hex = hash_to_hex(&self.state_digest_blake3);
        let mut snapshot = NarrativeRuntimeSnapshot {
            schema_version: NARRATIVE_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            session_status: self.session_status,
            in_pie_session: self.is_in_pie_session(),
            active_locale: self.active_locale.clone(),
            default_locale: self.i18n_snapshot.default_locale.clone(),
            fallback_chain: self.fallback_chain.clone(),
            active_graph_id: self.active_graph_id().map(str::to_owned),
            current_node_id: self.current_node_id.clone(),
            active_speaker_id: self.active_speaker_id.clone(),
            quest_tags: self.quest_tags.iter().cloned().collect(),
            visited_nodes: self.visited_nodes.iter().cloned().collect(),
            active_projection: self.active_projection.clone(),
            history: self.history.clone(),
            diagnostic_stats: self.diagnostic_stats,
            diagnostics: self.diagnostics.clone(),
            state_digest_hex,
            snapshot_digest_hex: String::new(),
        };
        let digest = compute_snapshot_digest(&snapshot);
        snapshot.snapshot_digest_hex = hash_to_hex(&digest);
        snapshot
    }

    /// 复用目标缓冲区导出规范化 LF JSON 快照。
    pub fn export_canonical_json_into(&self, out: &mut String, pretty: bool) {
        self.export_snapshot().to_canonical_json_into(out, pretty);
    }

    /// 导出规范化 LF JSON 快照。
    #[must_use]
    pub fn export_canonical_json(&self, pretty: bool) -> String {
        self.export_snapshot().to_canonical_json(pretty)
    }

    /// 复用目标缓冲区导出规范化 LF RON 快照。
    pub fn export_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        self.export_snapshot().to_canonical_ron_into(out, pretty);
    }

    /// 导出规范化 LF RON 快照。
    #[must_use]
    pub fn export_canonical_ron(&self, pretty: bool) -> String {
        self.export_snapshot().to_canonical_ron(pretty)
    }

    fn enter_current_node(
        &mut self,
        tick: u64,
    ) -> Result<NarrativeNodeProjection, NarrativeRuntimeBridgeError> {
        let node_id = self
            .current_node_id
            .clone()
            .ok_or(NarrativeRuntimeBridgeError::NoActiveSession)?;
        let (speaker_id, enter_tags) = {
            let graph = self
                .active_graph
                .as_ref()
                .ok_or(NarrativeRuntimeBridgeError::NoActiveSession)?;
            let node = graph.nodes.get(&node_id).ok_or_else(|| {
                NarrativeRuntimeBridgeError::NodeNotFound {
                    node_id: node_id.clone(),
                }
            })?;
            (node.speaker_id.clone(), node.enter_quest_tags.clone())
        };

        self.active_speaker_id = Some(speaker_id);
        self.visited_nodes.insert(node_id);
        for tag in enter_tags {
            self.quest_tags.insert(tag);
        }
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let projection = self
            .refresh_active_projection(tick, true)?
            .ok_or(NarrativeRuntimeBridgeError::NoActiveSession)?;
        self.refresh_state_digest();
        Ok(projection)
    }

    fn complete_session(&mut self) {
        self.session_status = NarrativeSessionStatus::Completed;
        self.current_node_id = None;
        self.active_speaker_id = None;
        self.active_projection = None;
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.refresh_state_digest();
    }

    fn refresh_active_projection(
        &mut self,
        tick: u64,
        record_diagnostics: bool,
    ) -> Result<Option<NarrativeNodeProjection>, NarrativeRuntimeBridgeError> {
        let Some(node_id) = self.current_node_id.clone() else {
            self.active_projection = None;
            return Ok(None);
        };
        let (graph_id, node) = {
            let Some(graph) = self.active_graph.as_ref() else {
                self.active_projection = None;
                return Ok(None);
            };
            let node = graph.nodes.get(&node_id).cloned().ok_or_else(|| {
                NarrativeRuntimeBridgeError::NodeNotFound {
                    node_id: node_id.clone(),
                }
            })?;
            (graph.graph_id.clone(), node)
        };

        let mut new_diagnostics = Vec::new();
        let speaker_name = self.resolve_text_key(
            tick,
            &node.node_id,
            &node.speaker_name_key,
            record_diagnostics,
            &mut new_diagnostics,
        );
        let body = self.resolve_text_key(
            tick,
            &node.node_id,
            &node.body_key,
            record_diagnostics,
            &mut new_diagnostics,
        );

        let mut asset_variants = Vec::with_capacity(node.asset_slots.len());
        for slot in &node.asset_slots {
            let resolved = self.resolve_asset_slot(
                tick,
                &node.node_id,
                slot,
                record_diagnostics,
                &mut new_diagnostics,
            );
            asset_variants.push(resolved);
        }

        let mut choices = Vec::with_capacity(node.choices.len());
        for choice in &node.choices {
            let label = self.resolve_text_key(
                tick,
                &node.node_id,
                &choice.label_key,
                record_diagnostics,
                &mut new_diagnostics,
            );
            let available = choice
                .required_quest_tags
                .iter()
                .all(|tag| self.quest_tags.contains(tag));
            choices.push(ResolvedNarrativeChoice {
                choice_id: choice.choice_id.clone(),
                label,
                next_node_id: choice.next_node_id.clone(),
                available,
            });
        }

        if record_diagnostics {
            for diag in new_diagnostics {
                self.push_diagnostic(diag);
            }
        }

        let mut projection = NarrativeNodeProjection {
            graph_id,
            node_id: node.node_id,
            active_locale: self.active_locale.clone(),
            fallback_chain: self.fallback_chain.clone(),
            speaker_id: node.speaker_id,
            speaker_name,
            body,
            asset_variants,
            choices,
            projection_digest_hex: String::new(),
        };
        let digest = compute_projection_digest(&projection);
        projection.projection_digest_hex = hash_to_hex(&digest);
        self.active_projection = Some(projection.clone());
        Ok(Some(projection))
    }

    fn resolve_text_key(
        &mut self,
        tick: u64,
        node_id: &str,
        key: &str,
        record_diagnostics: bool,
        diag_out: &mut Vec<NarrativeDiagnosticEntry>,
    ) -> ResolvedNarrativeText {
        match self.i18n_snapshot.resolve(&self.active_locale, key) {
            Ok(Some(found)) => {
                if found.used_fallback {
                    if record_diagnostics {
                        self.diagnostic_stats.fallback_text_keys =
                            self.diagnostic_stats.fallback_text_keys.saturating_add(1);
                        if self.policy.record_fallback_diagnostics {
                            diag_out.push(NarrativeDiagnosticEntry {
                                tick,
                                kind: NarrativeDiagnosticKind::FallbackTextKey,
                                node_id: node_id.to_owned(),
                                target: key.to_owned(),
                                requested_locale: self.active_locale.clone(),
                                resolved_locale: Some(found.resolved_locale.clone()),
                                message: format!(
                                    "text key `{key}` fell back from `{}` to `{}`",
                                    self.active_locale, found.resolved_locale
                                ),
                            });
                        }
                    }
                    ResolvedNarrativeText {
                        key: key.to_owned(),
                        text: found.value,
                        resolved_locale: Some(found.resolved_locale),
                        status: NarrativeResolutionStatus::Fallback,
                    }
                } else {
                    ResolvedNarrativeText {
                        key: key.to_owned(),
                        text: found.value,
                        resolved_locale: Some(found.resolved_locale),
                        status: NarrativeResolutionStatus::Exact,
                    }
                }
            }
            Ok(None) | Err(_) => {
                if record_diagnostics {
                    self.diagnostic_stats.missing_text_keys =
                        self.diagnostic_stats.missing_text_keys.saturating_add(1);
                    diag_out.push(NarrativeDiagnosticEntry {
                        tick,
                        kind: NarrativeDiagnosticKind::MissingTextKey,
                        node_id: node_id.to_owned(),
                        target: key.to_owned(),
                        requested_locale: self.active_locale.clone(),
                        resolved_locale: None,
                        message: format!(
                            "missing text key `{key}` for locale `{}`",
                            self.active_locale
                        ),
                    });
                }
                ResolvedNarrativeText {
                    key: key.to_owned(),
                    text: format!("{}:{key}", self.policy.missing_text_marker),
                    resolved_locale: None,
                    status: NarrativeResolutionStatus::Missing,
                }
            }
        }
    }

    fn resolve_asset_slot(
        &mut self,
        tick: u64,
        node_id: &str,
        slot: &NarrativeAssetSlotRef,
        record_diagnostics: bool,
        diag_out: &mut Vec<NarrativeDiagnosticEntry>,
    ) -> ResolvedNarrativeAssetVariant {
        let resolver = I18nAssetVariantResolver::new(&self.variant_catalog);
        let chain_refs: Vec<&str> = self.fallback_chain.iter().map(String::as_str).collect();
        match resolver.resolve(&slot.logical_path, &chain_refs, self.policy.variant_policy) {
            Ok(resolution) => {
                if resolution.kind != slot.expected_kind && record_diagnostics {
                    self.diagnostic_stats.kind_mismatch_variants = self
                        .diagnostic_stats
                        .kind_mismatch_variants
                        .saturating_add(1);
                    diag_out.push(NarrativeDiagnosticEntry {
                        tick,
                        kind: NarrativeDiagnosticKind::AssetVariantKindMismatch,
                        node_id: node_id.to_owned(),
                        target: format!("{}:{}", slot.slot_name, slot.logical_path),
                        requested_locale: self.active_locale.clone(),
                        resolved_locale: Some(resolution.matched_locale.clone()),
                        message: format!(
                            "asset variant `{}` expected {:?} but resolved {:?}",
                            slot.logical_path, slot.expected_kind, resolution.kind
                        ),
                    });
                }
                let status = if resolution.used_fallback {
                    if record_diagnostics {
                        self.diagnostic_stats.fallback_asset_variants = self
                            .diagnostic_stats
                            .fallback_asset_variants
                            .saturating_add(1);
                        if self.policy.record_fallback_diagnostics {
                            diag_out.push(NarrativeDiagnosticEntry {
                                tick,
                                kind: NarrativeDiagnosticKind::FallbackAssetVariant,
                                node_id: node_id.to_owned(),
                                target: format!("{}:{}", slot.slot_name, slot.logical_path),
                                requested_locale: self.active_locale.clone(),
                                resolved_locale: Some(resolution.matched_locale.clone()),
                                message: format!(
                                    "asset variant `{}` fell back from `{}` to `{}` (depth={})",
                                    slot.logical_path,
                                    self.active_locale,
                                    resolution.matched_locale,
                                    resolution.fallback_depth
                                ),
                            });
                        }
                    }
                    NarrativeResolutionStatus::Fallback
                } else {
                    NarrativeResolutionStatus::Exact
                };
                ResolvedNarrativeAssetVariant {
                    slot_name: slot.slot_name.clone(),
                    logical_path: slot.logical_path.clone(),
                    expected_kind: slot.expected_kind,
                    status,
                    matched_locale: Some(resolution.matched_locale),
                    variant_path: Some(resolution.variant_path),
                    blake3_hex: Some(resolution.blake3_hex),
                    fallback_depth: resolution.fallback_depth as u64,
                }
            }
            Err(err) => {
                if record_diagnostics {
                    self.diagnostic_stats.missing_asset_variants = self
                        .diagnostic_stats
                        .missing_asset_variants
                        .saturating_add(1);
                    let detail = match err {
                        I18nAssetVariantError::VariantNotFound { .. } => format!(
                            "missing {:?} variant for `{}` under locale `{}`",
                            slot.expected_kind, slot.logical_path, self.active_locale
                        ),
                        other => {
                            format!("asset variant error for `{}`: {other}", slot.logical_path)
                        }
                    };
                    diag_out.push(NarrativeDiagnosticEntry {
                        tick,
                        kind: NarrativeDiagnosticKind::MissingAssetVariant,
                        node_id: node_id.to_owned(),
                        target: format!("{}:{}", slot.slot_name, slot.logical_path),
                        requested_locale: self.active_locale.clone(),
                        resolved_locale: None,
                        message: detail,
                    });
                }
                ResolvedNarrativeAssetVariant {
                    slot_name: slot.slot_name.clone(),
                    logical_path: slot.logical_path.clone(),
                    expected_kind: slot.expected_kind,
                    status: NarrativeResolutionStatus::Missing,
                    matched_locale: None,
                    variant_path: None,
                    blake3_hex: None,
                    fallback_depth: 0,
                }
            }
        }
    }

    fn push_history_entry(
        &mut self,
        tick: u64,
        node_id: &str,
        speaker_id: &str,
        body_key: &str,
        chosen_choice_id: Option<String>,
    ) {
        self.history_sequence = self.history_sequence.saturating_add(1);
        if self.policy.max_history_len == 0 {
            self.history.clear();
            return;
        }
        self.history.push(NarrativeHistoryEntry {
            sequence: self.history_sequence,
            tick,
            node_id: node_id.to_owned(),
            speaker_id: speaker_id.to_owned(),
            body_key: body_key.to_owned(),
            chosen_choice_id,
            locale_at_visit: self.active_locale.clone(),
        });
        if self.history.len() > self.policy.max_history_len {
            let excess = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..excess);
        }
    }

    fn push_diagnostic(&mut self, entry: NarrativeDiagnosticEntry) {
        if self.policy.max_history_len == 0 {
            self.diagnostics.clear();
            return;
        }
        let max_diag = self.policy.max_history_len.saturating_mul(4);
        self.diagnostics.push(entry);
        if self.diagnostics.len() > max_diag {
            let excess = self.diagnostics.len() - max_diag;
            self.diagnostics.drain(0..excess);
        }
    }

    fn refresh_state_digest(&mut self) {
        self.state_digest_blake3 = compute_runtime_state_digest(self);
    }
}

impl PieParticipant for NarrativeRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        NARRATIVE_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(NarrativePieSnapshot {
            runtime_generation: self.runtime_generation,
            history_sequence: self.history_sequence,
            active_locale: self.active_locale.clone(),
            fallback_chain: self.fallback_chain.clone(),
            i18n_snapshot: self.i18n_snapshot.clone(),
            variant_catalog: self.variant_catalog.clone(),
            policy: self.policy.clone(),
            session_status: self.session_status,
            active_graph: self.active_graph.clone(),
            current_node_id: self.current_node_id.clone(),
            active_speaker_id: self.active_speaker_id.clone(),
            quest_tags: self.quest_tags.clone(),
            visited_nodes: self.visited_nodes.clone(),
            active_projection: self.active_projection.clone(),
            history: self.history.clone(),
            diagnostic_stats: self.diagnostic_stats,
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
        });
    }

    fn reset_pie_state(&mut self) {
        if let Some(saved) = self.pie_snapshot.as_ref() {
            self.runtime_generation = saved.runtime_generation;
            self.history_sequence = saved.history_sequence;
            self.active_locale = saved.active_locale.clone();
            self.fallback_chain = saved.fallback_chain.clone();
            self.i18n_snapshot = saved.i18n_snapshot.clone();
            self.variant_catalog = saved.variant_catalog.clone();
            self.policy = saved.policy.clone();
            self.session_status = saved.session_status;
            self.active_graph = saved.active_graph.clone();
            self.current_node_id = saved.current_node_id.clone();
            self.active_speaker_id = saved.active_speaker_id.clone();
            self.quest_tags = saved.quest_tags.clone();
            self.visited_nodes = saved.visited_nodes.clone();
            self.active_projection = saved.active_projection.clone();
            self.history = saved.history.clone();
            self.diagnostic_stats = saved.diagnostic_stats;
            self.diagnostics = saved.diagnostics.clone();
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.runtime_generation = saved.runtime_generation;
            self.history_sequence = saved.history_sequence;
            self.active_locale = saved.active_locale;
            self.fallback_chain = saved.fallback_chain;
            self.i18n_snapshot = saved.i18n_snapshot;
            self.variant_catalog = saved.variant_catalog;
            self.policy = saved.policy;
            self.session_status = saved.session_status;
            self.active_graph = saved.active_graph;
            self.current_node_id = saved.current_node_id;
            self.active_speaker_id = saved.active_speaker_id;
            self.quest_tags = saved.quest_tags;
            self.visited_nodes = saved.visited_nodes;
            self.active_projection = saved.active_projection;
            self.history = saved.history;
            self.diagnostic_stats = saved.diagnostic_stats;
            self.diagnostics = saved.diagnostics;
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest_blake3
    }
}

// ============================================================================
// Domain-Separated Deterministic BLAKE3 Digests
// ============================================================================

fn compute_projection_digest(proj: &NarrativeNodeProjection) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_BRIDGE_PROJECTION_DIGEST_DOMAIN);
    hasher.write_u32(NARRATIVE_BRIDGE_SCHEMA_VERSION);
    hash_str(&mut hasher, &proj.graph_id);
    hash_str(&mut hasher, &proj.node_id);
    hash_str(&mut hasher, &proj.active_locale);
    hash_str_slice(&mut hasher, &proj.fallback_chain);
    hash_str(&mut hasher, &proj.speaker_id);
    hash_resolved_text(&mut hasher, &proj.speaker_name);
    hash_resolved_text(&mut hasher, &proj.body);
    hasher.write_u64(proj.asset_variants.len() as u64);
    for variant in &proj.asset_variants {
        hash_resolved_variant(&mut hasher, variant);
    }
    hasher.write_u64(proj.choices.len() as u64);
    for choice in &proj.choices {
        hash_str(&mut hasher, &choice.choice_id);
        hash_resolved_text(&mut hasher, &choice.label);
        hash_opt_str(&mut hasher, choice.next_node_id.as_deref());
        hasher.write_bool(choice.available);
    }
    hasher.finalize()
}

fn compute_runtime_state_digest(bridge: &NarrativeRuntimeBridge) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_BRIDGE_STATE_DIGEST_DOMAIN);
    hasher.write_u32(NARRATIVE_BRIDGE_SCHEMA_VERSION);
    hasher.write_u64(bridge.runtime_generation);
    hasher.write_u64(bridge.history_sequence);
    hasher.write_bytes(&[bridge.session_status.tag()]);
    hash_str(&mut hasher, &bridge.active_locale);
    hash_str(&mut hasher, &bridge.i18n_snapshot.default_locale);
    hash_str_slice(&mut hasher, &bridge.fallback_chain);
    hasher.write_bytes(&bridge.i18n_snapshot.snapshot_digest_blake3);
    hasher.write_bytes(&bridge.variant_catalog.catalog_digest_blake3);
    hash_str(&mut hasher, bridge.policy.variant_policy.as_str());
    hash_str(&mut hasher, &bridge.policy.missing_text_marker);
    hasher.write_u64(bridge.policy.max_history_len as u64);
    hasher.write_bool(bridge.policy.record_fallback_diagnostics);
    hash_opt_str(&mut hasher, bridge.active_graph_id());
    hash_opt_str(&mut hasher, bridge.current_node_id.as_deref());
    hash_opt_str(&mut hasher, bridge.active_speaker_id.as_deref());

    hasher.write_u64(bridge.quest_tags.len() as u64);
    for tag in &bridge.quest_tags {
        hash_str(&mut hasher, tag);
    }
    hasher.write_u64(bridge.visited_nodes.len() as u64);
    for node in &bridge.visited_nodes {
        hash_str(&mut hasher, node);
    }
    match &bridge.active_projection {
        Some(proj) => {
            hasher.write_bool(true);
            hash_str(&mut hasher, &proj.projection_digest_hex);
        }
        None => hasher.write_bool(false),
    }
    hasher.write_u64(bridge.history.len() as u64);
    for item in &bridge.history {
        hash_history_entry(&mut hasher, item);
    }
    hash_diagnostic_stats(&mut hasher, &bridge.diagnostic_stats);
    hasher.write_u64(bridge.diagnostics.len() as u64);
    for diag in &bridge.diagnostics {
        hash_diagnostic_entry(&mut hasher, diag);
    }
    hasher.finalize()
}

fn compute_snapshot_digest(snap: &NarrativeRuntimeSnapshot) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
    hasher.write_u32(snap.schema_version);
    hasher.write_u64(snap.runtime_generation);
    hasher.write_bytes(&[snap.session_status.tag()]);
    hasher.write_bool(snap.in_pie_session);
    hash_str(&mut hasher, &snap.active_locale);
    hash_str(&mut hasher, &snap.default_locale);
    hash_str_slice(&mut hasher, &snap.fallback_chain);
    hash_opt_str(&mut hasher, snap.active_graph_id.as_deref());
    hash_opt_str(&mut hasher, snap.current_node_id.as_deref());
    hash_opt_str(&mut hasher, snap.active_speaker_id.as_deref());
    hash_str_slice(&mut hasher, &snap.quest_tags);
    hash_str_slice(&mut hasher, &snap.visited_nodes);
    match &snap.active_projection {
        Some(proj) => {
            hasher.write_bool(true);
            hash_str(&mut hasher, &proj.projection_digest_hex);
        }
        None => hasher.write_bool(false),
    }
    hasher.write_u64(snap.history.len() as u64);
    for item in &snap.history {
        hash_history_entry(&mut hasher, item);
    }
    hash_diagnostic_stats(&mut hasher, &snap.diagnostic_stats);
    hasher.write_u64(snap.diagnostics.len() as u64);
    for diag in &snap.diagnostics {
        hash_diagnostic_entry(&mut hasher, diag);
    }
    hash_str(&mut hasher, &snap.state_digest_hex);
    hasher.finalize()
}

fn hash_str(hasher: &mut Blake3Hasher, value: &str) {
    hasher.write_u64(value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hash_str(hasher, v);
        }
        None => hasher.write_bool(false),
    }
}

fn hash_str_slice(hasher: &mut Blake3Hasher, values: &[String]) {
    hasher.write_u64(values.len() as u64);
    for v in values {
        hash_str(hasher, v);
    }
}

fn hash_resolved_text(hasher: &mut Blake3Hasher, text: &ResolvedNarrativeText) {
    hash_str(hasher, &text.key);
    hash_str(hasher, &text.text);
    hash_opt_str(hasher, text.resolved_locale.as_deref());
    hasher.write_bytes(&[text.status.tag()]);
}

fn hash_resolved_variant(hasher: &mut Blake3Hasher, variant: &ResolvedNarrativeAssetVariant) {
    hash_str(hasher, &variant.slot_name);
    hash_str(hasher, &variant.logical_path);
    hash_str(hasher, variant.expected_kind.as_str());
    hasher.write_bytes(&[variant.status.tag()]);
    hash_opt_str(hasher, variant.matched_locale.as_deref());
    hash_opt_str(hasher, variant.variant_path.as_deref());
    hash_opt_str(hasher, variant.blake3_hex.as_deref());
    hasher.write_u64(variant.fallback_depth);
}

fn hash_history_entry(hasher: &mut Blake3Hasher, entry: &NarrativeHistoryEntry) {
    hasher.write_u64(entry.sequence);
    hasher.write_u64(entry.tick);
    hash_str(hasher, &entry.node_id);
    hash_str(hasher, &entry.speaker_id);
    hash_str(hasher, &entry.body_key);
    hash_opt_str(hasher, entry.chosen_choice_id.as_deref());
    hash_str(hasher, &entry.locale_at_visit);
}

fn hash_diagnostic_stats(hasher: &mut Blake3Hasher, stats: &NarrativeDiagnosticStats) {
    hasher.write_u64(stats.missing_text_keys);
    hasher.write_u64(stats.fallback_text_keys);
    hasher.write_u64(stats.missing_asset_variants);
    hasher.write_u64(stats.fallback_asset_variants);
    hasher.write_u64(stats.kind_mismatch_variants);
}

fn hash_diagnostic_entry(hasher: &mut Blake3Hasher, diag: &NarrativeDiagnosticEntry) {
    hasher.write_u64(diag.tick);
    hasher.write_bytes(&[diag.kind.tag()]);
    hash_str(hasher, &diag.node_id);
    hash_str(hasher, &diag.target);
    hash_str(hasher, &diag.requested_locale);
    hash_opt_str(hasher, diag.resolved_locale.as_deref());
    hash_str(hasher, &diag.message);
}

// ============================================================================
// Canonical LF JSON & RON Writers (zero external dependencies)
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
        write_escaped_quoted_str(self.out, value);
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

    fn write_str_array(&mut self, values: &[String]) {
        self.write_array(|arr| {
            for item in values {
                arr.item(|w| w.write_str(item));
            }
        });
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
        write_escaped_quoted_str(self.out, value);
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

    fn write_str_list(&mut self, values: &[String]) {
        self.write_list(|list| {
            for item in values {
                list.item(|w| w.write_str(item));
            }
        });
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

fn write_escaped_quoted_str(out: &mut String, value: &str) {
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

fn write_resolved_text_json(writer: &mut JsonWriter<'_>, text: &ResolvedNarrativeText) {
    writer.write_object(|obj| {
        obj.field("key", |w| w.write_str(&text.key));
        obj.field("text", |w| w.write_str(&text.text));
        obj.field("resolved_locale", |w| {
            w.write_opt_str(text.resolved_locale.as_deref())
        });
        obj.field("status", |w| w.write_str(text.status.as_str()));
    });
}

fn write_resolved_text_ron(writer: &mut RonWriter<'_>, text: &ResolvedNarrativeText) {
    writer.write_struct(|st| {
        st.field("key", |w| w.write_str(&text.key));
        st.field("text", |w| w.write_str(&text.text));
        st.field("resolved_locale", |w| {
            w.write_opt_str(text.resolved_locale.as_deref())
        });
        st.field("status", |w| w.write_str(text.status.as_str()));
    });
}

fn write_resolved_variant_json(writer: &mut JsonWriter<'_>, v: &ResolvedNarrativeAssetVariant) {
    writer.write_object(|obj| {
        obj.field("slot_name", |w| w.write_str(&v.slot_name));
        obj.field("logical_path", |w| w.write_str(&v.logical_path));
        obj.field("expected_kind", |w| w.write_str(v.expected_kind.as_str()));
        obj.field("status", |w| w.write_str(v.status.as_str()));
        obj.field("matched_locale", |w| {
            w.write_opt_str(v.matched_locale.as_deref())
        });
        obj.field("variant_path", |w| {
            w.write_opt_str(v.variant_path.as_deref())
        });
        obj.field("blake3_hex", |w| w.write_opt_str(v.blake3_hex.as_deref()));
        obj.field("fallback_depth", |w| w.write_u64(v.fallback_depth));
    });
}

fn write_resolved_variant_ron(writer: &mut RonWriter<'_>, v: &ResolvedNarrativeAssetVariant) {
    writer.write_struct(|st| {
        st.field("slot_name", |w| w.write_str(&v.slot_name));
        st.field("logical_path", |w| w.write_str(&v.logical_path));
        st.field("expected_kind", |w| w.write_str(v.expected_kind.as_str()));
        st.field("status", |w| w.write_str(v.status.as_str()));
        st.field("matched_locale", |w| {
            w.write_opt_str(v.matched_locale.as_deref())
        });
        st.field("variant_path", |w| {
            w.write_opt_str(v.variant_path.as_deref())
        });
        st.field("blake3_hex", |w| w.write_opt_str(v.blake3_hex.as_deref()));
        st.field("fallback_depth", |w| w.write_u64(v.fallback_depth));
    });
}

fn write_choice_json(writer: &mut JsonWriter<'_>, c: &ResolvedNarrativeChoice) {
    writer.write_object(|obj| {
        obj.field("choice_id", |w| w.write_str(&c.choice_id));
        obj.field("label", |w| write_resolved_text_json(w, &c.label));
        obj.field("next_node_id", |w| {
            w.write_opt_str(c.next_node_id.as_deref())
        });
        obj.field("available", |w| w.write_bool(c.available));
    });
}

fn write_choice_ron(writer: &mut RonWriter<'_>, c: &ResolvedNarrativeChoice) {
    writer.write_struct(|st| {
        st.field("choice_id", |w| w.write_str(&c.choice_id));
        st.field("label", |w| write_resolved_text_ron(w, &c.label));
        st.field("next_node_id", |w| {
            w.write_opt_str(c.next_node_id.as_deref())
        });
        st.field("available", |w| w.write_bool(c.available));
    });
}

fn write_projection_json(writer: &mut JsonWriter<'_>, p: &NarrativeNodeProjection) {
    writer.write_object(|obj| {
        obj.field("graph_id", |w| w.write_str(&p.graph_id));
        obj.field("node_id", |w| w.write_str(&p.node_id));
        obj.field("active_locale", |w| w.write_str(&p.active_locale));
        obj.field("fallback_chain", |w| w.write_str_array(&p.fallback_chain));
        obj.field("speaker_id", |w| w.write_str(&p.speaker_id));
        obj.field("speaker_name", |w| {
            write_resolved_text_json(w, &p.speaker_name)
        });
        obj.field("body", |w| write_resolved_text_json(w, &p.body));
        obj.field("asset_variants", |w| {
            w.write_array(|arr| {
                for v in &p.asset_variants {
                    arr.item(|iw| write_resolved_variant_json(iw, v));
                }
            });
        });
        obj.field("choices", |w| {
            w.write_array(|arr| {
                for c in &p.choices {
                    arr.item(|iw| write_choice_json(iw, c));
                }
            });
        });
        obj.field("projection_digest_hex", |w| {
            w.write_str(&p.projection_digest_hex)
        });
    });
}

fn write_projection_ron(writer: &mut RonWriter<'_>, p: &NarrativeNodeProjection) {
    writer.write_struct(|st| {
        st.field("graph_id", |w| w.write_str(&p.graph_id));
        st.field("node_id", |w| w.write_str(&p.node_id));
        st.field("active_locale", |w| w.write_str(&p.active_locale));
        st.field("fallback_chain", |w| w.write_str_list(&p.fallback_chain));
        st.field("speaker_id", |w| w.write_str(&p.speaker_id));
        st.field("speaker_name", |w| {
            write_resolved_text_ron(w, &p.speaker_name)
        });
        st.field("body", |w| write_resolved_text_ron(w, &p.body));
        st.field("asset_variants", |w| {
            w.write_list(|list| {
                for v in &p.asset_variants {
                    list.item(|iw| write_resolved_variant_ron(iw, v));
                }
            });
        });
        st.field("choices", |w| {
            w.write_list(|list| {
                for c in &p.choices {
                    list.item(|iw| write_choice_ron(iw, c));
                }
            });
        });
        st.field("projection_digest_hex", |w| {
            w.write_str(&p.projection_digest_hex)
        });
    });
}

fn write_history_json(writer: &mut JsonWriter<'_>, h: &NarrativeHistoryEntry) {
    writer.write_object(|obj| {
        obj.field("sequence", |w| w.write_u64(h.sequence));
        obj.field("tick", |w| w.write_u64(h.tick));
        obj.field("node_id", |w| w.write_str(&h.node_id));
        obj.field("speaker_id", |w| w.write_str(&h.speaker_id));
        obj.field("body_key", |w| w.write_str(&h.body_key));
        obj.field("chosen_choice_id", |w| {
            w.write_opt_str(h.chosen_choice_id.as_deref())
        });
        obj.field("locale_at_visit", |w| w.write_str(&h.locale_at_visit));
    });
}

fn write_history_ron(writer: &mut RonWriter<'_>, h: &NarrativeHistoryEntry) {
    writer.write_struct(|st| {
        st.field("sequence", |w| w.write_u64(h.sequence));
        st.field("tick", |w| w.write_u64(h.tick));
        st.field("node_id", |w| w.write_str(&h.node_id));
        st.field("speaker_id", |w| w.write_str(&h.speaker_id));
        st.field("body_key", |w| w.write_str(&h.body_key));
        st.field("chosen_choice_id", |w| {
            w.write_opt_str(h.chosen_choice_id.as_deref())
        });
        st.field("locale_at_visit", |w| w.write_str(&h.locale_at_visit));
    });
}

fn write_diagnostic_json(writer: &mut JsonWriter<'_>, d: &NarrativeDiagnosticEntry) {
    writer.write_object(|obj| {
        obj.field("tick", |w| w.write_u64(d.tick));
        obj.field("kind", |w| w.write_str(d.kind.as_str()));
        obj.field("node_id", |w| w.write_str(&d.node_id));
        obj.field("target", |w| w.write_str(&d.target));
        obj.field("requested_locale", |w| w.write_str(&d.requested_locale));
        obj.field("resolved_locale", |w| {
            w.write_opt_str(d.resolved_locale.as_deref())
        });
        obj.field("message", |w| w.write_str(&d.message));
    });
}

fn write_diagnostic_ron(writer: &mut RonWriter<'_>, d: &NarrativeDiagnosticEntry) {
    writer.write_struct(|st| {
        st.field("tick", |w| w.write_u64(d.tick));
        st.field("kind", |w| w.write_str(d.kind.as_str()));
        st.field("node_id", |w| w.write_str(&d.node_id));
        st.field("target", |w| w.write_str(&d.target));
        st.field("requested_locale", |w| w.write_str(&d.requested_locale));
        st.field("resolved_locale", |w| {
            w.write_opt_str(d.resolved_locale.as_deref())
        });
        st.field("message", |w| w.write_str(&d.message));
    });
}

fn write_snapshot_json(writer: &mut JsonWriter<'_>, s: &NarrativeRuntimeSnapshot) {
    writer.write_object(|obj| {
        obj.field("schema_version", |w| {
            w.write_u64(u64::from(s.schema_version))
        });
        obj.field("runtime_generation", |w| w.write_u64(s.runtime_generation));
        obj.field("session_status", |w| w.write_str(s.session_status.as_str()));
        obj.field("in_pie_session", |w| w.write_bool(s.in_pie_session));
        obj.field("active_locale", |w| w.write_str(&s.active_locale));
        obj.field("default_locale", |w| w.write_str(&s.default_locale));
        obj.field("fallback_chain", |w| w.write_str_array(&s.fallback_chain));
        obj.field("active_graph_id", |w| {
            w.write_opt_str(s.active_graph_id.as_deref())
        });
        obj.field("current_node_id", |w| {
            w.write_opt_str(s.current_node_id.as_deref())
        });
        obj.field("active_speaker_id", |w| {
            w.write_opt_str(s.active_speaker_id.as_deref())
        });
        obj.field("quest_tags", |w| w.write_str_array(&s.quest_tags));
        obj.field("visited_nodes", |w| w.write_str_array(&s.visited_nodes));
        obj.field("active_projection", |w| match &s.active_projection {
            Some(p) => write_projection_json(w, p),
            None => w.out.push_str("null"),
        });
        obj.field("history", |w| {
            w.write_array(|arr| {
                for h in &s.history {
                    arr.item(|iw| write_history_json(iw, h));
                }
            });
        });
        obj.field("diagnostic_stats", |w| {
            w.write_object(|st| {
                st.field("missing_text_keys", |iw| {
                    iw.write_u64(s.diagnostic_stats.missing_text_keys)
                });
                st.field("fallback_text_keys", |iw| {
                    iw.write_u64(s.diagnostic_stats.fallback_text_keys)
                });
                st.field("missing_asset_variants", |iw| {
                    iw.write_u64(s.diagnostic_stats.missing_asset_variants)
                });
                st.field("fallback_asset_variants", |iw| {
                    iw.write_u64(s.diagnostic_stats.fallback_asset_variants)
                });
                st.field("kind_mismatch_variants", |iw| {
                    iw.write_u64(s.diagnostic_stats.kind_mismatch_variants)
                });
            });
        });
        obj.field("diagnostics", |w| {
            w.write_array(|arr| {
                for d in &s.diagnostics {
                    arr.item(|iw| write_diagnostic_json(iw, d));
                }
            });
        });
        obj.field("state_digest_hex", |w| w.write_str(&s.state_digest_hex));
        obj.field("snapshot_digest_hex", |w| {
            w.write_str(&s.snapshot_digest_hex)
        });
    });
}

fn write_snapshot_ron(writer: &mut RonWriter<'_>, s: &NarrativeRuntimeSnapshot) {
    writer.write_struct(|st| {
        st.field("schema_version", |w| {
            w.write_u64(u64::from(s.schema_version))
        });
        st.field("runtime_generation", |w| w.write_u64(s.runtime_generation));
        st.field("session_status", |w| w.write_str(s.session_status.as_str()));
        st.field("in_pie_session", |w| w.write_bool(s.in_pie_session));
        st.field("active_locale", |w| w.write_str(&s.active_locale));
        st.field("default_locale", |w| w.write_str(&s.default_locale));
        st.field("fallback_chain", |w| w.write_str_list(&s.fallback_chain));
        st.field("active_graph_id", |w| {
            w.write_opt_str(s.active_graph_id.as_deref())
        });
        st.field("current_node_id", |w| {
            w.write_opt_str(s.current_node_id.as_deref())
        });
        st.field("active_speaker_id", |w| {
            w.write_opt_str(s.active_speaker_id.as_deref())
        });
        st.field("quest_tags", |w| w.write_str_list(&s.quest_tags));
        st.field("visited_nodes", |w| w.write_str_list(&s.visited_nodes));
        st.field("active_projection", |w| match &s.active_projection {
            Some(p) => {
                w.out.push_str("Some(");
                write_projection_ron(w, p);
                w.out.push(')');
            }
            None => w.out.push_str("None"),
        });
        st.field("history", |w| {
            w.write_list(|list| {
                for h in &s.history {
                    list.item(|iw| write_history_ron(iw, h));
                }
            });
        });
        st.field("diagnostic_stats", |w| {
            w.write_struct(|ds| {
                ds.field("missing_text_keys", |iw| {
                    iw.write_u64(s.diagnostic_stats.missing_text_keys)
                });
                ds.field("fallback_text_keys", |iw| {
                    iw.write_u64(s.diagnostic_stats.fallback_text_keys)
                });
                ds.field("missing_asset_variants", |iw| {
                    iw.write_u64(s.diagnostic_stats.missing_asset_variants)
                });
                ds.field("fallback_asset_variants", |iw| {
                    iw.write_u64(s.diagnostic_stats.fallback_asset_variants)
                });
                ds.field("kind_mismatch_variants", |iw| {
                    iw.write_u64(s.diagnostic_stats.kind_mismatch_variants)
                });
            });
        });
        st.field("diagnostics", |w| {
            w.write_list(|list| {
                for d in &s.diagnostics {
                    list.item(|iw| write_diagnostic_ron(iw, d));
                }
            });
        });
        st.field("state_digest_hex", |w| w.write_str(&s.state_digest_hex));
        st.field("snapshot_digest_hex", |w| {
            w.write_str(&s.snapshot_digest_hex)
        });
    });
}

// ============================================================================
// Deterministic JSON & RON Parsers for Roundtrip Verification
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedValue {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    List(Vec<ParsedValue>),
    Map(BTreeMap<String, ParsedValue>),
}

fn parse_err(format: &str, message: impl Into<String>) -> NarrativeRuntimeBridgeError {
    NarrativeRuntimeBridgeError::SerializationFormatError {
        format: format.to_owned(),
        message: message.into(),
    }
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

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_eof(&mut self) -> Result<(), NarrativeRuntimeBridgeError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(parse_err(
                "json",
                format!("unexpected trailing bytes at offset {}", self.pos),
            ))
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), NarrativeRuntimeBridgeError> {
        self.skip_ws();
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(parse_err(
                "json",
                format!("invalid literal at offset {}", self.pos),
            ))
        }
    }

    fn parse_value(&mut self) -> Result<ParsedValue, NarrativeRuntimeBridgeError> {
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(ParsedValue::Str(parse_quoted_string(
                "json",
                self.bytes,
                &mut self.pos,
            )?)),
            Some(b'0'..=b'9') => Ok(ParsedValue::U64(parse_unsigned_int(
                "json",
                self.bytes,
                &mut self.pos,
            )?)),
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(ParsedValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(ParsedValue::Bool(false))
            }
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(ParsedValue::Null)
            }
            Some(other) => Err(parse_err(
                "json",
                format!(
                    "unexpected token `{}` at offset {}",
                    other as char, self.pos
                ),
            )),
            None => Err(parse_err("json", "unexpected end of input")),
        }
    }

    fn parse_object(&mut self) -> Result<ParsedValue, NarrativeRuntimeBridgeError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            let key = parse_quoted_string("json", self.bytes, &mut self.pos)?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "json",
                        format!("expected `,` or `}}` at offset {}", self.pos),
                    ));
                }
            }
        }
        Ok(ParsedValue::Map(map))
    }

    fn parse_array(&mut self) -> Result<ParsedValue, NarrativeRuntimeBridgeError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(ParsedValue::List(items));
        }
        loop {
            items.push(self.parse_value()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "json",
                        format!("expected `,` or `]` at offset {}", self.pos),
                    ));
                }
            }
        }
        Ok(ParsedValue::List(items))
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), NarrativeRuntimeBridgeError> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(parse_err(
                "json",
                format!("expected `{}` at offset {}", expected as char, self.pos),
            ))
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

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_eof(&mut self) -> Result<(), NarrativeRuntimeBridgeError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(parse_err(
                "ron",
                format!("unexpected trailing bytes at offset {}", self.pos),
            ))
        }
    }

    fn parse_value(&mut self) -> Result<ParsedValue, NarrativeRuntimeBridgeError> {
        match self.peek() {
            Some(b'(') => self.parse_struct(),
            Some(b'[') => self.parse_list(),
            Some(b'"') => Ok(ParsedValue::Str(parse_quoted_string(
                "ron",
                self.bytes,
                &mut self.pos,
            )?)),
            Some(b'0'..=b'9') => Ok(ParsedValue::U64(parse_unsigned_int(
                "ron",
                self.bytes,
                &mut self.pos,
            )?)),
            Some(b'a'..=b'z' | b'A'..=b'Z') => {
                let ident = self.parse_ident()?;
                match ident.as_str() {
                    "true" => Ok(ParsedValue::Bool(true)),
                    "false" => Ok(ParsedValue::Bool(false)),
                    "None" => Ok(ParsedValue::Null),
                    "Some" => {
                        self.expect_byte(b'(')?;
                        let inner = self.parse_value()?;
                        self.expect_byte(b')')?;
                        Ok(inner)
                    }
                    other => Err(parse_err(
                        "ron",
                        format!("unexpected identifier `{other}` at offset {}", self.pos),
                    )),
                }
            }
            Some(other) => Err(parse_err(
                "ron",
                format!(
                    "unexpected token `{}` at offset {}",
                    other as char, self.pos
                ),
            )),
            None => Err(parse_err("ron", "unexpected end of input")),
        }
    }

    fn parse_struct(&mut self) -> Result<ParsedValue, NarrativeRuntimeBridgeError> {
        self.expect_byte(b'(')?;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b')') {
            self.pos += 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            let key = self.parse_ident()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    if self.peek() == Some(b')') {
                        self.pos += 1;
                        break;
                    }
                }
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "ron",
                        format!("expected `,` or `)` at offset {}", self.pos),
                    ));
                }
            }
        }
        Ok(ParsedValue::Map(map))
    }

    fn parse_list(&mut self) -> Result<ParsedValue, NarrativeRuntimeBridgeError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(ParsedValue::List(items));
        }
        loop {
            items.push(self.parse_value()?);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        break;
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "ron",
                        format!("expected `,` or `]` at offset {}", self.pos),
                    ));
                }
            }
        }
        Ok(ParsedValue::List(items))
    }

    fn parse_ident(&mut self) -> Result<String, NarrativeRuntimeBridgeError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(parse_err(
                "ron",
                format!("expected identifier at offset {}", self.pos),
            ));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| parse_err("ron", err.to_string()))?;
        Ok(slice.to_owned())
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), NarrativeRuntimeBridgeError> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(parse_err(
                "ron",
                format!("expected `{}` at offset {}", expected as char, self.pos),
            ))
        }
    }
}

fn parse_quoted_string(
    format: &str,
    bytes: &[u8],
    pos: &mut usize,
) -> Result<String, NarrativeRuntimeBridgeError> {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    if bytes.get(*pos) != Some(&b'"') {
        return Err(parse_err(
            format,
            format!("expected `\"` at offset {}", *pos),
        ));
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
                return Err(parse_err(format, "unterminated escape sequence"));
            };
            *pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if *pos + 4 > bytes.len() {
                        return Err(parse_err(format, "truncated unicode escape"));
                    }
                    let hex = std::str::from_utf8(&bytes[*pos..*pos + 4])
                        .map_err(|err| parse_err(format, err.to_string()))?;
                    let code = u32::from_str_radix(hex, 16)
                        .map_err(|err| parse_err(format, err.to_string()))?;
                    let ch = char::from_u32(code)
                        .ok_or_else(|| parse_err(format, "invalid unicode scalar"))?;
                    out.push(ch);
                    *pos += 4;
                }
                other => {
                    return Err(parse_err(
                        format,
                        format!("unsupported escape `\\{}`", other as char),
                    ));
                }
            }
            continue;
        }
        let rest = std::str::from_utf8(&bytes[*pos..])
            .map_err(|err| parse_err(format, err.to_string()))?;
        let ch = rest
            .chars()
            .next()
            .ok_or_else(|| parse_err(format, "unexpected end of string"))?;
        out.push(ch);
        *pos += ch.len_utf8();
    }
    Err(parse_err(format, "unterminated string literal"))
}

fn parse_unsigned_int(
    format: &str,
    bytes: &[u8],
    pos: &mut usize,
) -> Result<u64, NarrativeRuntimeBridgeError> {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    let start = *pos;
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos == start {
        return Err(parse_err(
            format,
            format!("expected integer at offset {}", *pos),
        ));
    }
    let raw = std::str::from_utf8(&bytes[start..*pos])
        .map_err(|err| parse_err(format, err.to_string()))?;
    raw.parse::<u64>()
        .map_err(|err| parse_err(format, format!("invalid u64 `{raw}`: {err}")))
}

fn expect_map<'a>(
    format: &str,
    value: &'a ParsedValue,
) -> Result<&'a BTreeMap<String, ParsedValue>, NarrativeRuntimeBridgeError> {
    match value {
        ParsedValue::Map(map) => Ok(map),
        _ => Err(parse_err(format, "expected object/struct value")),
    }
}

fn expect_str_field(
    format: &str,
    map: &BTreeMap<String, ParsedValue>,
    field: &str,
) -> Result<String, NarrativeRuntimeBridgeError> {
    match map.get(field) {
        Some(ParsedValue::Str(s)) => Ok(s.clone()),
        Some(_) => Err(parse_err(format, format!("field `{field}` must be string"))),
        None => Err(parse_err(format, format!("missing field `{field}`"))),
    }
}

fn expect_opt_str_field(
    format: &str,
    map: &BTreeMap<String, ParsedValue>,
    field: &str,
) -> Result<Option<String>, NarrativeRuntimeBridgeError> {
    match map.get(field) {
        Some(ParsedValue::Null) => Ok(None),
        Some(ParsedValue::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(parse_err(
            format,
            format!("field `{field}` must be string or null/None"),
        )),
        None => Err(parse_err(format, format!("missing field `{field}`"))),
    }
}

fn expect_u64_field(
    format: &str,
    map: &BTreeMap<String, ParsedValue>,
    field: &str,
) -> Result<u64, NarrativeRuntimeBridgeError> {
    match map.get(field) {
        Some(ParsedValue::U64(n)) => Ok(*n),
        Some(_) => Err(parse_err(format, format!("field `{field}` must be u64"))),
        None => Err(parse_err(format, format!("missing field `{field}`"))),
    }
}

fn expect_bool_field(
    format: &str,
    map: &BTreeMap<String, ParsedValue>,
    field: &str,
) -> Result<bool, NarrativeRuntimeBridgeError> {
    match map.get(field) {
        Some(ParsedValue::Bool(b)) => Ok(*b),
        Some(_) => Err(parse_err(format, format!("field `{field}` must be bool"))),
        None => Err(parse_err(format, format!("missing field `{field}`"))),
    }
}

fn expect_list_field<'a>(
    format: &str,
    map: &'a BTreeMap<String, ParsedValue>,
    field: &str,
) -> Result<&'a [ParsedValue], NarrativeRuntimeBridgeError> {
    match map.get(field) {
        Some(ParsedValue::List(items)) => Ok(items.as_slice()),
        Some(_) => Err(parse_err(format, format!("field `{field}` must be list"))),
        None => Err(parse_err(format, format!("missing field `{field}`"))),
    }
}

fn expect_str_list_field(
    format: &str,
    map: &BTreeMap<String, ParsedValue>,
    field: &str,
) -> Result<Vec<String>, NarrativeRuntimeBridgeError> {
    let list = expect_list_field(format, map, field)?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        match item {
            ParsedValue::Str(s) => out.push(s.clone()),
            _ => {
                return Err(parse_err(
                    format,
                    format!("field `{field}` must contain only strings"),
                ));
            }
        }
    }
    Ok(out)
}

fn parse_asset_variant_kind(
    format: &str,
    raw: &str,
) -> Result<AssetVariantKind, NarrativeRuntimeBridgeError> {
    match raw {
        "Texture" => Ok(AssetVariantKind::Texture),
        "Audio" => Ok(AssetVariantKind::Audio),
        "Layout" => Ok(AssetVariantKind::Layout),
        "Narrative" => Ok(AssetVariantKind::Narrative),
        "Subtitle" => Ok(AssetVariantKind::Subtitle),
        other => Err(parse_err(
            format,
            format!("unknown AssetVariantKind `{other}`"),
        )),
    }
}

fn decode_resolved_text(
    format: &str,
    value: &ParsedValue,
) -> Result<ResolvedNarrativeText, NarrativeRuntimeBridgeError> {
    let map = expect_map(format, value)?;
    Ok(ResolvedNarrativeText {
        key: expect_str_field(format, map, "key")?,
        text: expect_str_field(format, map, "text")?,
        resolved_locale: expect_opt_str_field(format, map, "resolved_locale")?,
        status: NarrativeResolutionStatus::from_str_tag(&expect_str_field(format, map, "status")?)?,
    })
}

fn decode_resolved_variant(
    format: &str,
    value: &ParsedValue,
) -> Result<ResolvedNarrativeAssetVariant, NarrativeRuntimeBridgeError> {
    let map = expect_map(format, value)?;
    Ok(ResolvedNarrativeAssetVariant {
        slot_name: expect_str_field(format, map, "slot_name")?,
        logical_path: expect_str_field(format, map, "logical_path")?,
        expected_kind: parse_asset_variant_kind(
            format,
            &expect_str_field(format, map, "expected_kind")?,
        )?,
        status: NarrativeResolutionStatus::from_str_tag(&expect_str_field(format, map, "status")?)?,
        matched_locale: expect_opt_str_field(format, map, "matched_locale")?,
        variant_path: expect_opt_str_field(format, map, "variant_path")?,
        blake3_hex: expect_opt_str_field(format, map, "blake3_hex")?,
        fallback_depth: expect_u64_field(format, map, "fallback_depth")?,
    })
}

fn decode_choice(
    format: &str,
    value: &ParsedValue,
) -> Result<ResolvedNarrativeChoice, NarrativeRuntimeBridgeError> {
    let map = expect_map(format, value)?;
    let label_val = map
        .get("label")
        .ok_or_else(|| parse_err(format, "missing field `label`"))?;
    Ok(ResolvedNarrativeChoice {
        choice_id: expect_str_field(format, map, "choice_id")?,
        label: decode_resolved_text(format, label_val)?,
        next_node_id: expect_opt_str_field(format, map, "next_node_id")?,
        available: expect_bool_field(format, map, "available")?,
    })
}

fn decode_projection(
    format: &str,
    value: &ParsedValue,
) -> Result<NarrativeNodeProjection, NarrativeRuntimeBridgeError> {
    let map = expect_map(format, value)?;
    let speaker_val = map
        .get("speaker_name")
        .ok_or_else(|| parse_err(format, "missing field `speaker_name`"))?;
    let body_val = map
        .get("body")
        .ok_or_else(|| parse_err(format, "missing field `body`"))?;

    let var_list = expect_list_field(format, map, "asset_variants")?;
    let mut asset_variants = Vec::with_capacity(var_list.len());
    for item in var_list {
        asset_variants.push(decode_resolved_variant(format, item)?);
    }

    let choice_list = expect_list_field(format, map, "choices")?;
    let mut choices = Vec::with_capacity(choice_list.len());
    for item in choice_list {
        choices.push(decode_choice(format, item)?);
    }

    Ok(NarrativeNodeProjection {
        graph_id: expect_str_field(format, map, "graph_id")?,
        node_id: expect_str_field(format, map, "node_id")?,
        active_locale: expect_str_field(format, map, "active_locale")?,
        fallback_chain: expect_str_list_field(format, map, "fallback_chain")?,
        speaker_id: expect_str_field(format, map, "speaker_id")?,
        speaker_name: decode_resolved_text(format, speaker_val)?,
        body: decode_resolved_text(format, body_val)?,
        asset_variants,
        choices,
        projection_digest_hex: expect_str_field(format, map, "projection_digest_hex")?,
    })
}

fn decode_history(
    format: &str,
    value: &ParsedValue,
) -> Result<NarrativeHistoryEntry, NarrativeRuntimeBridgeError> {
    let map = expect_map(format, value)?;
    Ok(NarrativeHistoryEntry {
        sequence: expect_u64_field(format, map, "sequence")?,
        tick: expect_u64_field(format, map, "tick")?,
        node_id: expect_str_field(format, map, "node_id")?,
        speaker_id: expect_str_field(format, map, "speaker_id")?,
        body_key: expect_str_field(format, map, "body_key")?,
        chosen_choice_id: expect_opt_str_field(format, map, "chosen_choice_id")?,
        locale_at_visit: expect_str_field(format, map, "locale_at_visit")?,
    })
}

fn decode_diagnostic(
    format: &str,
    value: &ParsedValue,
) -> Result<NarrativeDiagnosticEntry, NarrativeRuntimeBridgeError> {
    let map = expect_map(format, value)?;
    Ok(NarrativeDiagnosticEntry {
        tick: expect_u64_field(format, map, "tick")?,
        kind: NarrativeDiagnosticKind::from_str_tag(&expect_str_field(format, map, "kind")?)?,
        node_id: expect_str_field(format, map, "node_id")?,
        target: expect_str_field(format, map, "target")?,
        requested_locale: expect_str_field(format, map, "requested_locale")?,
        resolved_locale: expect_opt_str_field(format, map, "resolved_locale")?,
        message: expect_str_field(format, map, "message")?,
    })
}

fn decode_snapshot_from_value(
    format: &str,
    value: &ParsedValue,
) -> Result<NarrativeRuntimeSnapshot, NarrativeRuntimeBridgeError> {
    let map = expect_map(format, value)?;
    let schema_version = u32::try_from(expect_u64_field(format, map, "schema_version")?)
        .map_err(|_| parse_err(format, "schema_version exceeds u32::MAX"))?;
    let runtime_generation = expect_u64_field(format, map, "runtime_generation")?;
    let session_status =
        NarrativeSessionStatus::from_str_tag(&expect_str_field(format, map, "session_status")?)?;
    let in_pie_session = expect_bool_field(format, map, "in_pie_session")?;
    let active_locale = expect_str_field(format, map, "active_locale")?;
    let default_locale = expect_str_field(format, map, "default_locale")?;
    let fallback_chain = expect_str_list_field(format, map, "fallback_chain")?;
    let active_graph_id = expect_opt_str_field(format, map, "active_graph_id")?;
    let current_node_id = expect_opt_str_field(format, map, "current_node_id")?;
    let active_speaker_id = expect_opt_str_field(format, map, "active_speaker_id")?;
    let quest_tags = expect_str_list_field(format, map, "quest_tags")?;
    let visited_nodes = expect_str_list_field(format, map, "visited_nodes")?;

    let active_projection = match map.get("active_projection") {
        Some(ParsedValue::Null) => None,
        Some(other) => Some(decode_projection(format, other)?),
        None => return Err(parse_err(format, "missing field `active_projection`")),
    };

    let history_list = expect_list_field(format, map, "history")?;
    let mut history = Vec::with_capacity(history_list.len());
    for item in history_list {
        history.push(decode_history(format, item)?);
    }

    let stats_val = map
        .get("diagnostic_stats")
        .ok_or_else(|| parse_err(format, "missing field `diagnostic_stats`"))?;
    let stats_map = expect_map(format, stats_val)?;
    let diagnostic_stats = NarrativeDiagnosticStats {
        missing_text_keys: expect_u64_field(format, stats_map, "missing_text_keys")?,
        fallback_text_keys: expect_u64_field(format, stats_map, "fallback_text_keys")?,
        missing_asset_variants: expect_u64_field(format, stats_map, "missing_asset_variants")?,
        fallback_asset_variants: expect_u64_field(format, stats_map, "fallback_asset_variants")?,
        kind_mismatch_variants: expect_u64_field(format, stats_map, "kind_mismatch_variants")?,
    };

    let diag_list = expect_list_field(format, map, "diagnostics")?;
    let mut diagnostics = Vec::with_capacity(diag_list.len());
    for item in diag_list {
        diagnostics.push(decode_diagnostic(format, item)?);
    }

    let state_digest_hex = expect_str_field(format, map, "state_digest_hex")?;
    let snapshot_digest_hex = expect_str_field(format, map, "snapshot_digest_hex")?;

    Ok(NarrativeRuntimeSnapshot {
        schema_version,
        runtime_generation,
        session_status,
        in_pie_session,
        active_locale,
        default_locale,
        fallback_chain,
        active_graph_id,
        current_node_id,
        active_speaker_id,
        quest_tags,
        visited_nodes,
        active_projection,
        history,
        diagnostic_stats,
        diagnostics,
        state_digest_hex,
        snapshot_digest_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::{
        AssetVariantEntry, MOUNT_PRIORITY_BASE, MountLayerOrigin, MountLayerTier, blake3_hex,
    };

    fn base_origin() -> MountLayerOrigin {
        MountLayerOrigin {
            mount_id: String::from("base"),
            tier: MountLayerTier::Base,
            priority: MOUNT_PRIORITY_BASE,
        }
    }

    fn sample_bridge() -> NarrativeRuntimeBridge {
        let mut base = BaseI18nCatalog::new("en");
        base.insert_entry("en", "npc.elder.name", "Elder Rowan");
        base.insert_entry("en", "dlg.intro.body", "Welcome to the frontier.");
        base.insert_entry("en", "dlg.choice.accept", "Accept quest");
        base.insert_entry("zh-Hans", "npc.elder.name", "长老罗文");
        base.insert_entry("zh-Hans", "dlg.intro.body", "欢迎来到边境。");
        base.insert_entry("zh-Hans-CN", "dlg.choice.accept", "接受任务");

        let catalog = I18nAssetVariantCatalog::builder()
            .with_default_locale("en")
            .register_logical_asset("audio/dlg/intro.ogg", AssetVariantKind::Audio)
            .add_variant(
                AssetVariantEntry::new(
                    "audio/dlg/intro.ogg",
                    AssetVariantKind::Audio,
                    "en",
                    "audio/en/intro.ogg",
                    base_origin(),
                    blake3_hex(b"en-voice"),
                    1024,
                )
                .expect("en audio"),
            )
            .add_variant(
                AssetVariantEntry::new(
                    "audio/dlg/intro.ogg",
                    AssetVariantKind::Audio,
                    "zh-Hans",
                    "audio/zh-Hans/intro.ogg",
                    base_origin(),
                    blake3_hex(b"zh-voice"),
                    1024,
                )
                .expect("zh audio"),
            )
            .build()
            .expect("variant catalog");

        NarrativeRuntimeBridge::from_catalogs(
            "zh_hans_cn",
            &base,
            Vec::new(),
            &I18nMergeOptions::default(),
            catalog,
            NarrativeRuntimePolicy::default(),
        )
        .expect("create narrative bridge")
    }

    #[test]
    fn unit_locale_switch_refreshes_projection_without_losing_progress() {
        let mut bridge = sample_bridge();
        let graph = NarrativeGraphSpec::new("intro_arc", "n1").with_node(
            NarrativeNodeSpec::new("n1", "elder", "npc.elder.name", "dlg.intro.body")
                .with_asset_slot(NarrativeAssetSlotRef::new(
                    "voice",
                    "audio/dlg/intro.ogg",
                    AssetVariantKind::Audio,
                ))
                .with_choice(NarrativeChoiceSpec::new(
                    "accept",
                    "dlg.choice.accept",
                    None,
                )),
        );

        let proj_zh = bridge.start_session(1, graph).expect("start session");
        assert_eq!(proj_zh.speaker_name.text, "长老罗文");
        assert_eq!(
            proj_zh.speaker_name.status,
            NarrativeResolutionStatus::Fallback
        );
        assert_eq!(proj_zh.choices[0].label.text, "接受任务");
        assert_eq!(
            proj_zh.choices[0].label.status,
            NarrativeResolutionStatus::Exact
        );
        assert_eq!(
            proj_zh.asset_variants[0].variant_path.as_deref(),
            Some("audio/zh-Hans/intro.ogg")
        );

        let proj_en = bridge
            .switch_locale(2, "en")
            .expect("switch locale")
            .expect("active projection");
        assert_eq!(bridge.current_node_id(), Some("n1"));
        assert_eq!(proj_en.speaker_name.text, "Elder Rowan");
        assert_eq!(proj_en.body.text, "Welcome to the frontier.");
        assert_eq!(
            proj_en.asset_variants[0].variant_path.as_deref(),
            Some("audio/en/intro.ogg")
        );
    }

    #[test]
    fn unit_pie_session_isolation_restores_exact_fingerprint() {
        let mut bridge = sample_bridge();
        let graph = NarrativeGraphSpec::new("intro_arc", "n1").with_node(
            NarrativeNodeSpec::new("n1", "elder", "npc.elder.name", "dlg.intro.body").with_choice(
                NarrativeChoiceSpec::new("accept", "dlg.choice.accept", None),
            ),
        );
        let _ = bridge.start_session(1, graph).expect("start");
        let pre_pie = bridge.enter_pie_session().expect("enter PIE");
        assert!(bridge.is_in_pie_session());

        let _ = bridge.switch_locale(2, "en").expect("switch in PIE");
        let _ = bridge.select_choice(3, "accept").expect("choose in PIE");
        assert_eq!(bridge.session_status(), NarrativeSessionStatus::Completed);
        assert_ne!(bridge.state_digest_blake3(), pre_pie);

        let restored = bridge.exit_pie_session().expect("exit PIE");
        assert!(!bridge.is_in_pie_session());
        assert_eq!(restored, pre_pie);
        assert_eq!(bridge.session_status(), NarrativeSessionStatus::Active);
        assert_eq!(bridge.active_locale(), "zh-Hans-CN");
        assert_eq!(bridge.current_node_id(), Some("n1"));
    }
}

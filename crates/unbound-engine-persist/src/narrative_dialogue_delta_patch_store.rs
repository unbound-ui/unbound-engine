//! 叙事对话增量补丁原子存储引擎（Spec #297 Persist 轨道）。
//!
//! 本模块提供面向叙事对话图集合（Narrative Dialogue Set）的确定性增量补丁原子持久化、
//! 历史回放与受保护主线门禁合并引擎：
//! - **强类型确定性模型**：对齐上游 `narrative_dialogue_delta_patch` 语义，覆盖对话图保护级别
//!   （[`NarrativeDialogueDeltaProtectionPolicy`]）、节点类型（[`NarrativeDialogueDeltaNodeKind`]）、
//!   选项与标记集合（[`NarrativeDialogueDeltaChoice`] / [`NarrativeDialogueDeltaNode`]）、
//!   图记录（[`NarrativeDialogueDeltaGraphRecord`]）、基线快照（[`NarrativeDialogueSetBaselineSnapshot`]）、
//!   预检审计（[`NarrativeDialogueDeltaPreflightAudit`]）与有界历史环；
//!   全量使用 `BTreeMap` / `BTreeSet`、零浮点、零墙钟、`#[serde(deny_unknown_fields)]`。
//! - **图拓扑不变量校验**：严格校验标识符规范、互斥标记集（`required_flags` 与 `forbidden_flags`、
//!   `set_flags` 与 `clear_flags`）、无自环、无悬空引用、无不可达孤儿节点以及所有可达节点均可达终止节点（`End`）。
//! - **双层域隔离 BLAKE3 摘要**：`payload_blake3_hex`（业务增量载荷）与 `content_blake3_hex`（完整快照封装），
//!   并强绑定 `base_snapshot_blake3_hex` 与 `target_snapshot_blake3_hex`。
//! - **受保护主线审批门禁与历史回放**：对 `Locked` / `MainlineCore` 受保护图、受保护主线节点与
//!   `protected_mainline_graph_ids` 策略变更执行显式审批门禁（[`NarrativeDialogueDeltaApprovalOptions`]），
//!   非法输入零副作用拒绝；支持按序回放历史补丁链（[`NarrativeDialogueDeltaPatchStore::replay_history_onto_baseline`]）。
//! - **原子落盘、故障注入与多级自愈**：`.tmp` 写入 + `sync_all` + `.bak` 备份 + 原子替换 + 回读校验，
//!   支持 [`NarrativeDialogueDeltaPatchFaultInjection`] 确定性故障注入、损坏文件隔离与多级自愈恢复
//!   （`recover` / `load_active_safe` / `recover_from_backup_strict`）。
//! - **规范序列化往返**：规范 LF RON 与手写确定性 JSON 导出/导入（零 `serde_json` 依赖）、
//!   `*_into(&mut String)` 缓冲复用、CRLF 容错读取，严格拒绝未知字段、JSON 浮点数与重复键。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, encode_hex};
use crate::error::PersistError;
use crate::i18n_ron_bundle::validate_bcp47_locale;
use crate::mod_fingerprint::DIGEST_HEX_LEN;

/// 叙事对话增量补丁快照 Schema 版本号。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
/// 默认存储子目录名。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_DIR_NAME: &str = "narrative_dialogue_delta_patches";
/// 当前活跃增量补丁快照文件名。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_narrative_dialogue_delta_patch.ron";
/// 有界历史环子目录名。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 损坏文件隔离区子目录名。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 快照文件扩展名。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
/// 原子写入临时文件后缀。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 活跃快照轮转备份后缀。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 隔离区损坏文件后缀。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";
/// 默认历史环最大保留条数。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
/// 历史环硬上限。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
/// 默认隔离区最大保留条数。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离区硬上限。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单文件最大允许字节数（4 MiB）。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 单个对话图集合允许的最大图数量。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_GRAPHS: usize = 128;
/// 单张对话图允许的最大节点数量。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_NODES_PER_GRAPH: usize = 512;
/// 单个节点允许的最大选项数量。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_CHOICES_PER_NODE: usize = 32;
/// 单个节点或选项允许的最大标记数量。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT: usize = 32;
/// 单补丁最大变更条目总数。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_DELTAS: usize = 2048;
/// 单补丁预检审计最大发现条数。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
/// 补丁标识最小长度。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MIN_ID_LEN: usize = 3;
/// 实体标识最大长度。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_ID_LEN: usize = 64;
/// 工作区标识最大长度。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
/// 名称/描述/原因文本最大字节长度。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;
/// 对话图集合基线快照 BLAKE3 域隔离前缀。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_dialogue_set_baseline.v1\0";
/// 增量补丁业务载荷 BLAKE3 域隔离前缀。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_dialogue_delta_patch.payload.v1\0";
/// 增量补丁封装快照 BLAKE3 域隔离前缀。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_dialogue_delta_patch.snapshot.v1\0";
/// 双快照结构化差异 BLAKE3 域隔离前缀。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_dialogue_delta_patch.diff.v1\0";

const MAX_NAME_LEN: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// 对话图保护级别策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueDeltaProtectionPolicy {
    /// 普通可变对话图。
    Standard,
    /// 锁定对话图（修改或删除需显式审批）。
    Locked,
    /// 主线核心对话图（修改或删除需显式审批）。
    MainlineCore,
}

impl NarrativeDialogueDeltaProtectionPolicy {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Locked => "Locked",
            Self::MainlineCore => "MainlineCore",
        }
    }

    /// 判断该对话图是否受保护。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Locked | Self::MainlineCore)
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeDialogueDeltaPatchStoreError> {
        match raw {
            "Standard" => Ok(Self::Standard),
            "Locked" => Ok(Self::Locked),
            "MainlineCore" => Ok(Self::MainlineCore),
            _ => Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "protection",
                detail: format!("未知对话图保护级别 `{raw}`"),
            }),
        }
    }
}

/// 对话节点类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueDeltaNodeKind {
    /// 台词节点（必须指向单个后继节点）。
    Line,
    /// 玩家选项节点（必须包含至少一个选项）。
    Choice,
    /// 条件分支节点（必须包含至少一个分支选项）。
    Branch,
    /// 无条件跳转节点（必须指向单个后继节点）。
    Jump,
    /// 终止节点（不可有后继节点或选项）。
    End,
}

impl NarrativeDialogueDeltaNodeKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Line => "Line",
            Self::Choice => "Choice",
            Self::Branch => "Branch",
            Self::Jump => "Jump",
            Self::End => "End",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeDialogueDeltaPatchStoreError> {
        match raw {
            "Line" => Ok(Self::Line),
            "Choice" => Ok(Self::Choice),
            "Branch" => Ok(Self::Branch),
            "Jump" => Ok(Self::Jump),
            "End" => Ok(Self::End),
            _ => Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "kind",
                detail: format!("未知对话节点类型 `{raw}`"),
            }),
        }
    }
}

/// 增量补丁操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueDeltaOpKind {
    /// 新增对话图。
    Add,
    /// 更新已有对话图。
    Update,
    /// 删除已有对话图。
    Remove,
}

impl NarrativeDialogueDeltaOpKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeDialogueDeltaPatchStoreError> {
        match raw {
            "Add" => Ok(Self::Add),
            "Update" => Ok(Self::Update),
            "Remove" => Ok(Self::Remove),
            _ => Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "op",
                detail: format!("未知增量操作类型 `{raw}`"),
            }),
        }
    }
}

/// 受保护主线图集合增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueProtectedGraphDeltaOp {
    /// 加入受保护主线图集合。
    Add,
    /// 移出受保护主线图集合。
    Remove,
}

impl NarrativeDialogueProtectedGraphDeltaOp {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeDialogueDeltaPatchStoreError> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            _ => Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "protected_mainline_graph_deltas",
                detail: format!("未知主线图集合操作类型 `{raw}`"),
            }),
        }
    }
}

/// 预检审计结论级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueDeltaPreflightVerdict {
    /// 无需额外审批，可直接应用。
    Approved,
    /// 涉及受保护图、主线节点或保护策略变更，应用时需显式审批。
    RequiresApproval,
    /// 存在阻断性错误，禁止应用。
    Rejected,
}

impl NarrativeDialogueDeltaPreflightVerdict {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::RequiresApproval => "RequiresApproval",
            Self::Rejected => "Rejected",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeDialogueDeltaPatchStoreError> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "RequiresApproval" => Ok(Self::RequiresApproval),
            "Rejected" => Ok(Self::Rejected),
            _ => Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "verdict",
                detail: format!("未知预检结论 `{raw}`"),
            }),
        }
    }
}

/// 预检审计发现严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueDeltaAuditSeverity {
    /// 提示信息。
    Info,
    /// 需审批或风险警告。
    Warning,
    /// 阻断性错误。
    Error,
}

impl NarrativeDialogueDeltaAuditSeverity {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeDialogueDeltaPatchStoreError> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Error" => Ok(Self::Error),
            _ => Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "severity",
                detail: format!("未知审计严重级别 `{raw}`"),
            }),
        }
    }
}

/// 双快照结构化差异变更类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueDeltaPatchDiffChangeKind {
    /// 新增。
    Added,
    /// 删除。
    Removed,
    /// 修改。
    Modified,
}

impl NarrativeDialogueDeltaPatchDiffChangeKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }
}

/// 对话选项定义。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaChoice {
    /// 选项唯一标识（节点内唯一）。
    pub choice_id: String,
    /// 选项本地化文案键。
    pub label_loc_key: String,
    /// 目标节点标识。
    pub target_node_id: String,
    /// 选项显示与求值优先级（数值越小越靠前）。
    pub priority: u32,
    /// 进入选项所需满足的标记集合。
    pub required_flags: BTreeSet<String>,
    /// 禁止同时存在的标记集合（与 `required_flags` 互斥）。
    pub forbidden_flags: BTreeSet<String>,
    /// 选中后置位的标记集合。
    pub set_flags: BTreeSet<String>,
    /// 选中后清除的标记集合（与 `set_flags` 互斥）。
    pub clear_flags: BTreeSet<String>,
}

impl NarrativeDialogueDeltaChoice {
    /// 构造并校验选项定义。
    pub fn new(
        choice_id: impl Into<String>,
        label_loc_key: impl Into<String>,
        target_node_id: impl Into<String>,
        priority: u32,
    ) -> Result<Self, NarrativeDialogueDeltaPatchStoreError> {
        let choice = Self {
            choice_id: choice_id.into(),
            label_loc_key: label_loc_key.into(),
            target_node_id: target_node_id.into(),
            priority,
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
        };
        choice.validate()?;
        Ok(choice)
    }

    /// 校验选项字段合法性与标记集合互斥约束。
    pub fn validate(&self) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
        validate_narrative_dialogue_id(&self.choice_id)?;
        validate_loc_key("label_loc_key", &self.label_loc_key)?;
        validate_narrative_dialogue_id(&self.target_node_id)?;
        validate_flag_sets(
            &self.required_flags,
            &self.forbidden_flags,
            &self.set_flags,
            &self.clear_flags,
        )?;
        Ok(())
    }
}

/// 对话节点定义。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaNode {
    /// 节点唯一标识（图内唯一）。
    pub node_id: String,
    /// 节点类型。
    pub kind: NarrativeDialogueDeltaNodeKind,
    /// 可选说话人标识。
    pub speaker_id: Option<String>,
    /// 节点台词或提示本地化文案键。
    pub text_loc_key: String,
    /// 单后继目标节点（仅 `Line` / `Jump` 使用）。
    pub next_node_id: Option<String>,
    /// 选项列表（仅 `Choice` / `Branch` 使用）。
    pub choices: Vec<NarrativeDialogueDeltaChoice>,
    /// 进入节点所需标记集合。
    pub required_flags: BTreeSet<String>,
    /// 禁止存在的标记集合（与 `required_flags` 互斥）。
    pub forbidden_flags: BTreeSet<String>,
    /// 进入节点后置位的标记集合。
    pub set_flags: BTreeSet<String>,
    /// 进入节点后清除的标记集合（与 `set_flags` 互斥）。
    pub clear_flags: BTreeSet<String>,
    /// 是否为主线受保护节点。
    pub protected_mainline: bool,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 确定性元数据键值对。
    pub metadata: BTreeMap<String, String>,
}

impl NarrativeDialogueDeltaNode {
    /// 校验单个节点的字段与结构约束（不含跨节点拓扑引用）。
    pub fn validate(&self) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
        validate_narrative_dialogue_id(&self.node_id)?;
        if let Some(speaker) = &self.speaker_id {
            validate_narrative_dialogue_id(speaker)?;
        }
        validate_loc_key("text_loc_key", &self.text_loc_key)?;
        validate_flag_sets(
            &self.required_flags,
            &self.forbidden_flags,
            &self.set_flags,
            &self.clear_flags,
        )?;
        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;

        if self.choices.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_CHOICES_PER_NODE {
            return Err(NarrativeDialogueDeltaPatchStoreError::LimitExceeded {
                field: "choices",
                actual: self.choices.len(),
                limit: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_CHOICES_PER_NODE,
            });
        }

        match self.kind {
            NarrativeDialogueDeltaNodeKind::End => {
                if self.next_node_id.is_some() || !self.choices.is_empty() {
                    return Err(
                        NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                            graph_id: String::new(),
                            detail: format!(
                                "终止节点 `{}` 不可包含 next_node_id 或 choices",
                                self.node_id
                            ),
                        },
                    );
                }
            }
            NarrativeDialogueDeltaNodeKind::Line | NarrativeDialogueDeltaNodeKind::Jump => {
                let Some(next) = &self.next_node_id else {
                    return Err(
                        NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                            graph_id: String::new(),
                            detail: format!(
                                "{} 节点 `{}` 必须指定 next_node_id",
                                self.kind.as_str(),
                                self.node_id
                            ),
                        },
                    );
                };
                validate_narrative_dialogue_id(next)?;
                if next == &self.node_id {
                    return Err(
                        NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                            graph_id: String::new(),
                            detail: format!("节点 `{}` 禁止直接自环", self.node_id),
                        },
                    );
                }
                if !self.choices.is_empty() {
                    return Err(
                        NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                            graph_id: String::new(),
                            detail: format!(
                                "{} 节点 `{}` 不可包含 choices",
                                self.kind.as_str(),
                                self.node_id
                            ),
                        },
                    );
                }
            }
            NarrativeDialogueDeltaNodeKind::Choice | NarrativeDialogueDeltaNodeKind::Branch => {
                if self.next_node_id.is_some() {
                    return Err(
                        NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                            graph_id: String::new(),
                            detail: format!(
                                "{} 节点 `{}` 不可同时设置 next_node_id",
                                self.kind.as_str(),
                                self.node_id
                            ),
                        },
                    );
                }
                if self.choices.is_empty() {
                    return Err(
                        NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                            graph_id: String::new(),
                            detail: format!(
                                "{} 节点 `{}` 至少需要 1 个选项",
                                self.kind.as_str(),
                                self.node_id
                            ),
                        },
                    );
                }
                let mut seen_choice_ids = BTreeSet::new();
                for choice in &self.choices {
                    choice.validate()?;
                    if !seen_choice_ids.insert(choice.choice_id.as_str()) {
                        return Err(
                            NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                                graph_id: String::new(),
                                detail: format!(
                                    "节点 `{}` 存在重复选项标识 `{}`",
                                    self.node_id, choice.choice_id
                                ),
                            },
                        );
                    }
                    if choice.target_node_id == self.node_id {
                        return Err(
                            NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                                graph_id: String::new(),
                                detail: format!(
                                    "节点 `{}` 的选项 `{}` 禁止直接自环",
                                    self.node_id, choice.choice_id
                                ),
                            },
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

/// 单张叙事对话图记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaGraphRecord {
    /// 对话图唯一标识。
    pub graph_id: String,
    /// 显示名称。
    pub display_name: String,
    /// 描述信息。
    pub description: String,
    /// 图级保护策略。
    pub protection: NarrativeDialogueDeltaProtectionPolicy,
    /// 入口节点标识。
    pub entry_node_id: String,
    /// 图级显式声明的受保护节点标识集合。
    pub protected_node_ids: BTreeSet<String>,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 节点映射表（键必须与 `node.node_id` 一致）。
    pub nodes: BTreeMap<String, NarrativeDialogueDeltaNode>,
}

impl NarrativeDialogueDeltaGraphRecord {
    /// 返回图内所有实际受保护的节点标识集合（图级 `protected_node_ids` 与节点 `protected_mainline` 并集）。
    #[must_use]
    pub fn effective_protected_nodes(&self) -> BTreeSet<String> {
        let mut out = self.protected_node_ids.clone();
        for (node_id, node) in &self.nodes {
            if node.protected_mainline {
                out.insert(node_id.clone());
            }
        }
        out
    }

    /// 校验整张对话图的字段、引用完整性、可达性与可终止性。
    pub fn validate(&self) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
        validate_narrative_dialogue_id(&self.graph_id)?;
        validate_text_field("display_name", &self.display_name, 1, MAX_NAME_LEN)?;
        validate_text_field(
            "description",
            &self.description,
            0,
            NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_narrative_dialogue_id(&self.entry_node_id)?;
        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;

        if self.nodes.is_empty() {
            return Err(
                NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                    graph_id: self.graph_id.clone(),
                    detail: String::from("对话图至少需要包含 1 个节点"),
                },
            );
        }
        if self.nodes.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_NODES_PER_GRAPH {
            return Err(NarrativeDialogueDeltaPatchStoreError::LimitExceeded {
                field: "nodes",
                actual: self.nodes.len(),
                limit: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_NODES_PER_GRAPH,
            });
        }

        if !self.nodes.contains_key(&self.entry_node_id) {
            return Err(
                NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                    graph_id: self.graph_id.clone(),
                    detail: format!("入口节点 `{}` 不存在于节点表中", self.entry_node_id),
                },
            );
        }

        for protected_id in &self.protected_node_ids {
            validate_narrative_dialogue_id(protected_id)?;
            if !self.nodes.contains_key(protected_id) {
                return Err(
                    NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                        graph_id: self.graph_id.clone(),
                        detail: format!("受保护节点 `{protected_id}` 不存在于节点表中"),
                    },
                );
            }
        }

        let mut reverse_edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut end_nodes: Vec<&str> = Vec::new();

        for (key, node) in &self.nodes {
            if key != &node.node_id {
                return Err(
                    NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                        graph_id: self.graph_id.clone(),
                        detail: format!(
                            "节点表键 `{key}` 与节点内 node_id `{}` 不一致",
                            node.node_id
                        ),
                    },
                );
            }
            node.validate().map_err(|err| match err {
                NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                    detail, ..
                } => NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                    graph_id: self.graph_id.clone(),
                    detail,
                },
                other => other,
            })?;

            if node.kind == NarrativeDialogueDeltaNodeKind::End {
                end_nodes.push(key.as_str());
            }
            if let Some(next) = &node.next_node_id {
                if !self.nodes.contains_key(next) {
                    return Err(
                        NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                            graph_id: self.graph_id.clone(),
                            detail: format!("节点 `{key}` 指向不存在的后继节点 `{next}`"),
                        },
                    );
                }
                reverse_edges
                    .entry(next.as_str())
                    .or_default()
                    .push(key.as_str());
            }
            for choice in &node.choices {
                if !self.nodes.contains_key(&choice.target_node_id) {
                    return Err(
                        NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                            graph_id: self.graph_id.clone(),
                            detail: format!(
                                "节点 `{key}` 的选项 `{}` 指向不存在的目标节点 `{}`",
                                choice.choice_id, choice.target_node_id
                            ),
                        },
                    );
                }
                reverse_edges
                    .entry(choice.target_node_id.as_str())
                    .or_default()
                    .push(key.as_str());
            }
        }

        if end_nodes.is_empty() {
            return Err(
                NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                    graph_id: self.graph_id.clone(),
                    detail: String::from("对话图至少需要 1 个 End 终止节点"),
                },
            );
        }

        // 正向 BFS：校验从 entry_node_id 出发不存在孤儿节点。
        let mut reachable: BTreeSet<&str> = BTreeSet::new();
        let mut queue = VecDeque::new();
        reachable.insert(self.entry_node_id.as_str());
        queue.push_back(self.entry_node_id.as_str());
        while let Some(curr) = queue.pop_front() {
            if let Some(node) = self.nodes.get(curr) {
                if let Some(next) = &node.next_node_id
                    && reachable.insert(next.as_str())
                {
                    queue.push_back(next.as_str());
                }
                for choice in &node.choices {
                    if reachable.insert(choice.target_node_id.as_str()) {
                        queue.push_back(choice.target_node_id.as_str());
                    }
                }
            }
        }
        if reachable.len() != self.nodes.len() {
            let orphan = self
                .nodes
                .keys()
                .find(|id| !reachable.contains(id.as_str()))
                .cloned()
                .unwrap_or_default();
            return Err(
                NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                    graph_id: self.graph_id.clone(),
                    detail: format!("检测到从入口节点不可达的孤儿节点 `{orphan}`"),
                },
            );
        }

        // 反向 BFS：校验每个可达节点均可到达至少一个 End 节点（防止无出口死循环）。
        let mut can_reach_end: BTreeSet<&str> = BTreeSet::new();
        let mut rev_queue = VecDeque::new();
        for end_id in end_nodes {
            if can_reach_end.insert(end_id) {
                rev_queue.push_back(end_id);
            }
        }
        while let Some(curr) = rev_queue.pop_front() {
            if let Some(preds) = reverse_edges.get(curr) {
                for &pred in preds {
                    if can_reach_end.insert(pred) {
                        rev_queue.push_back(pred);
                    }
                }
            }
        }
        if can_reach_end.len() != self.nodes.len() {
            let trapped = self
                .nodes
                .keys()
                .find(|id| !can_reach_end.contains(id.as_str()))
                .cloned()
                .unwrap_or_default();
            return Err(
                NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                    graph_id: self.graph_id.clone(),
                    detail: format!("节点 `{trapped}` 无法到达任何 End 终止节点（疑似死循环）"),
                },
            );
        }

        Ok(())
    }
}

/// 叙事对话图集合基线快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueSetBaselineSnapshot {
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号（必须 `>= 1`）。
    pub revision: u64,
    /// 默认语言区域（规范 BCP-47）。
    pub default_locale: String,
    /// 默认对话图标识。
    pub default_graph_id: String,
    /// 当前活跃对话图标识。
    pub active_graph_id: String,
    /// 对话图映射表（键必须与 `graph.graph_id` 一致）。
    pub graphs: BTreeMap<String, NarrativeDialogueDeltaGraphRecord>,
    /// 受保护主线对话图标识集合。
    pub protected_mainline_graph_ids: BTreeSet<String>,
}

impl NarrativeDialogueSetBaselineSnapshot {
    /// 校验基线快照完整性。
    pub fn validate(&self) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
        validate_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "revision",
                detail: String::from("基线修订号必须 >= 1"),
            });
        }
        validate_bcp47_locale(&self.default_locale, "default_locale").map_err(|err| {
            NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "default_locale",
                detail: err.to_string(),
            }
        })?;
        validate_narrative_dialogue_id(&self.default_graph_id)?;
        validate_narrative_dialogue_id(&self.active_graph_id)?;

        if self.graphs.is_empty() {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "graphs",
                detail: String::from("对话图集合不能为空"),
            });
        }
        if self.graphs.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_GRAPHS {
            return Err(NarrativeDialogueDeltaPatchStoreError::LimitExceeded {
                field: "graphs",
                actual: self.graphs.len(),
                limit: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_GRAPHS,
            });
        }
        if !self.graphs.contains_key(&self.default_graph_id) {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "default_graph_id",
                detail: format!("默认对话图 `{}` 不存在于 graphs 中", self.default_graph_id),
            });
        }
        if !self.graphs.contains_key(&self.active_graph_id) {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "active_graph_id",
                detail: format!("活跃对话图 `{}` 不存在于 graphs 中", self.active_graph_id),
            });
        }

        for (key, graph) in &self.graphs {
            if key != &graph.graph_id {
                return Err(
                    NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation {
                        graph_id: key.clone(),
                        detail: format!("图映射键 `{key}` 与 graph_id `{}` 不一致", graph.graph_id),
                    },
                );
            }
            graph.validate()?;
        }

        for protected_id in &self.protected_mainline_graph_ids {
            validate_narrative_dialogue_id(protected_id)?;
            if !self.graphs.contains_key(protected_id) {
                return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                    field: "protected_mainline_graph_ids",
                    detail: format!("受保护主线图 `{protected_id}` 不存在于 graphs 中"),
                });
            }
        }
        Ok(())
    }

    /// 计算域分离的确定性 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn compute_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_DIALOGUE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.workspace_id);
        hasher.update(&self.revision.to_le_bytes());
        hash_str(&mut hasher, &self.default_locale);
        hash_str(&mut hasher, &self.default_graph_id);
        hash_str(&mut hasher, &self.active_graph_id);
        hash_len(&mut hasher, self.graphs.len());
        for (graph_id, graph) in &self.graphs {
            hash_str(&mut hasher, graph_id);
            hash_graph_record(&mut hasher, graph);
        }
        hash_str_set(&mut hasher, &self.protected_mainline_graph_ids);
        encode_hex(hasher.finalize().as_bytes())
    }
}

/// 标量字符串字段变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaStringChange {
    /// 变更前的值。
    pub before: String,
    /// 变更后的值。
    pub after: String,
}

/// 单张对话图增量条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaGraphChange {
    /// 目标对话图标识。
    pub graph_id: String,
    /// 增量操作类型。
    pub op: NarrativeDialogueDeltaOpKind,
    /// 变更前保护级别（`Add` 为 `None`，`Update` / `Remove` 为 `Some`）。
    pub before_protection: Option<NarrativeDialogueDeltaProtectionPolicy>,
    /// 变更后的完整图记录（`Remove` 为 `None`，`Add` / `Update` 为 `Some`）。
    pub after: Option<NarrativeDialogueDeltaGraphRecord>,
    /// 本次变更中移除或降级保护的主线节点标识集合。
    pub removed_protected_node_ids: BTreeSet<String>,
}

/// 预检审计单条发现记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaAuditFinding {
    /// 稳定诊断编码。
    pub code: String,
    /// 严重级别。
    pub severity: NarrativeDialogueDeltaAuditSeverity,
    /// 关联目标（图或节点标识）。
    pub target: String,
    /// 人类可读说明。
    pub message: String,
}

/// 补丁预检审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaPreflightAudit {
    /// 预检综合结论。
    pub verdict: NarrativeDialogueDeltaPreflightVerdict,
    /// 是否需要受保护图变更审批。
    pub requires_locked_graph_approval: bool,
    /// 是否需要受保护主线节点移除/降级审批。
    pub requires_protected_node_approval: bool,
    /// 是否需要受保护主线图集合策略变更审批。
    pub requires_mainline_policy_approval: bool,
    /// 受影响的受保护对话图标识集合。
    pub affected_locked_graph_ids: BTreeSet<String>,
    /// 受影响的受保护主线节点引用集合（格式 `"{graph_id}::{node_id}"`）。
    pub affected_protected_node_refs: BTreeSet<String>,
    /// 预检发现条目列表。
    pub findings: Vec<NarrativeDialogueDeltaAuditFinding>,
}

/// 补丁统计摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaPatchStats {
    /// 新增对话图数。
    pub added_graphs: u32,
    /// 更新对话图数。
    pub updated_graphs: u32,
    /// 删除对话图数。
    pub removed_graphs: u32,
    /// 新增受保护主线图策略条数。
    pub added_protected_mainline_graphs: u32,
    /// 移除受保护主线图策略条数。
    pub removed_protected_mainline_graphs: u32,
    /// 补丁载荷涉及的总节点数。
    pub total_nodes_in_delta: u32,
}

/// 受保护主线与锁定图审批选项。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaApprovalOptions {
    /// 是否全局允许修改或删除受保护对话图。
    pub allow_locked_graph_mutation: bool,
    /// 按图标识逐项放行的受保护对话图集合。
    pub approved_locked_graph_ids: BTreeSet<String>,
    /// 是否全局允许移除或降级受保护主线节点。
    pub allow_protected_mainline_node_removal: bool,
    /// 按节点标识（`node_id` 或 `"{graph_id}::{node_id}"`）逐项放行的受保护节点集合。
    pub approved_protected_node_ids: BTreeSet<String>,
    /// 是否允许变更 `protected_mainline_graph_ids` 保护集合。
    pub allow_protected_mainline_policy_change: bool,
}

/// 构造叙事对话增量补丁快照的参数封装。
#[derive(Debug, Clone)]
pub struct NarrativeDialogueDeltaPatchBuildParams<'a> {
    /// 补丁唯一标识。
    pub patch_id: &'a str,
    /// 单调递增逻辑序号（必须 `>= 1`）。
    pub sequence: u64,
    /// 提交作者标识。
    pub author: &'a str,
    /// 变更说明原因。
    pub reason: &'a str,
    /// 可选前驱快照的 `content_blake3_hex`。
    pub previous_snapshot_blake3_hex: Option<&'a str>,
    /// 确定性审批备注键值对。
    pub approval_notes: BTreeMap<String, String>,
}

/// 叙事对话增量补丁持久化快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaPatchSnapshot {
    /// Schema 版本号。
    pub schema_version: u32,
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 单调逻辑序号（`>= 1`）。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号（必须 `> base_revision`）。
    pub target_revision: u64,
    /// 基线快照 BLAKE3 摘要。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照 BLAKE3 摘要。
    pub target_snapshot_blake3_hex: String,
    /// 可选前驱持久化快照 `content_blake3_hex`。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 提交作者。
    pub author: String,
    /// 提交原因。
    pub reason: String,
    /// 默认语言区域变更。
    pub default_locale_delta: Option<NarrativeDialogueDeltaStringChange>,
    /// 默认对话图指针变更。
    pub default_graph_delta: Option<NarrativeDialogueDeltaStringChange>,
    /// 活跃对话图指针变更。
    pub active_graph_delta: Option<NarrativeDialogueDeltaStringChange>,
    /// 对话图增量集合（按 `graph_id` 确定性排序）。
    pub graph_deltas: BTreeMap<String, NarrativeDialogueDeltaGraphChange>,
    /// 受保护主线图集合增量（按 `graph_id` 确定性排序）。
    pub protected_mainline_graph_deltas: BTreeMap<String, NarrativeDialogueProtectedGraphDeltaOp>,
    /// 审批备注键值对。
    pub approval_notes: BTreeMap<String, String>,
    /// 统计信息。
    pub stats: NarrativeDialogueDeltaPatchStats,
    /// 预检审计结果。
    pub preflight_audit: NarrativeDialogueDeltaPreflightAudit,
    /// 内层业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 外层快照封装 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

impl NarrativeDialogueDeltaPatchSnapshot {
    /// 由两份已校验的基线快照自动推导、审计并封装双层摘要增量补丁快照。
    pub fn from_baselines(
        params: &NarrativeDialogueDeltaPatchBuildParams<'_>,
        base: &NarrativeDialogueSetBaselineSnapshot,
        target: &NarrativeDialogueSetBaselineSnapshot,
    ) -> Result<Self, NarrativeDialogueDeltaPatchStoreError> {
        validate_narrative_dialogue_patch_id(params.patch_id)?;
        if params.sequence == 0 {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "sequence",
                detail: String::from("补丁序号必须 >= 1"),
            });
        }
        validate_text_field("author", params.author, 1, MAX_NAME_LEN)?;
        validate_text_field(
            "reason",
            params.reason,
            1,
            NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_metadata(&params.approval_notes)?;
        if let Some(prev) = params.previous_snapshot_blake3_hex {
            validate_hex_digest("previous_snapshot_blake3_hex", prev)?;
        }

        base.validate()?;
        target.validate()?;

        if base.workspace_id != target.workspace_id {
            return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
                detail: format!(
                    "工作区标识不一致：base=`{}` vs target=`{}`",
                    base.workspace_id, target.workspace_id
                ),
            });
        }
        if target.revision <= base.revision {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "target_revision",
                detail: format!(
                    "目标修订号 {} 必须严格大于基线修订号 {}",
                    target.revision, base.revision
                ),
            });
        }

        let default_locale_delta = (base.default_locale != target.default_locale).then(|| {
            NarrativeDialogueDeltaStringChange {
                before: base.default_locale.clone(),
                after: target.default_locale.clone(),
            }
        });
        let default_graph_delta = (base.default_graph_id != target.default_graph_id).then(|| {
            NarrativeDialogueDeltaStringChange {
                before: base.default_graph_id.clone(),
                after: target.default_graph_id.clone(),
            }
        });
        let active_graph_delta = (base.active_graph_id != target.active_graph_id).then(|| {
            NarrativeDialogueDeltaStringChange {
                before: base.active_graph_id.clone(),
                after: target.active_graph_id.clone(),
            }
        });

        let mut graph_deltas = BTreeMap::new();
        for (graph_id, target_graph) in &target.graphs {
            match base.graphs.get(graph_id) {
                None => {
                    graph_deltas.insert(
                        graph_id.clone(),
                        NarrativeDialogueDeltaGraphChange {
                            graph_id: graph_id.clone(),
                            op: NarrativeDialogueDeltaOpKind::Add,
                            before_protection: None,
                            after: Some(target_graph.clone()),
                            removed_protected_node_ids: BTreeSet::new(),
                        },
                    );
                }
                Some(base_graph) if base_graph != target_graph => {
                    let base_protected = base_graph.effective_protected_nodes();
                    let target_protected = target_graph.effective_protected_nodes();
                    let removed_protected_node_ids: BTreeSet<String> = base_protected
                        .difference(&target_protected)
                        .cloned()
                        .collect();
                    graph_deltas.insert(
                        graph_id.clone(),
                        NarrativeDialogueDeltaGraphChange {
                            graph_id: graph_id.clone(),
                            op: NarrativeDialogueDeltaOpKind::Update,
                            before_protection: Some(base_graph.protection),
                            after: Some(target_graph.clone()),
                            removed_protected_node_ids,
                        },
                    );
                }
                Some(_) => {}
            }
        }
        for (graph_id, base_graph) in &base.graphs {
            if !target.graphs.contains_key(graph_id) {
                graph_deltas.insert(
                    graph_id.clone(),
                    NarrativeDialogueDeltaGraphChange {
                        graph_id: graph_id.clone(),
                        op: NarrativeDialogueDeltaOpKind::Remove,
                        before_protection: Some(base_graph.protection),
                        after: None,
                        removed_protected_node_ids: base_graph.effective_protected_nodes(),
                    },
                );
            }
        }

        let mut protected_mainline_graph_deltas = BTreeMap::new();
        for graph_id in &target.protected_mainline_graph_ids {
            if !base.protected_mainline_graph_ids.contains(graph_id) {
                protected_mainline_graph_deltas.insert(
                    graph_id.clone(),
                    NarrativeDialogueProtectedGraphDeltaOp::Add,
                );
            }
        }
        for graph_id in &base.protected_mainline_graph_ids {
            if !target.protected_mainline_graph_ids.contains(graph_id) {
                protected_mainline_graph_deltas.insert(
                    graph_id.clone(),
                    NarrativeDialogueProtectedGraphDeltaOp::Remove,
                );
            }
        }

        let total_deltas = graph_deltas.len()
            + protected_mainline_graph_deltas.len()
            + usize::from(default_locale_delta.is_some())
            + usize::from(default_graph_delta.is_some())
            + usize::from(active_graph_delta.is_some());
        if total_deltas == 0 {
            return Err(NarrativeDialogueDeltaPatchStoreError::EmptyDeltaPatch);
        }
        if total_deltas > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_DELTAS {
            return Err(NarrativeDialogueDeltaPatchStoreError::LimitExceeded {
                field: "deltas",
                actual: total_deltas,
                limit: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_DELTAS,
            });
        }

        let stats = compute_stats(&graph_deltas, &protected_mainline_graph_deltas);
        let preflight_audit =
            compute_preflight_audit(base, &graph_deltas, &protected_mainline_graph_deltas);

        let mut snapshot = Self {
            schema_version: NARRATIVE_DIALOGUE_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id.to_owned(),
            sequence: params.sequence,
            workspace_id: base.workspace_id.clone(),
            base_revision: base.revision,
            target_revision: target.revision,
            base_snapshot_blake3_hex: base.compute_blake3_hex(),
            target_snapshot_blake3_hex: target.compute_blake3_hex(),
            previous_snapshot_blake3_hex: params.previous_snapshot_blake3_hex.map(str::to_owned),
            author: params.author.to_owned(),
            reason: params.reason.to_owned(),
            default_locale_delta,
            default_graph_delta,
            active_graph_delta,
            graph_deltas,
            protected_mainline_graph_deltas,
            approval_notes: params.approval_notes.clone(),
            stats,
            preflight_audit,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 计算业务载荷域分离 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_DIALOGUE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.workspace_id);
        hasher.update(&self.base_revision.to_le_bytes());
        hasher.update(&self.target_revision.to_le_bytes());
        hash_str(&mut hasher, &self.base_snapshot_blake3_hex);
        hash_str(&mut hasher, &self.target_snapshot_blake3_hex);
        hash_opt_string_change(&mut hasher, self.default_locale_delta.as_ref());
        hash_opt_string_change(&mut hasher, self.default_graph_delta.as_ref());
        hash_opt_string_change(&mut hasher, self.active_graph_delta.as_ref());
        hash_len(&mut hasher, self.graph_deltas.len());
        for (graph_id, change) in &self.graph_deltas {
            hash_str(&mut hasher, graph_id);
            hash_str(&mut hasher, &change.graph_id);
            hash_str(&mut hasher, change.op.as_str());
            match change.before_protection {
                Some(policy) => {
                    hasher.update(&[1]);
                    hash_str(&mut hasher, policy.as_str());
                }
                None => {
                    hasher.update(&[0]);
                }
            }
            match &change.after {
                Some(graph) => {
                    hasher.update(&[1]);
                    hash_graph_record(&mut hasher, graph);
                }
                None => {
                    hasher.update(&[0]);
                }
            }
            hash_str_set(&mut hasher, &change.removed_protected_node_ids);
        }
        hash_len(&mut hasher, self.protected_mainline_graph_deltas.len());
        for (graph_id, op) in &self.protected_mainline_graph_deltas {
            hash_str(&mut hasher, graph_id);
            hash_str(&mut hasher, op.as_str());
        }
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 计算封装快照域分离 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_DIALOGUE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.patch_id);
        hasher.update(&self.sequence.to_le_bytes());
        hash_opt_str(&mut hasher, self.previous_snapshot_blake3_hex.as_deref());
        hash_str(&mut hasher, &self.author);
        hash_str(&mut hasher, &self.reason);
        hash_str_map(&mut hasher, &self.approval_notes);
        hasher.update(&self.stats.added_graphs.to_le_bytes());
        hasher.update(&self.stats.updated_graphs.to_le_bytes());
        hasher.update(&self.stats.removed_graphs.to_le_bytes());
        hasher.update(&self.stats.added_protected_mainline_graphs.to_le_bytes());
        hasher.update(&self.stats.removed_protected_mainline_graphs.to_le_bytes());
        hasher.update(&self.stats.total_nodes_in_delta.to_le_bytes());
        hash_str(&mut hasher, self.preflight_audit.verdict.as_str());
        hasher.update(&[
            u8::from(self.preflight_audit.requires_locked_graph_approval),
            u8::from(self.preflight_audit.requires_protected_node_approval),
            u8::from(self.preflight_audit.requires_mainline_policy_approval),
        ]);
        hash_str_set(&mut hasher, &self.preflight_audit.affected_locked_graph_ids);
        hash_str_set(
            &mut hasher,
            &self.preflight_audit.affected_protected_node_refs,
        );
        hash_len(&mut hasher, self.preflight_audit.findings.len());
        for finding in &self.preflight_audit.findings {
            hash_str(&mut hasher, &finding.code);
            hash_str(&mut hasher, finding.severity.as_str());
            hash_str(&mut hasher, &finding.target);
            hash_str(&mut hasher, &finding.message);
        }
        hash_str(&mut hasher, &self.payload_blake3_hex);
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 校验快照版本号、字段合法性、统计一致性与双层 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
        if self.schema_version != NARRATIVE_DIALOGUE_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                NarrativeDialogueDeltaPatchStoreError::UnsupportedSchemaVersion {
                    found: self.schema_version,
                    expected: NARRATIVE_DIALOGUE_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        validate_narrative_dialogue_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "sequence",
                detail: String::from("补丁序号必须 >= 1"),
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        if self.base_revision == 0 || self.target_revision <= self.base_revision {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "target_revision",
                detail: format!(
                    "修订号范围非法：base={} target={}",
                    self.base_revision, self.target_revision
                ),
            });
        }
        validate_hex_digest("base_snapshot_blake3_hex", &self.base_snapshot_blake3_hex)?;
        validate_hex_digest(
            "target_snapshot_blake3_hex",
            &self.target_snapshot_blake3_hex,
        )?;
        if let Some(prev) = &self.previous_snapshot_blake3_hex {
            validate_hex_digest("previous_snapshot_blake3_hex", prev)?;
        }
        validate_text_field("author", &self.author, 1, MAX_NAME_LEN)?;
        validate_text_field(
            "reason",
            &self.reason,
            1,
            NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_metadata(&self.approval_notes)?;

        if let Some(delta) = &self.default_locale_delta {
            validate_bcp47_locale(&delta.before, "default_locale_delta.before").map_err(|err| {
                NarrativeDialogueDeltaPatchStoreError::InvalidField {
                    field: "default_locale_delta.before",
                    detail: err.to_string(),
                }
            })?;
            validate_bcp47_locale(&delta.after, "default_locale_delta.after").map_err(|err| {
                NarrativeDialogueDeltaPatchStoreError::InvalidField {
                    field: "default_locale_delta.after",
                    detail: err.to_string(),
                }
            })?;
            if delta.before == delta.after {
                return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                    field: "default_locale_delta",
                    detail: String::from("默认语言区域变更前后值相同"),
                });
            }
        }
        if let Some(delta) = &self.default_graph_delta {
            validate_narrative_dialogue_id(&delta.before)?;
            validate_narrative_dialogue_id(&delta.after)?;
            if delta.before == delta.after {
                return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                    field: "default_graph_delta",
                    detail: String::from("默认对话图指针变更前后值相同"),
                });
            }
        }
        if let Some(delta) = &self.active_graph_delta {
            validate_narrative_dialogue_id(&delta.before)?;
            validate_narrative_dialogue_id(&delta.after)?;
            if delta.before == delta.after {
                return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                    field: "active_graph_delta",
                    detail: String::from("活跃对话图指针变更前后值相同"),
                });
            }
        }

        let total_deltas = self.graph_deltas.len()
            + self.protected_mainline_graph_deltas.len()
            + usize::from(self.default_locale_delta.is_some())
            + usize::from(self.default_graph_delta.is_some())
            + usize::from(self.active_graph_delta.is_some());
        if total_deltas == 0 {
            return Err(NarrativeDialogueDeltaPatchStoreError::EmptyDeltaPatch);
        }
        if total_deltas > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_DELTAS {
            return Err(NarrativeDialogueDeltaPatchStoreError::LimitExceeded {
                field: "deltas",
                actual: total_deltas,
                limit: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_DELTAS,
            });
        }

        for (key, change) in &self.graph_deltas {
            validate_narrative_dialogue_id(key)?;
            if key != &change.graph_id {
                return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                    field: "graph_deltas",
                    detail: format!("图增量键 `{key}` 与 graph_id `{}` 不一致", change.graph_id),
                });
            }
            match change.op {
                NarrativeDialogueDeltaOpKind::Add => {
                    if change.before_protection.is_some() {
                        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                            field: "before_protection",
                            detail: format!("Add 操作 `{key}` 不可设置 before_protection"),
                        });
                    }
                    let Some(graph) = &change.after else {
                        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                            field: "after",
                            detail: format!("Add 操作 `{key}` 必须提供目标对话图"),
                        });
                    };
                    if &graph.graph_id != key {
                        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                            field: "after.graph_id",
                            detail: format!("Add 操作 `{key}` 的目标 graph_id 不一致"),
                        });
                    }
                    graph.validate()?;
                }
                NarrativeDialogueDeltaOpKind::Update => {
                    if change.before_protection.is_none() {
                        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                            field: "before_protection",
                            detail: format!("Update 操作 `{key}` 必须提供 before_protection"),
                        });
                    }
                    let Some(graph) = &change.after else {
                        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                            field: "after",
                            detail: format!("Update 操作 `{key}` 必须提供目标对话图"),
                        });
                    };
                    if &graph.graph_id != key {
                        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                            field: "after.graph_id",
                            detail: format!("Update 操作 `{key}` 的目标 graph_id 不一致"),
                        });
                    }
                    graph.validate()?;
                }
                NarrativeDialogueDeltaOpKind::Remove => {
                    if change.before_protection.is_none() {
                        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                            field: "before_protection",
                            detail: format!("Remove 操作 `{key}` 必须提供 before_protection"),
                        });
                    }
                    if change.after.is_some() {
                        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                            field: "after",
                            detail: format!("Remove 操作 `{key}` 不可携带 after 图记录"),
                        });
                    }
                }
            }
            for node_id in &change.removed_protected_node_ids {
                validate_narrative_dialogue_id(node_id)?;
            }
        }

        for graph_id in self.protected_mainline_graph_deltas.keys() {
            validate_narrative_dialogue_id(graph_id)?;
        }

        if self.preflight_audit.findings.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(NarrativeDialogueDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.preflight_audit.findings.len(),
                limit: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }

        let expected_stats =
            compute_stats(&self.graph_deltas, &self.protected_mainline_graph_deltas);
        if self.stats != expected_stats {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "stats",
                detail: String::from("补丁统计摘要与增量载荷不一致"),
            });
        }

        validate_hex_digest("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_hex_digest("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(NarrativeDialogueDeltaPatchStoreError::DigestMismatch {
                layer: "payload_blake3_hex",
                expected: expected_payload,
                actual: self.payload_blake3_hex.clone(),
            });
        }
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(NarrativeDialogueDeltaPatchStoreError::DigestMismatch {
                layer: "content_blake3_hex",
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    /// 提取轻量摘要信息。
    #[must_use]
    pub fn summary(&self) -> NarrativeDialogueDeltaPatchSummary {
        NarrativeDialogueDeltaPatchSummary {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            author: self.author.clone(),
            verdict: self.preflight_audit.verdict,
            stats: self.stats,
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 历史列表与查询返回的补丁轻量摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaPatchSummary {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 单调逻辑序号。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 提交作者。
    pub author: String,
    /// 预检审计结论。
    pub verdict: NarrativeDialogueDeltaPreflightVerdict,
    /// 统计信息。
    pub stats: NarrativeDialogueDeltaPatchStats,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 封装快照 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 双补丁快照结构化差异条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaPatchDiffEntry {
    /// 差异作用域（例如 `graph`、`protected_mainline`、`header`）。
    pub scope: String,
    /// 差异键标识。
    pub key: String,
    /// 变更类别。
    pub kind: NarrativeDialogueDeltaPatchDiffChangeKind,
    /// 变更前摘要。
    pub before_summary: Option<String>,
    /// 变更后摘要。
    pub after_summary: Option<String>,
}

/// 双补丁快照结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaPatchDiff {
    /// 起始补丁标识。
    pub from_patch_id: String,
    /// 目标补丁标识。
    pub to_patch_id: String,
    /// 起始序号。
    pub from_sequence: u64,
    /// 目标序号。
    pub to_sequence: u64,
    /// 结构化差异列表（确定性有序）。
    pub entries: Vec<NarrativeDialogueDeltaPatchDiffEntry>,
    /// 差异报告域分离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

/// 存储引擎配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStoreConfig {
    /// 历史环最大保留条数。
    pub max_history: usize,
    /// 损坏隔离区最大保留条数。
    pub max_quarantine: usize,
    /// 单文件允许的最大字节数。
    pub max_payload_bytes: usize,
}

impl Default for NarrativeDialogueDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: NARRATIVE_DIALOGUE_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: NARRATIVE_DIALOGUE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        }
    }
}

impl NarrativeDialogueDeltaPatchStoreConfig {
    /// 校验配置边界合法性。
    pub fn validate(&self) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
        if self.max_history == 0
            || self.max_history > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_HISTORY_LIMIT
        {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidConfig {
                field: "max_history",
                detail: format!(
                    "max_history 必须在 1..={} 之间，当前为 {}",
                    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_HISTORY_LIMIT, self.max_history
                ),
            });
        }
        if self.max_quarantine == 0
            || self.max_quarantine > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_QUARANTINE_LIMIT
        {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidConfig {
                field: "max_quarantine",
                detail: format!(
                    "max_quarantine 必须在 1..={} 之间，当前为 {}",
                    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_QUARANTINE_LIMIT, self.max_quarantine
                ),
            });
        }
        if self.max_payload_bytes < 1024
            || self.max_payload_bytes > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES
        {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidConfig {
                field: "max_payload_bytes",
                detail: format!(
                    "max_payload_bytes 必须在 1024..={} 之间，当前为 {}",
                    NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES, self.max_payload_bytes
                ),
            });
        }
        Ok(())
    }
}

/// 原子写入故障注入模式（用于确定性崩溃恢复测试）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeDialogueDeltaPatchFaultInjection {
    /// 正常写入，不注入故障。
    None,
    /// 写入并刷盘临时文件后、替换活跃文件前中断（活跃文件应保持原状）。
    FailBeforeReplace,
    /// 替换阶段模拟失败并自动从 `.bak` 回滚恢复活跃文件。
    FailDuringReplaceRollback,
    /// 模拟主文件半写崩溃截断（需后续通过 `recover()` 或 `load_active_safe()` 自愈）。
    SimulateHalfWriteCrash,
}

/// 自愈恢复数据来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeDialogueDeltaPatchRecoverySource {
    /// 直接来自当前有效活跃文件。
    Active,
    /// 从 `.bak` 轮转备份恢复。
    Backup,
    /// 从有界历史环中最新有效快照恢复。
    History,
    /// 目录为空或无可恢复有效快照。
    Empty,
}

/// 隔离区损坏文件记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchQuarantineRecord {
    /// 隔离区文件名。
    pub file_name: String,
    /// 完整路径。
    pub path: PathBuf,
    /// 文件字节大小。
    pub byte_len: u64,
}

/// 崩溃恢复执行报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchRecoveryReport {
    /// 最终恢复来源。
    pub source: NarrativeDialogueDeltaPatchRecoverySource,
    /// 恢复后的活跃补丁快照（空目录时为 `None`）。
    pub active_snapshot: Option<NarrativeDialogueDeltaPatchSnapshot>,
    /// 本次清理的残留临时文件数。
    pub cleaned_temp_files: usize,
    /// 本次隔离的损坏文件列表。
    pub quarantined_files: Vec<PathBuf>,
    /// 本次裁剪的旧隔离文件数。
    pub pruned_quarantine_files: usize,
}

/// 安全自愈加载结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchSafeLoadOutcome {
    /// 加载到的活跃快照。
    pub snapshot: Option<NarrativeDialogueDeltaPatchSnapshot>,
    /// 是否触发了自愈恢复。
    pub recovered: bool,
    /// 最终恢复来源。
    pub source: NarrativeDialogueDeltaPatchRecoverySource,
    /// 隔离的损坏文件列表。
    pub quarantined_files: Vec<PathBuf>,
}

/// 原子保存结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchSaveReport {
    /// 保存成功的补丁标识。
    pub patch_id: String,
    /// 保存成功的逻辑序号。
    pub sequence: u64,
    /// 落盘文件字节数。
    pub bytes_written: usize,
    /// 是否将前驱活跃快照归档至历史环。
    pub archived_previous_sequence: Option<u64>,
    /// 因超过 `max_history` 裁剪掉的历史条数。
    pub pruned_history_entries: usize,
    /// 封装快照 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 原子回滚结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchRollbackReport {
    /// 回滚目标补丁标识。
    pub restored_patch_id: String,
    /// 回滚目标逻辑序号。
    pub restored_sequence: u64,
    /// 回滚前活跃快照序号（如有）。
    pub previous_active_sequence: Option<u64>,
    /// 回滚后活跃快照 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 叙事对话增量补丁原子存储引擎错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeDialogueDeltaPatchStoreError {
    /// 配置参数非法。
    InvalidConfig {
        /// 字段名。
        field: &'static str,
        /// 错误详情。
        detail: String,
    },
    /// 字段值非法。
    InvalidField {
        /// 字段名。
        field: &'static str,
        /// 错误详情。
        detail: String,
    },
    /// 集合或文本长度超限。
    LimitExceeded {
        /// 字段名。
        field: &'static str,
        /// 实际大小。
        actual: usize,
        /// 允许上限。
        limit: usize,
    },
    /// 对话图拓扑不变量违规。
    GraphInvariantViolation {
        /// 对话图标识。
        graph_id: String,
        /// 违规详情。
        detail: String,
    },
    /// 不支持的 Schema 版本。
    UnsupportedSchemaVersion {
        /// 实际发现版本。
        found: u32,
        /// 期望版本。
        expected: u32,
    },
    /// 补丁无任何实际变更。
    EmptyDeltaPatch,
    /// 基线与补丁不匹配（工作区、修订号或基线摘要不一致）。
    BaselineMismatch {
        /// 不匹配说明。
        detail: String,
    },
    /// 缺少受保护图、主线节点或保护策略变更审批。
    ApprovalRequired {
        /// 阻断原因说明。
        detail: String,
    },
    /// 双层 BLAKE3 摘要校验失败（疑似篡改或损坏）。
    DigestMismatch {
        /// 摘要层级名称。
        layer: &'static str,
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
    /// 序号或前驱链不满足单调递增约束。
    SequenceConflict {
        /// 冲突详情。
        detail: String,
    },
    /// RON/JSON 解析或序列化错误。
    Serialization {
        /// 编解码格式。
        format: &'static str,
        /// 错误详情。
        detail: String,
    },
    /// 文件载荷超过允许字节上限。
    PayloadTooLarge {
        /// 实际字节数。
        actual: usize,
        /// 允许上限。
        limit: usize,
    },
    /// 目标补丁或历史序号未找到。
    NotFound {
        /// 查找目标说明。
        target: String,
    },
    /// 注入的确定性故障。
    InjectedFault {
        /// 故障阶段说明。
        stage: &'static str,
    },
    /// 底层文件系统 I/O 错误。
    Io {
        /// 操作上下文。
        action: &'static str,
        /// 错误详情。
        detail: String,
    },
}

impl fmt::Display for NarrativeDialogueDeltaPatchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, detail } => {
                write!(f, "存储配置 `{field}` 非法：{detail}")
            }
            Self::InvalidField { field, detail } => write!(f, "字段 `{field}` 非法：{detail}"),
            Self::LimitExceeded {
                field,
                actual,
                limit,
            } => write!(f, "字段 `{field}` 超出上限：实际 {actual}，上限 {limit}"),
            Self::GraphInvariantViolation { graph_id, detail } => {
                if graph_id.is_empty() {
                    write!(f, "对话图拓扑不变量违规：{detail}")
                } else {
                    write!(f, "对话图 `{graph_id}` 拓扑不变量违规：{detail}")
                }
            }
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(f, "不支持的 Schema 版本：发现 {found}，期望 {expected}")
            }
            Self::EmptyDeltaPatch => write!(f, "增量补丁不包含任何实际变更"),
            Self::BaselineMismatch { detail } => write!(f, "基线不匹配：{detail}"),
            Self::ApprovalRequired { detail } => write!(f, "缺少显式审批门禁授权：{detail}"),
            Self::DigestMismatch {
                layer,
                expected,
                actual,
            } => write!(
                f,
                "摘要校验失败（{layer}）：期望 `{expected}`，实际 `{actual}`"
            ),
            Self::SequenceConflict { detail } => write!(f, "序号或状态链冲突：{detail}"),
            Self::Serialization { format, detail } => {
                write!(f, "{format} 编解码失败：{detail}")
            }
            Self::PayloadTooLarge { actual, limit } => {
                write!(f, "快照载荷过大：实际 {actual} 字节，上限 {limit} 字节")
            }
            Self::NotFound { target } => write!(f, "未找到目标补丁：{target}"),
            Self::InjectedFault { stage } => write!(f, "触发确定性故障注入：{stage}"),
            Self::Io { action, detail } => write!(f, "文件系统操作 `{action}` 失败：{detail}"),
        }
    }
}

impl std::error::Error for NarrativeDialogueDeltaPatchStoreError {}

impl From<NarrativeDialogueDeltaPatchStoreError> for PersistError {
    fn from(err: NarrativeDialogueDeltaPatchStoreError) -> Self {
        Self::MalformedPayload(err.to_string())
    }
}

/// 叙事对话增量补丁原子存储引擎。
#[derive(Debug, Clone)]
pub struct NarrativeDialogueDeltaPatchStore {
    root_dir: PathBuf,
    config: NarrativeDialogueDeltaPatchStoreConfig,
}

impl NarrativeDialogueDeltaPatchStore {
    /// 使用默认配置打开（必要时创建）存储目录。
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, NarrativeDialogueDeltaPatchStoreError> {
        Self::open_with_config(root_dir, NarrativeDialogueDeltaPatchStoreConfig::default())
    }

    /// 使用自定义配置打开（必要时创建）存储目录。
    pub fn open_with_config(
        root_dir: impl AsRef<Path>,
        config: NarrativeDialogueDeltaPatchStoreConfig,
    ) -> Result<Self, NarrativeDialogueDeltaPatchStoreError> {
        config.validate()?;
        let root_dir = root_dir.as_ref().to_path_buf();
        let store = Self { root_dir, config };
        fs::create_dir_all(&store.root_dir).map_err(|err| {
            NarrativeDialogueDeltaPatchStoreError::Io {
                action: "create_root_dir",
                detail: err.to_string(),
            }
        })?;
        fs::create_dir_all(store.history_dir()).map_err(|err| {
            NarrativeDialogueDeltaPatchStoreError::Io {
                action: "create_history_dir",
                detail: err.to_string(),
            }
        })?;
        fs::create_dir_all(store.quarantine_dir()).map_err(|err| {
            NarrativeDialogueDeltaPatchStoreError::Io {
                action: "create_quarantine_dir",
                detail: err.to_string(),
            }
        })?;
        Ok(store)
    }

    /// 返回存储根目录路径。
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// 返回当前活跃补丁快照文件路径。
    #[must_use]
    pub fn active_path(&self) -> PathBuf {
        self.root_dir
            .join(NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    /// 返回活跃快照轮转备份路径。
    #[must_use]
    pub fn backup_path(&self) -> PathBuf {
        self.root_dir.join(format!(
            "{NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_DIALOGUE_DELTA_PATCH_BACKUP_SUFFIX}"
        ))
    }

    /// 返回有界历史环目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回当前生效存储配置。
    #[must_use]
    pub const fn config(&self) -> &NarrativeDialogueDeltaPatchStoreConfig {
        &self.config
    }

    /// 原子保存新的叙事对话增量补丁快照。
    pub fn save_snapshot(
        &self,
        snapshot: &NarrativeDialogueDeltaPatchSnapshot,
    ) -> Result<NarrativeDialogueDeltaPatchSaveReport, NarrativeDialogueDeltaPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, NarrativeDialogueDeltaPatchFaultInjection::None)
    }

    /// 支持故障注入的原子保存接口（`.tmp` 写入 + `sync_all` + `.bak` 轮转 + 原子替换 + 回读校验）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &NarrativeDialogueDeltaPatchSnapshot,
        fault: NarrativeDialogueDeltaPatchFaultInjection,
    ) -> Result<NarrativeDialogueDeltaPatchSaveReport, NarrativeDialogueDeltaPatchStoreError> {
        snapshot.validate()?;

        let previous_active = if self.active_path().exists() {
            Some(self.read_validated_ron_file(&self.active_path())?)
        } else {
            None
        };

        if let Some(prev) = &previous_active {
            if snapshot.sequence <= prev.sequence {
                return Err(NarrativeDialogueDeltaPatchStoreError::SequenceConflict {
                    detail: format!(
                        "新补丁序号 {} 必须严格大于当前活跃序号 {}",
                        snapshot.sequence, prev.sequence
                    ),
                });
            }
            if let Some(expected_prev_hash) = &snapshot.previous_snapshot_blake3_hex
                && expected_prev_hash != &prev.content_blake3_hex
            {
                return Err(NarrativeDialogueDeltaPatchStoreError::SequenceConflict {
                    detail: format!(
                        "前驱快照摘要不匹配：声明 `{expected_prev_hash}`，当前活跃 `{}`",
                        prev.content_blake3_hex
                    ),
                });
            }
        }

        let canonical_ron = to_canonical_narrative_dialogue_delta_patch_ron(snapshot)?;
        let payload_bytes = canonical_ron.as_bytes();
        if payload_bytes.len() > self.config.max_payload_bytes {
            return Err(NarrativeDialogueDeltaPatchStoreError::PayloadTooLarge {
                actual: payload_bytes.len(),
                limit: self.config.max_payload_bytes,
            });
        }

        let active_path = self.active_path();
        let backup_path = self.backup_path();

        let mut tmp = Builder::new()
            .prefix(".narrative_dialogue_delta_patch_")
            .suffix(NARRATIVE_DIALOGUE_DELTA_PATCH_TEMP_SUFFIX)
            .tempfile_in(&self.root_dir)
            .map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                action: "create_temp_file",
                detail: err.to_string(),
            })?;
        tmp.write_all(payload_bytes)
            .map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                action: "write_temp_file",
                detail: err.to_string(),
            })?;
        tmp.as_file()
            .sync_all()
            .map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                action: "sync_temp_file",
                detail: err.to_string(),
            })?;

        if fault == NarrativeDialogueDeltaPatchFaultInjection::FailBeforeReplace {
            drop(tmp);
            return Err(NarrativeDialogueDeltaPatchStoreError::InjectedFault {
                stage: "FailBeforeReplace",
            });
        }

        let had_active = active_path.exists();
        if had_active {
            fs::copy(&active_path, &backup_path).map_err(|err| {
                NarrativeDialogueDeltaPatchStoreError::Io {
                    action: "create_backup",
                    detail: err.to_string(),
                }
            })?;
            sync_file_path(&backup_path)?;
        }

        if fault == NarrativeDialogueDeltaPatchFaultInjection::FailDuringReplaceRollback {
            drop(tmp);
            if had_active && backup_path.exists() {
                let _ = fs::copy(&backup_path, &active_path);
                let _ = fs::remove_file(&backup_path);
            }
            return Err(NarrativeDialogueDeltaPatchStoreError::InjectedFault {
                stage: "FailDuringReplaceRollback",
            });
        }

        if fault == NarrativeDialogueDeltaPatchFaultInjection::SimulateHalfWriteCrash {
            drop(tmp);
            let half_len = payload_bytes.len() / 2;
            fs::write(&active_path, &payload_bytes[..half_len]).map_err(|err| {
                NarrativeDialogueDeltaPatchStoreError::Io {
                    action: "simulate_half_write",
                    detail: err.to_string(),
                }
            })?;
            return Err(NarrativeDialogueDeltaPatchStoreError::InjectedFault {
                stage: "SimulateHalfWriteCrash",
            });
        }

        persist_temp_atomic(tmp, &active_path)?;
        sync_file_path(&active_path)?;

        // 回读逐字节与语义校验。
        let readback_bytes =
            fs::read(&active_path).map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                action: "readback_verify",
                detail: err.to_string(),
            })?;
        if readback_bytes != payload_bytes {
            if had_active && backup_path.exists() {
                let _ = fs::copy(&backup_path, &active_path);
            }
            return Err(NarrativeDialogueDeltaPatchStoreError::Io {
                action: "readback_verify",
                detail: String::from("回读字节与写入载荷不一致"),
            });
        }
        let readback_snapshot = parse_narrative_dialogue_delta_patch_ron_bytes(&readback_bytes)?;
        if &readback_snapshot != snapshot {
            if had_active && backup_path.exists() {
                let _ = fs::copy(&backup_path, &active_path);
            }
            return Err(NarrativeDialogueDeltaPatchStoreError::Io {
                action: "readback_semantic_verify",
                detail: String::from("回读语义快照与写入对象不一致"),
            });
        }

        // 将前驱活跃快照归档至有界历史环。
        let archived_previous_sequence = if let Some(prev) = &previous_active {
            self.write_history_entry(prev)?;
            Some(prev.sequence)
        } else {
            None
        };
        let pruned_history_entries = self.prune_history()?;

        if backup_path.exists() {
            let _ = fs::remove_file(&backup_path);
        }

        Ok(NarrativeDialogueDeltaPatchSaveReport {
            patch_id: snapshot.patch_id.clone(),
            sequence: snapshot.sequence,
            bytes_written: payload_bytes.len(),
            archived_previous_sequence,
            pruned_history_entries,
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        })
    }

    /// 严格读取当前活跃补丁快照（损坏时不自动回退，显式报错）。
    pub fn load_active(
        &self,
    ) -> Result<Option<NarrativeDialogueDeltaPatchSnapshot>, NarrativeDialogueDeltaPatchStoreError>
    {
        let active_path = self.active_path();
        if !active_path.exists() {
            return Ok(None);
        }
        let snapshot = self.read_validated_ron_file(&active_path)?;
        Ok(Some(snapshot))
    }

    /// 自愈模式读取当前活跃补丁快照（遇到损坏自动隔离并按 `.bak` -> 最新有效历史恢复）。
    pub fn load_active_safe(
        &self,
    ) -> Result<NarrativeDialogueDeltaPatchSafeLoadOutcome, NarrativeDialogueDeltaPatchStoreError>
    {
        if self.active_path().exists()
            && let Ok(snapshot) = self.read_validated_ron_file(&self.active_path())
        {
            return Ok(NarrativeDialogueDeltaPatchSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovered: false,
                source: NarrativeDialogueDeltaPatchRecoverySource::Active,
                quarantined_files: Vec::new(),
            });
        }
        let report = self.recover()?;
        Ok(NarrativeDialogueDeltaPatchSafeLoadOutcome {
            snapshot: report.active_snapshot,
            recovered: !matches!(
                report.source,
                NarrativeDialogueDeltaPatchRecoverySource::Active
                    | NarrativeDialogueDeltaPatchRecoverySource::Empty
            ),
            source: report.source,
            quarantined_files: report.quarantined_files,
        })
    }

    /// 幂等崩溃恢复：清理残留 `.tmp`、校验活跃文件、隔离坏文件并按 `.bak` -> 历史环恢复。
    pub fn recover(
        &self,
    ) -> Result<NarrativeDialogueDeltaPatchRecoveryReport, NarrativeDialogueDeltaPatchStoreError>
    {
        let cleaned_temp_files = self.clean_temp_files()?;
        let mut quarantined_files = Vec::new();

        let active_path = self.active_path();
        if active_path.exists() {
            if let Ok(snapshot) = self.read_validated_ron_file(&active_path) {
                if self.backup_path().exists() {
                    let _ = fs::remove_file(self.backup_path());
                }
                let pruned_quarantine_files = self.prune_quarantine()?;
                return Ok(NarrativeDialogueDeltaPatchRecoveryReport {
                    source: NarrativeDialogueDeltaPatchRecoverySource::Active,
                    active_snapshot: Some(snapshot),
                    cleaned_temp_files,
                    quarantined_files,
                    pruned_quarantine_files,
                });
            }
            let q_path = self.quarantine_file(&active_path, "active")?;
            quarantined_files.push(q_path);
        }

        let backup_path = self.backup_path();
        if backup_path.exists() {
            match self.read_validated_ron_file(&backup_path) {
                Ok(snapshot) => {
                    self.write_canonical_active_raw(&snapshot)?;
                    let _ = fs::remove_file(&backup_path);
                    let pruned_quarantine_files = self.prune_quarantine()?;
                    return Ok(NarrativeDialogueDeltaPatchRecoveryReport {
                        source: NarrativeDialogueDeltaPatchRecoverySource::Backup,
                        active_snapshot: Some(snapshot),
                        cleaned_temp_files,
                        quarantined_files,
                        pruned_quarantine_files,
                    });
                }
                Err(_) => {
                    let q_path = self.quarantine_file(&backup_path, "backup")?;
                    quarantined_files.push(q_path);
                }
            }
        }

        // 从历史环按序号降序寻找最新有效快照。
        let mut history_files = self.list_history_file_paths()?;
        history_files.sort();
        history_files.reverse();
        for path in history_files {
            match self.read_validated_ron_file(&path) {
                Ok(snapshot) => {
                    self.write_canonical_active_raw(&snapshot)?;
                    let pruned_quarantine_files = self.prune_quarantine()?;
                    return Ok(NarrativeDialogueDeltaPatchRecoveryReport {
                        source: NarrativeDialogueDeltaPatchRecoverySource::History,
                        active_snapshot: Some(snapshot),
                        cleaned_temp_files,
                        quarantined_files,
                        pruned_quarantine_files,
                    });
                }
                Err(_) => {
                    let q_path = self.quarantine_file(&path, "history")?;
                    quarantined_files.push(q_path);
                }
            }
        }

        let pruned_quarantine_files = self.prune_quarantine()?;
        Ok(NarrativeDialogueDeltaPatchRecoveryReport {
            source: NarrativeDialogueDeltaPatchRecoverySource::Empty,
            active_snapshot: None,
            cleaned_temp_files,
            quarantined_files,
            pruned_quarantine_files,
        })
    }

    /// 严格从 `.bak` 备份恢复活跃文件（`.bak` 不存在或损坏时直接报错）。
    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<NarrativeDialogueDeltaPatchSnapshot, NarrativeDialogueDeltaPatchStoreError> {
        let backup_path = self.backup_path();
        if !backup_path.exists() {
            return Err(NarrativeDialogueDeltaPatchStoreError::NotFound {
                target: String::from("backup (.bak)"),
            });
        }
        let snapshot = self.read_validated_ron_file(&backup_path)?;
        self.write_canonical_active_raw(&snapshot)?;
        let _ = fs::remove_file(&backup_path);
        Ok(snapshot)
    }

    /// 列出所有有效历史快照与当前活跃快照摘要（按 `sequence` 升序去重）。
    pub fn list_history(
        &self,
    ) -> Result<Vec<NarrativeDialogueDeltaPatchSummary>, NarrativeDialogueDeltaPatchStoreError>
    {
        let mut by_seq: BTreeMap<u64, NarrativeDialogueDeltaPatchSummary> = BTreeMap::new();
        for path in self.list_history_file_paths()? {
            if let Ok(snapshot) = self.read_validated_ron_file(&path) {
                by_seq.insert(snapshot.sequence, snapshot.summary());
            }
        }
        if let Some(active) = self.load_active()? {
            by_seq.insert(active.sequence, active.summary());
        }
        Ok(by_seq.into_values().collect())
    }

    /// 按逻辑序号读取历史或当前活跃快照。
    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<NarrativeDialogueDeltaPatchSnapshot, NarrativeDialogueDeltaPatchStoreError> {
        if let Some(active) = self.load_active()?
            && active.sequence == sequence
        {
            return Ok(active);
        }
        let path = self.history_file_path(sequence);
        if path.exists() {
            return self.read_validated_ron_file(&path);
        }
        Err(NarrativeDialogueDeltaPatchStoreError::NotFound {
            target: format!("sequence={sequence}"),
        })
    }

    /// 按 `patch_id` 查找当前活跃或历史快照。
    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<NarrativeDialogueDeltaPatchSnapshot, NarrativeDialogueDeltaPatchStoreError> {
        validate_narrative_dialogue_patch_id(patch_id)?;
        if let Some(active) = self.load_active()?
            && active.patch_id == patch_id
        {
            return Ok(active);
        }
        let mut paths = self.list_history_file_paths()?;
        paths.sort();
        paths.reverse();
        for path in paths {
            if let Ok(snapshot) = self.read_validated_ron_file(&path)
                && snapshot.patch_id == patch_id
            {
                return Ok(snapshot);
            }
        }
        Err(NarrativeDialogueDeltaPatchStoreError::NotFound {
            target: format!("patch_id={patch_id}"),
        })
    }

    /// 列出当前隔离区中的损坏文件记录（按文件名升序）。
    pub fn list_quarantine(
        &self,
    ) -> Result<
        Vec<NarrativeDialogueDeltaPatchQuarantineRecord>,
        NarrativeDialogueDeltaPatchStoreError,
    > {
        let mut records = Vec::new();
        let entries = fs::read_dir(self.quarantine_dir()).map_err(|err| {
            NarrativeDialogueDeltaPatchStoreError::Io {
                action: "read_quarantine_dir",
                detail: err.to_string(),
            }
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                action: "read_quarantine_entry",
                detail: err.to_string(),
            })?;
            let path = entry.path();
            if path.is_file() {
                let file_name = entry.file_name().to_string_lossy().into_owned();
                let byte_len = entry
                    .metadata()
                    .map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                        action: "stat_quarantine_file",
                        detail: err.to_string(),
                    })?
                    .len();
                records.push(NarrativeDialogueDeltaPatchQuarantineRecord {
                    file_name,
                    path,
                    byte_len,
                });
            }
        }
        records.sort_by(|a, b| a.file_name.cmp(&b.file_name));
        Ok(records)
    }

    /// 原子回滚活跃快照到指定历史序号。
    pub fn rollback_to_sequence(
        &self,
        target_sequence: u64,
    ) -> Result<NarrativeDialogueDeltaPatchRollbackReport, NarrativeDialogueDeltaPatchStoreError>
    {
        let target_snapshot = self.load_history_sequence(target_sequence)?;
        let previous_active = self.load_active()?;
        let previous_active_sequence = previous_active.as_ref().map(|s| s.sequence);

        if let Some(prev) = &previous_active
            && prev.sequence != target_snapshot.sequence
        {
            self.write_history_entry(prev)?;
        }
        self.write_canonical_active_raw(&target_snapshot)?;
        let _ = self.prune_history()?;

        Ok(NarrativeDialogueDeltaPatchRollbackReport {
            restored_patch_id: target_snapshot.patch_id,
            restored_sequence: target_snapshot.sequence,
            previous_active_sequence,
            content_blake3_hex: target_snapshot.content_blake3_hex,
        })
    }

    /// 原子回滚活跃快照到指定 `patch_id`。
    pub fn rollback_to_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<NarrativeDialogueDeltaPatchRollbackReport, NarrativeDialogueDeltaPatchStoreError>
    {
        let target = self.load_by_patch_id(patch_id)?;
        self.rollback_to_sequence(target.sequence)
    }

    /// 比对存储中任意两个逻辑序号快照的结构化差异。
    pub fn diff_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<NarrativeDialogueDeltaPatchDiff, NarrativeDialogueDeltaPatchStoreError> {
        let from_snap = self.load_history_sequence(from_sequence)?;
        let to_snap = self.load_history_sequence(to_sequence)?;
        Ok(diff_narrative_dialogue_delta_patch_snapshots(
            &from_snap, &to_snap,
        ))
    }

    /// 使用默认零放行审批策略，将当前活跃补丁应用到指定基线快照。
    pub fn apply_active_to_baseline(
        &self,
        baseline: &NarrativeDialogueSetBaselineSnapshot,
    ) -> Result<NarrativeDialogueSetBaselineSnapshot, NarrativeDialogueDeltaPatchStoreError> {
        self.apply_active_to_baseline_with_options(
            baseline,
            &NarrativeDialogueDeltaApprovalOptions::default(),
        )
    }

    /// 使用显式审批策略，将当前活跃补丁应用到指定基线快照。
    pub fn apply_active_to_baseline_with_options(
        &self,
        baseline: &NarrativeDialogueSetBaselineSnapshot,
        options: &NarrativeDialogueDeltaApprovalOptions,
    ) -> Result<NarrativeDialogueSetBaselineSnapshot, NarrativeDialogueDeltaPatchStoreError> {
        let active =
            self.load_active()?
                .ok_or_else(|| NarrativeDialogueDeltaPatchStoreError::NotFound {
                    target: String::from("active narrative dialogue delta patch"),
                })?;
        apply_narrative_dialogue_delta_patch_to_baseline_with_options(baseline, &active, options)
    }

    /// 从给定基线出发，按序号升序回放存储中的所有连续补丁链直至最新活跃快照。
    pub fn replay_history_onto_baseline(
        &self,
        baseline: &NarrativeDialogueSetBaselineSnapshot,
        options: &NarrativeDialogueDeltaApprovalOptions,
    ) -> Result<NarrativeDialogueSetBaselineSnapshot, NarrativeDialogueDeltaPatchStoreError> {
        baseline.validate()?;
        let summaries = self.list_history()?;
        if summaries.is_empty() {
            return Err(NarrativeDialogueDeltaPatchStoreError::NotFound {
                target: String::from("history chain"),
            });
        }

        let mut current = baseline.clone();
        let mut applied_any = false;
        for summary in summaries {
            let patch = self.load_history_sequence(summary.sequence)?;
            if !applied_any
                && (patch.base_revision != current.revision
                    || patch.base_snapshot_blake3_hex != current.compute_blake3_hex())
            {
                continue;
            }
            current = apply_narrative_dialogue_delta_patch_to_baseline_with_options(
                &current, &patch, options,
            )?;
            applied_any = true;
        }
        if !applied_any {
            return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
                detail: String::from("历史环中不存在与给定基线修订号及摘要匹配的起始补丁"),
            });
        }
        Ok(current)
    }

    fn history_file_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}.{NARRATIVE_DIALOGUE_DELTA_PATCH_FILE_EXTENSION}"
        ))
    }

    fn write_history_entry(
        &self,
        snapshot: &NarrativeDialogueDeltaPatchSnapshot,
    ) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
        let path = self.history_file_path(snapshot.sequence);
        let canonical_ron = to_canonical_narrative_dialogue_delta_patch_ron(snapshot)?;
        let mut tmp = Builder::new()
            .prefix(".history_")
            .suffix(NARRATIVE_DIALOGUE_DELTA_PATCH_TEMP_SUFFIX)
            .tempfile_in(self.history_dir())
            .map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                action: "create_history_temp",
                detail: err.to_string(),
            })?;
        tmp.write_all(canonical_ron.as_bytes()).map_err(|err| {
            NarrativeDialogueDeltaPatchStoreError::Io {
                action: "write_history_temp",
                detail: err.to_string(),
            }
        })?;
        tmp.as_file()
            .sync_all()
            .map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                action: "sync_history_temp",
                detail: err.to_string(),
            })?;
        persist_temp_atomic(tmp, &path)?;
        sync_file_path(&path)?;
        Ok(())
    }

    fn write_canonical_active_raw(
        &self,
        snapshot: &NarrativeDialogueDeltaPatchSnapshot,
    ) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
        let canonical_ron = to_canonical_narrative_dialogue_delta_patch_ron(snapshot)?;
        let mut tmp = Builder::new()
            .prefix(".recover_")
            .suffix(NARRATIVE_DIALOGUE_DELTA_PATCH_TEMP_SUFFIX)
            .tempfile_in(&self.root_dir)
            .map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                action: "create_recover_temp",
                detail: err.to_string(),
            })?;
        tmp.write_all(canonical_ron.as_bytes()).map_err(|err| {
            NarrativeDialogueDeltaPatchStoreError::Io {
                action: "write_recover_temp",
                detail: err.to_string(),
            }
        })?;
        tmp.as_file()
            .sync_all()
            .map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                action: "sync_recover_temp",
                detail: err.to_string(),
            })?;
        let active_path = self.active_path();
        persist_temp_atomic(tmp, &active_path)?;
        sync_file_path(&active_path)?;
        Ok(())
    }

    fn list_history_file_paths(
        &self,
    ) -> Result<Vec<PathBuf>, NarrativeDialogueDeltaPatchStoreError> {
        let mut paths = Vec::new();
        let entries = fs::read_dir(self.history_dir()).map_err(|err| {
            NarrativeDialogueDeltaPatchStoreError::Io {
                action: "read_history_dir",
                detail: err.to_string(),
            }
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                action: "read_history_entry",
                detail: err.to_string(),
            })?;
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext == NARRATIVE_DIALOGUE_DELTA_PATCH_FILE_EXTENSION)
            {
                paths.push(path);
            }
        }
        paths.sort();
        Ok(paths)
    }

    fn prune_history(&self) -> Result<usize, NarrativeDialogueDeltaPatchStoreError> {
        let paths = self.list_history_file_paths()?;
        if paths.len() <= self.config.max_history {
            return Ok(0);
        }
        let to_remove = paths.len() - self.config.max_history;
        for path in paths.into_iter().take(to_remove) {
            let _ = fs::remove_file(path);
        }
        Ok(to_remove)
    }

    fn clean_temp_files(&self) -> Result<usize, NarrativeDialogueDeltaPatchStoreError> {
        let mut cleaned = 0;
        for dir in [&self.root_dir, &self.history_dir()] {
            let entries =
                fs::read_dir(dir).map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                    action: "scan_temp_files",
                    detail: err.to_string(),
                })?;
            for entry in entries {
                let entry = entry.map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
                    action: "scan_temp_entry",
                    detail: err.to_string(),
                })?;
                let path = entry.path();
                if path.is_file()
                    && path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| {
                            name.ends_with(NARRATIVE_DIALOGUE_DELTA_PATCH_TEMP_SUFFIX)
                        })
                {
                    let _ = fs::remove_file(path);
                    cleaned += 1;
                }
            }
        }
        Ok(cleaned)
    }

    fn quarantine_file(
        &self,
        source_path: &Path,
        tag: &str,
    ) -> Result<PathBuf, NarrativeDialogueDeltaPatchStoreError> {
        let raw_bytes = fs::read(source_path).unwrap_or_default();
        let digest = encode_hex(blake3::hash(&raw_bytes).as_bytes());
        let short_hash = &digest[..12];
        let existing_count = self.list_quarantine()?.len();
        let mut idx = existing_count + 1;
        let dest = loop {
            let candidate = self.quarantine_dir().join(format!(
                "q_{idx:06}_{tag}_{short_hash}{NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_SUFFIX}"
            ));
            if !candidate.exists() {
                break candidate;
            }
            idx += 1;
        };
        if fs::rename(source_path, &dest).is_err() {
            fs::copy(source_path, &dest).map_err(|err| {
                NarrativeDialogueDeltaPatchStoreError::Io {
                    action: "quarantine_copy",
                    detail: err.to_string(),
                }
            })?;
            let _ = fs::remove_file(source_path);
        }
        Ok(dest)
    }

    fn prune_quarantine(&self) -> Result<usize, NarrativeDialogueDeltaPatchStoreError> {
        let records = self.list_quarantine()?;
        if records.len() <= self.config.max_quarantine {
            return Ok(0);
        }
        let to_remove = records.len() - self.config.max_quarantine;
        for record in records.into_iter().take(to_remove) {
            let _ = fs::remove_file(record.path);
        }
        Ok(to_remove)
    }

    fn read_validated_ron_file(
        &self,
        path: &Path,
    ) -> Result<NarrativeDialogueDeltaPatchSnapshot, NarrativeDialogueDeltaPatchStoreError> {
        let bytes = fs::read(path).map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
            action: "read_snapshot_file",
            detail: err.to_string(),
        })?;
        if bytes.len() > self.config.max_payload_bytes {
            return Err(NarrativeDialogueDeltaPatchStoreError::PayloadTooLarge {
                actual: bytes.len(),
                limit: self.config.max_payload_bytes,
            });
        }
        parse_narrative_dialogue_delta_patch_ron_bytes(&bytes)
    }
}

/// 使用默认零放行审批选项将增量补丁应用到基线快照。
pub fn apply_narrative_dialogue_delta_patch_to_baseline(
    baseline: &NarrativeDialogueSetBaselineSnapshot,
    patch: &NarrativeDialogueDeltaPatchSnapshot,
) -> Result<NarrativeDialogueSetBaselineSnapshot, NarrativeDialogueDeltaPatchStoreError> {
    apply_narrative_dialogue_delta_patch_to_baseline_with_options(
        baseline,
        patch,
        &NarrativeDialogueDeltaApprovalOptions::default(),
    )
}

/// 使用显式审批选项将增量补丁安全应用到基线快照（非法或未获批输入零副作用拒绝）。
pub fn apply_narrative_dialogue_delta_patch_to_baseline_with_options(
    baseline: &NarrativeDialogueSetBaselineSnapshot,
    patch: &NarrativeDialogueDeltaPatchSnapshot,
    options: &NarrativeDialogueDeltaApprovalOptions,
) -> Result<NarrativeDialogueSetBaselineSnapshot, NarrativeDialogueDeltaPatchStoreError> {
    baseline.validate()?;
    patch.validate()?;

    if baseline.workspace_id != patch.workspace_id {
        return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
            detail: format!(
                "工作区不匹配：baseline=`{}` vs patch=`{}`",
                baseline.workspace_id, patch.workspace_id
            ),
        });
    }
    if baseline.revision != patch.base_revision {
        return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
            detail: format!(
                "基线修订号不匹配：baseline={} vs patch.base_revision={}",
                baseline.revision, patch.base_revision
            ),
        });
    }
    let baseline_hash = baseline.compute_blake3_hex();
    if baseline_hash != patch.base_snapshot_blake3_hex {
        return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
            detail: format!(
                "基线快照摘要不匹配：baseline=`{baseline_hash}` vs patch=`{}`",
                patch.base_snapshot_blake3_hex
            ),
        });
    }

    // 审批门禁检查：受保护主线图集合策略变更。
    if !patch.protected_mainline_graph_deltas.is_empty()
        && !options.allow_protected_mainline_policy_change
    {
        return Err(NarrativeDialogueDeltaPatchStoreError::ApprovalRequired {
            detail: String::from(
                "补丁修改了 protected_mainline_graph_ids，需要 allow_protected_mainline_policy_change=true",
            ),
        });
    }

    // 审批门禁检查：受保护对话图与受保护主线节点。
    for (graph_id, change) in &patch.graph_deltas {
        if let Some(base_graph) = baseline.graphs.get(graph_id) {
            let is_graph_protected = base_graph.protection.is_protected()
                || baseline.protected_mainline_graph_ids.contains(graph_id);
            if is_graph_protected
                && !options.allow_locked_graph_mutation
                && !options.approved_locked_graph_ids.contains(graph_id)
            {
                return Err(NarrativeDialogueDeltaPatchStoreError::ApprovalRequired {
                    detail: format!(
                        "对话图 `{graph_id}` 受锁定/主线保护，需开启 allow_locked_graph_mutation 或加入 approved_locked_graph_ids"
                    ),
                });
            }

            let base_protected_nodes = base_graph.effective_protected_nodes();
            let target_protected_nodes = change
                .after
                .as_ref()
                .map(NarrativeDialogueDeltaGraphRecord::effective_protected_nodes)
                .unwrap_or_default();
            for node_id in base_protected_nodes.difference(&target_protected_nodes) {
                let scoped = format!("{graph_id}::{node_id}");
                if !options.allow_protected_mainline_node_removal
                    && !options.approved_protected_node_ids.contains(node_id)
                    && !options.approved_protected_node_ids.contains(&scoped)
                {
                    return Err(NarrativeDialogueDeltaPatchStoreError::ApprovalRequired {
                        detail: format!(
                            "受保护主线节点 `{scoped}` 将被移除或降级保护，需开启 allow_protected_mainline_node_removal 或加入 approved_protected_node_ids"
                        ),
                    });
                }
            }
        }
    }

    // 在克隆副本上执行合并，确保任意失败零副作用。
    let mut next = baseline.clone();
    next.revision = patch.target_revision;

    if let Some(delta) = &patch.default_locale_delta {
        if next.default_locale != delta.before {
            return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
                detail: format!(
                    "default_locale 前置值不匹配：实际 `{}`，期望 `{}`",
                    next.default_locale, delta.before
                ),
            });
        }
        next.default_locale = delta.after.clone();
    }
    if let Some(delta) = &patch.default_graph_delta {
        if next.default_graph_id != delta.before {
            return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
                detail: format!(
                    "default_graph_id 前置值不匹配：实际 `{}`，期望 `{}`",
                    next.default_graph_id, delta.before
                ),
            });
        }
        next.default_graph_id = delta.after.clone();
    }
    if let Some(delta) = &patch.active_graph_delta {
        if next.active_graph_id != delta.before {
            return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
                detail: format!(
                    "active_graph_id 前置值不匹配：实际 `{}`，期望 `{}`",
                    next.active_graph_id, delta.before
                ),
            });
        }
        next.active_graph_id = delta.after.clone();
    }

    for (graph_id, change) in &patch.graph_deltas {
        match change.op {
            NarrativeDialogueDeltaOpKind::Add => {
                if next.graphs.contains_key(graph_id) {
                    return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
                        detail: format!("Add 操作目标对话图 `{graph_id}` 已存在于基线中"),
                    });
                }
                if let Some(graph) = &change.after {
                    next.graphs.insert(graph_id.clone(), graph.clone());
                }
            }
            NarrativeDialogueDeltaOpKind::Update => {
                let Some(existing) = next.graphs.get(graph_id) else {
                    return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
                        detail: format!("Update 操作目标对话图 `{graph_id}` 不存在于基线中"),
                    });
                };
                if change.before_protection != Some(existing.protection) {
                    return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
                        detail: format!("Update 操作对话图 `{graph_id}` 保护级别与基线不匹配"),
                    });
                }
                if let Some(graph) = &change.after {
                    next.graphs.insert(graph_id.clone(), graph.clone());
                }
            }
            NarrativeDialogueDeltaOpKind::Remove => {
                let Some(existing) = next.graphs.get(graph_id) else {
                    return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
                        detail: format!("Remove 操作目标对话图 `{graph_id}` 不存在于基线中"),
                    });
                };
                if change.before_protection != Some(existing.protection) {
                    return Err(NarrativeDialogueDeltaPatchStoreError::BaselineMismatch {
                        detail: format!("Remove 操作对话图 `{graph_id}` 保护级别与基线不匹配"),
                    });
                }
                next.graphs.remove(graph_id);
            }
        }
    }

    for (graph_id, op) in &patch.protected_mainline_graph_deltas {
        match op {
            NarrativeDialogueProtectedGraphDeltaOp::Add => {
                next.protected_mainline_graph_ids.insert(graph_id.clone());
            }
            NarrativeDialogueProtectedGraphDeltaOp::Remove => {
                next.protected_mainline_graph_ids.remove(graph_id);
            }
        }
    }

    next.validate()?;
    let actual_target_hash = next.compute_blake3_hex();
    if actual_target_hash != patch.target_snapshot_blake3_hex {
        return Err(NarrativeDialogueDeltaPatchStoreError::DigestMismatch {
            layer: "target_snapshot_blake3_hex",
            expected: patch.target_snapshot_blake3_hex.clone(),
            actual: actual_target_hash,
        });
    }
    Ok(next)
}

/// 计算两份叙事对话增量补丁快照之间的结构化差异报告。
#[must_use]
pub fn diff_narrative_dialogue_delta_patch_snapshots(
    from: &NarrativeDialogueDeltaPatchSnapshot,
    to: &NarrativeDialogueDeltaPatchSnapshot,
) -> NarrativeDialogueDeltaPatchDiff {
    let mut entries = Vec::new();

    compare_opt_header(
        &mut entries,
        "default_locale_delta",
        from.default_locale_delta.as_ref(),
        to.default_locale_delta.as_ref(),
    );
    compare_opt_header(
        &mut entries,
        "default_graph_delta",
        from.default_graph_delta.as_ref(),
        to.default_graph_delta.as_ref(),
    );
    compare_opt_header(
        &mut entries,
        "active_graph_delta",
        from.active_graph_delta.as_ref(),
        to.active_graph_delta.as_ref(),
    );

    let all_graph_ids: BTreeSet<&str> = from
        .graph_deltas
        .keys()
        .chain(to.graph_deltas.keys())
        .map(String::as_str)
        .collect();
    for graph_id in all_graph_ids {
        match (
            from.graph_deltas.get(graph_id),
            to.graph_deltas.get(graph_id),
        ) {
            (None, Some(after)) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                scope: String::from("graph"),
                key: graph_id.to_owned(),
                kind: NarrativeDialogueDeltaPatchDiffChangeKind::Added,
                before_summary: None,
                after_summary: Some(summarize_graph_change(after)),
            }),
            (Some(before), None) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                scope: String::from("graph"),
                key: graph_id.to_owned(),
                kind: NarrativeDialogueDeltaPatchDiffChangeKind::Removed,
                before_summary: Some(summarize_graph_change(before)),
                after_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                    scope: String::from("graph"),
                    key: graph_id.to_owned(),
                    kind: NarrativeDialogueDeltaPatchDiffChangeKind::Modified,
                    before_summary: Some(summarize_graph_change(before)),
                    after_summary: Some(summarize_graph_change(after)),
                });
            }
            _ => {}
        }
    }

    let all_mainline_ids: BTreeSet<&str> = from
        .protected_mainline_graph_deltas
        .keys()
        .chain(to.protected_mainline_graph_deltas.keys())
        .map(String::as_str)
        .collect();
    for graph_id in all_mainline_ids {
        match (
            from.protected_mainline_graph_deltas.get(graph_id),
            to.protected_mainline_graph_deltas.get(graph_id),
        ) {
            (None, Some(after)) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                scope: String::from("protected_mainline"),
                key: graph_id.to_owned(),
                kind: NarrativeDialogueDeltaPatchDiffChangeKind::Added,
                before_summary: None,
                after_summary: Some(after.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                scope: String::from("protected_mainline"),
                key: graph_id.to_owned(),
                kind: NarrativeDialogueDeltaPatchDiffChangeKind::Removed,
                before_summary: Some(before.as_str().to_owned()),
                after_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                    scope: String::from("protected_mainline"),
                    key: graph_id.to_owned(),
                    kind: NarrativeDialogueDeltaPatchDiffChangeKind::Modified,
                    before_summary: Some(before.as_str().to_owned()),
                    after_summary: Some(after.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(NARRATIVE_DIALOGUE_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hasher.update(&from.sequence.to_le_bytes());
    hasher.update(&to.sequence.to_le_bytes());
    hash_len(&mut hasher, entries.len());
    for entry in &entries {
        hash_str(&mut hasher, &entry.scope);
        hash_str(&mut hasher, &entry.key);
        hash_str(&mut hasher, entry.kind.as_str());
        hash_opt_str(&mut hasher, entry.before_summary.as_deref());
        hash_opt_str(&mut hasher, entry.after_summary.as_deref());
    }

    NarrativeDialogueDeltaPatchDiff {
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        entries,
        diff_blake3_hex: encode_hex(hasher.finalize().as_bytes()),
    }
}

/// 校验叙事对话实体标识（小写点分格式：`[a-z0-9][a-z0-9._-]*`，禁止 `..` / 路径分隔符 / 控制字符）。
pub fn validate_narrative_dialogue_id(
    id: &str,
) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    if id.is_empty() || id.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_ID_LEN {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field: "id",
            detail: format!(
                "标识 `{id}` 长度必须在 1..={NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_ID_LEN} 之间"
            ),
        });
    }
    if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field: "id",
            detail: format!("标识 `{id}` 禁止首尾点号或连续 `..`"),
        });
    }
    let bytes = id.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field: "id",
            detail: format!("标识 `{id}` 必须以小写字母或数字开头"),
        });
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')) {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "id",
                detail: format!("标识 `{id}` 包含非法字符"),
            });
        }
    }
    Ok(())
}

/// 校验补丁唯一标识（长度 `3..=64`，小写点分/连字符格式）。
pub fn validate_narrative_dialogue_patch_id(
    patch_id: &str,
) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    if patch_id.len() < NARRATIVE_DIALOGUE_DELTA_PATCH_MIN_ID_LEN {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            detail: format!(
                "patch_id `{patch_id}` 长度不能小于 {NARRATIVE_DIALOGUE_DELTA_PATCH_MIN_ID_LEN}"
            ),
        });
    }
    validate_narrative_dialogue_id(patch_id)
}

/// 将叙事对话增量补丁快照序列化为规范 LF 换行 RON 字符串。
pub fn to_canonical_narrative_dialogue_delta_patch_ron(
    snapshot: &NarrativeDialogueDeltaPatchSnapshot,
) -> Result<String, NarrativeDialogueDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_narrative_dialogue_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将叙事对话增量补丁快照序列化为规范 LF 换行 RON 并写入可复用缓冲区。
pub fn to_canonical_narrative_dialogue_delta_patch_ron_into(
    snapshot: &NarrativeDialogueDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let encoded =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            NarrativeDialogueDeltaPatchStoreError::Serialization {
                format: "RON",
                detail: err.to_string(),
            }
        })?;
    out.push_str(&encoded.replace("\r\n", "\n"));
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

/// 解析并校验 RON 字符串（支持 CRLF 容错读取，拒绝未知字段与超深嵌套）。
pub fn parse_narrative_dialogue_delta_patch_ron_str(
    input: &str,
) -> Result<NarrativeDialogueDeltaPatchSnapshot, NarrativeDialogueDeltaPatchStoreError> {
    if input.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeDialogueDeltaPatchStoreError::PayloadTooLarge {
            actual: input.len(),
            limit: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let normalized = input.replace("\r\n", "\n");
    validate_ron_text_safety(
        &normalized,
        "narrative_dialogue_delta_patch_snapshot",
        DEFAULT_MAX_NESTING_DEPTH,
    )
    .map_err(|err| NarrativeDialogueDeltaPatchStoreError::Serialization {
        format: "RON",
        detail: err.to_string(),
    })?;
    let snapshot: NarrativeDialogueDeltaPatchSnapshot =
        ron::from_str(&normalized).map_err(|err| {
            NarrativeDialogueDeltaPatchStoreError::Serialization {
                format: "RON",
                detail: err.to_string(),
            }
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 解析并校验 UTF-8 RON 字节切片。
pub fn parse_narrative_dialogue_delta_patch_ron_bytes(
    bytes: &[u8],
) -> Result<NarrativeDialogueDeltaPatchSnapshot, NarrativeDialogueDeltaPatchStoreError> {
    if bytes.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeDialogueDeltaPatchStoreError::PayloadTooLarge {
            actual: bytes.len(),
            limit: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "RON",
            detail: format!("UTF-8 解码失败：{err}"),
        }
    })?;
    parse_narrative_dialogue_delta_patch_ron_str(text)
}

/// 将叙事对话增量补丁快照序列化为手写确定性规范 JSON 字符串（零外部依赖）。
pub fn to_canonical_narrative_dialogue_delta_patch_json(
    snapshot: &NarrativeDialogueDeltaPatchSnapshot,
) -> Result<String, NarrativeDialogueDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_narrative_dialogue_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将叙事对话增量补丁快照序列化为手写确定性规范 JSON 并写入可复用缓冲区。
pub fn to_canonical_narrative_dialogue_delta_patch_json_into(
    snapshot: &NarrativeDialogueDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push('{');
    let mut first = true;
    json_field_u64(
        out,
        &mut first,
        "schema_version",
        u64::from(snapshot.schema_version),
    );
    json_field_str(out, &mut first, "patch_id", &snapshot.patch_id);
    json_field_u64(out, &mut first, "sequence", snapshot.sequence);
    json_field_str(out, &mut first, "workspace_id", &snapshot.workspace_id);
    json_field_u64(out, &mut first, "base_revision", snapshot.base_revision);
    json_field_u64(out, &mut first, "target_revision", snapshot.target_revision);
    json_field_str(
        out,
        &mut first,
        "base_snapshot_blake3_hex",
        &snapshot.base_snapshot_blake3_hex,
    );
    json_field_str(
        out,
        &mut first,
        "target_snapshot_blake3_hex",
        &snapshot.target_snapshot_blake3_hex,
    );
    json_field_opt_str(
        out,
        &mut first,
        "previous_snapshot_blake3_hex",
        snapshot.previous_snapshot_blake3_hex.as_deref(),
    );
    json_field_str(out, &mut first, "author", &snapshot.author);
    json_field_str(out, &mut first, "reason", &snapshot.reason);

    json_field_key(out, &mut first, "default_locale_delta");
    write_json_opt_string_change(out, snapshot.default_locale_delta.as_ref());
    json_field_key(out, &mut first, "default_graph_delta");
    write_json_opt_string_change(out, snapshot.default_graph_delta.as_ref());
    json_field_key(out, &mut first, "active_graph_delta");
    write_json_opt_string_change(out, snapshot.active_graph_delta.as_ref());

    json_field_key(out, &mut first, "graph_deltas");
    out.push('{');
    for (idx, (graph_id, change)) in snapshot.graph_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_string(out, graph_id);
        out.push(':');
        write_json_graph_change(out, change);
    }
    out.push('}');

    json_field_key(out, &mut first, "protected_mainline_graph_deltas");
    out.push('{');
    for (idx, (graph_id, op)) in snapshot.protected_mainline_graph_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_string(out, graph_id);
        out.push(':');
        write_json_string(out, op.as_str());
    }
    out.push('}');

    json_field_key(out, &mut first, "approval_notes");
    write_json_str_map(out, &snapshot.approval_notes);

    json_field_key(out, &mut first, "stats");
    write_json_stats(out, &snapshot.stats);

    json_field_key(out, &mut first, "preflight_audit");
    write_json_preflight_audit(out, &snapshot.preflight_audit);

    json_field_str(
        out,
        &mut first,
        "payload_blake3_hex",
        &snapshot.payload_blake3_hex,
    );
    json_field_str(
        out,
        &mut first,
        "content_blake3_hex",
        &snapshot.content_blake3_hex,
    );
    out.push_str("}\n");
    Ok(())
}

/// 解析并严格校验确定性 JSON 字符串（拒绝浮点数、重复键、未知字段与超深嵌套）。
pub fn parse_narrative_dialogue_delta_patch_json_str(
    input: &str,
) -> Result<NarrativeDialogueDeltaPatchSnapshot, NarrativeDialogueDeltaPatchStoreError> {
    if input.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeDialogueDeltaPatchStoreError::PayloadTooLarge {
            actual: input.len(),
            limit: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let mut parser = StrictJsonParser::new(input);
    let value = parser.parse_root()?;
    let snapshot = decode_snapshot_from_json(&value)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 解析并严格校验 UTF-8 JSON 字节切片。
pub fn parse_narrative_dialogue_delta_patch_json_bytes(
    bytes: &[u8],
) -> Result<NarrativeDialogueDeltaPatchSnapshot, NarrativeDialogueDeltaPatchStoreError> {
    if bytes.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeDialogueDeltaPatchStoreError::PayloadTooLarge {
            actual: bytes.len(),
            limit: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: format!("UTF-8 解码失败：{err}"),
        }
    })?;
    parse_narrative_dialogue_delta_patch_json_str(text)
}

// ---------------------------------------------------------------------------
// 内部校验、审计、哈希与落盘辅助函数
// ---------------------------------------------------------------------------

fn validate_workspace_id(workspace_id: &str) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    if workspace_id.len() < NARRATIVE_DIALOGUE_DELTA_PATCH_MIN_ID_LEN
        || workspace_id.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN
    {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            detail: format!(
                "workspace_id 长度必须在 {NARRATIVE_DIALOGUE_DELTA_PATCH_MIN_ID_LEN}..={NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN} 之间"
            ),
        });
    }
    if workspace_id.starts_with('.') || workspace_id.ends_with('.') || workspace_id.contains("..") {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            detail: format!("workspace_id `{workspace_id}` 禁止首尾点号或连续 `..`"),
        });
    }
    for &b in workspace_id.as_bytes() {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')) {
            return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
                field: "workspace_id",
                detail: format!("workspace_id `{workspace_id}` 包含非法字符"),
            });
        }
    }
    Ok(())
}

fn validate_loc_key(
    field: &'static str,
    key: &str,
) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    if key.is_empty() || key.len() > MAX_NAME_LEN {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field,
            detail: format!("本地化键 `{key}` 长度必须在 1..={MAX_NAME_LEN} 之间"),
        });
    }
    if key
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field,
            detail: format!("本地化键 `{key}` 不可包含空白或控制字符"),
        });
    }
    Ok(())
}

fn validate_text_field(
    field: &'static str,
    value: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    if value.len() < min_len || value.len() > max_len {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field,
            detail: format!(
                "长度必须在 {min_len}..={max_len} 之间，当前为 {}",
                value.len()
            ),
        });
    }
    if value.bytes().any(|b| b == b'\0' || b == b'\r') {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field,
            detail: String::from("禁止包含 NUL 或 CR 控制字符"),
        });
    }
    Ok(())
}

fn validate_flag_sets(
    required_flags: &BTreeSet<String>,
    forbidden_flags: &BTreeSet<String>,
    set_flags: &BTreeSet<String>,
    clear_flags: &BTreeSet<String>,
) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    for (field, set) in [
        ("required_flags", required_flags),
        ("forbidden_flags", forbidden_flags),
        ("set_flags", set_flags),
        ("clear_flags", clear_flags),
    ] {
        if set.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT {
            return Err(NarrativeDialogueDeltaPatchStoreError::LimitExceeded {
                field,
                actual: set.len(),
                limit: NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT,
            });
        }
        for flag in set {
            validate_narrative_dialogue_id(flag)?;
        }
    }
    if let Some(conflict) = required_flags.intersection(forbidden_flags).next() {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field: "required_flags",
            detail: format!("标记 `{conflict}` 同时出现在 required_flags 与 forbidden_flags 中"),
        });
    }
    if let Some(conflict) = set_flags.intersection(clear_flags).next() {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field: "set_flags",
            detail: format!("标记 `{conflict}` 同时出现在 set_flags 与 clear_flags 中"),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(NarrativeDialogueDeltaPatchStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            limit: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        validate_text_field("tags", tag, 1, MAX_TAG_LEN)?;
    }
    Ok(())
}

fn validate_metadata(
    metadata: &BTreeMap<String, String>,
) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(NarrativeDialogueDeltaPatchStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            limit: MAX_METADATA_COUNT,
        });
    }
    for (k, v) in metadata {
        validate_text_field("metadata.key", k, 1, MAX_METADATA_KEY_LEN)?;
        validate_text_field("metadata.value", v, 0, MAX_METADATA_VALUE_LEN)?;
    }
    Ok(())
}

fn validate_hex_digest(
    field: &'static str,
    hex: &str,
) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    if hex.len() != DIGEST_HEX_LEN || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(NarrativeDialogueDeltaPatchStoreError::InvalidField {
            field,
            detail: format!("必须为 {DIGEST_HEX_LEN} 位小写十六进制 BLAKE3 摘要"),
        });
    }
    Ok(())
}

fn compute_stats(
    graph_deltas: &BTreeMap<String, NarrativeDialogueDeltaGraphChange>,
    protected_mainline_graph_deltas: &BTreeMap<String, NarrativeDialogueProtectedGraphDeltaOp>,
) -> NarrativeDialogueDeltaPatchStats {
    let mut added_graphs = 0u32;
    let mut updated_graphs = 0u32;
    let mut removed_graphs = 0u32;
    let mut total_nodes_in_delta = 0u32;

    for change in graph_deltas.values() {
        match change.op {
            NarrativeDialogueDeltaOpKind::Add => added_graphs = added_graphs.saturating_add(1),
            NarrativeDialogueDeltaOpKind::Update => {
                updated_graphs = updated_graphs.saturating_add(1);
            }
            NarrativeDialogueDeltaOpKind::Remove => {
                removed_graphs = removed_graphs.saturating_add(1);
            }
        }
        if let Some(graph) = &change.after {
            let count = u32::try_from(graph.nodes.len()).unwrap_or(u32::MAX);
            total_nodes_in_delta = total_nodes_in_delta.saturating_add(count);
        }
    }

    let mut added_protected_mainline_graphs = 0u32;
    let mut removed_protected_mainline_graphs = 0u32;
    for op in protected_mainline_graph_deltas.values() {
        match op {
            NarrativeDialogueProtectedGraphDeltaOp::Add => {
                added_protected_mainline_graphs = added_protected_mainline_graphs.saturating_add(1);
            }
            NarrativeDialogueProtectedGraphDeltaOp::Remove => {
                removed_protected_mainline_graphs =
                    removed_protected_mainline_graphs.saturating_add(1);
            }
        }
    }

    NarrativeDialogueDeltaPatchStats {
        added_graphs,
        updated_graphs,
        removed_graphs,
        added_protected_mainline_graphs,
        removed_protected_mainline_graphs,
        total_nodes_in_delta,
    }
}

fn compute_preflight_audit(
    base: &NarrativeDialogueSetBaselineSnapshot,
    graph_deltas: &BTreeMap<String, NarrativeDialogueDeltaGraphChange>,
    protected_mainline_graph_deltas: &BTreeMap<String, NarrativeDialogueProtectedGraphDeltaOp>,
) -> NarrativeDialogueDeltaPreflightAudit {
    let mut affected_locked_graph_ids = BTreeSet::new();
    let mut affected_protected_node_refs = BTreeSet::new();
    let mut findings = Vec::new();

    for (graph_id, change) in graph_deltas {
        let is_locked = change
            .before_protection
            .is_some_and(NarrativeDialogueDeltaProtectionPolicy::is_protected)
            || base.protected_mainline_graph_ids.contains(graph_id);
        if is_locked {
            affected_locked_graph_ids.insert(graph_id.clone());
            findings.push(NarrativeDialogueDeltaAuditFinding {
                code: String::from("LOCKED_GRAPH_MUTATION"),
                severity: NarrativeDialogueDeltaAuditSeverity::Warning,
                target: graph_id.clone(),
                message: format!(
                    "受保护对话图 `{graph_id}` 将执行 {} 操作，需显式审批",
                    change.op.as_str()
                ),
            });
        }
        for node_id in &change.removed_protected_node_ids {
            let scoped = format!("{graph_id}::{node_id}");
            affected_protected_node_refs.insert(scoped.clone());
            findings.push(NarrativeDialogueDeltaAuditFinding {
                code: String::from("PROTECTED_MAINLINE_NODE_REMOVAL"),
                severity: NarrativeDialogueDeltaAuditSeverity::Warning,
                target: scoped.clone(),
                message: format!("受保护主线节点 `{scoped}` 将被移除或降级保护，需显式审批"),
            });
        }
    }

    let requires_mainline_policy_approval = !protected_mainline_graph_deltas.is_empty();
    if requires_mainline_policy_approval {
        for (graph_id, op) in protected_mainline_graph_deltas {
            findings.push(NarrativeDialogueDeltaAuditFinding {
                code: String::from("MAINLINE_POLICY_CHANGE"),
                severity: NarrativeDialogueDeltaAuditSeverity::Warning,
                target: graph_id.clone(),
                message: format!(
                    "受保护主线图策略集合将对 `{graph_id}` 执行 {} 操作，需显式审批",
                    op.as_str()
                ),
            });
        }
    }

    let requires_locked_graph_approval = !affected_locked_graph_ids.is_empty();
    let requires_protected_node_approval = !affected_protected_node_refs.is_empty();
    let verdict = if requires_locked_graph_approval
        || requires_protected_node_approval
        || requires_mainline_policy_approval
    {
        NarrativeDialogueDeltaPreflightVerdict::RequiresApproval
    } else {
        NarrativeDialogueDeltaPreflightVerdict::Approved
    };

    NarrativeDialogueDeltaPreflightAudit {
        verdict,
        requires_locked_graph_approval,
        requires_protected_node_approval,
        requires_mainline_policy_approval,
        affected_locked_graph_ids,
        affected_protected_node_refs,
        findings,
    }
}

fn compare_opt_header(
    entries: &mut Vec<NarrativeDialogueDeltaPatchDiffEntry>,
    key: &str,
    from: Option<&NarrativeDialogueDeltaStringChange>,
    to: Option<&NarrativeDialogueDeltaStringChange>,
) {
    match (from, to) {
        (None, Some(after)) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
            scope: String::from("header"),
            key: key.to_owned(),
            kind: NarrativeDialogueDeltaPatchDiffChangeKind::Added,
            before_summary: None,
            after_summary: Some(format!("{} -> {}", after.before, after.after)),
        }),
        (Some(before), None) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
            scope: String::from("header"),
            key: key.to_owned(),
            kind: NarrativeDialogueDeltaPatchDiffChangeKind::Removed,
            before_summary: Some(format!("{} -> {}", before.before, before.after)),
            after_summary: None,
        }),
        (Some(before), Some(after)) if before != after => {
            entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                scope: String::from("header"),
                key: key.to_owned(),
                kind: NarrativeDialogueDeltaPatchDiffChangeKind::Modified,
                before_summary: Some(format!("{} -> {}", before.before, before.after)),
                after_summary: Some(format!("{} -> {}", after.before, after.after)),
            });
        }
        _ => {}
    }
}

fn summarize_graph_change(change: &NarrativeDialogueDeltaGraphChange) -> String {
    let nodes = change.after.as_ref().map_or(0, |g| g.nodes.len());
    format!(
        "op={},nodes={},removed_protected={}",
        change.op.as_str(),
        nodes,
        change.removed_protected_node_ids.len()
    )
}

fn hash_len(hasher: &mut blake3::Hasher, len: usize) {
    hasher.update(&(len as u64).to_le_bytes());
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hash_len(hasher, value.len());
    hasher.update(value.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hash_str(hasher, v);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_string_change(
    hasher: &mut blake3::Hasher,
    change: Option<&NarrativeDialogueDeltaStringChange>,
) {
    match change {
        Some(delta) => {
            hasher.update(&[1]);
            hash_str(hasher, &delta.before);
            hash_str(hasher, &delta.after);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_str_set(hasher: &mut blake3::Hasher, set: &BTreeSet<String>) {
    hash_len(hasher, set.len());
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_str_map(hasher: &mut blake3::Hasher, map: &BTreeMap<String, String>) {
    hash_len(hasher, map.len());
    for (k, v) in map {
        hash_str(hasher, k);
        hash_str(hasher, v);
    }
}

fn hash_graph_record(hasher: &mut blake3::Hasher, graph: &NarrativeDialogueDeltaGraphRecord) {
    hash_str(hasher, &graph.graph_id);
    hash_str(hasher, &graph.display_name);
    hash_str(hasher, &graph.description);
    hash_str(hasher, graph.protection.as_str());
    hash_str(hasher, &graph.entry_node_id);
    hash_str_set(hasher, &graph.protected_node_ids);
    hash_str_set(hasher, &graph.tags);
    hash_str_map(hasher, &graph.metadata);
    hash_len(hasher, graph.nodes.len());
    for (node_id, node) in &graph.nodes {
        hash_str(hasher, node_id);
        hash_str(hasher, &node.node_id);
        hash_str(hasher, node.kind.as_str());
        hash_opt_str(hasher, node.speaker_id.as_deref());
        hash_str(hasher, &node.text_loc_key);
        hash_opt_str(hasher, node.next_node_id.as_deref());
        hash_len(hasher, node.choices.len());
        for choice in &node.choices {
            hash_str(hasher, &choice.choice_id);
            hash_str(hasher, &choice.label_loc_key);
            hash_str(hasher, &choice.target_node_id);
            hasher.update(&choice.priority.to_le_bytes());
            hash_str_set(hasher, &choice.required_flags);
            hash_str_set(hasher, &choice.forbidden_flags);
            hash_str_set(hasher, &choice.set_flags);
            hash_str_set(hasher, &choice.clear_flags);
        }
        hash_str_set(hasher, &node.required_flags);
        hash_str_set(hasher, &node.forbidden_flags);
        hash_str_set(hasher, &node.set_flags);
        hash_str_set(hasher, &node.clear_flags);
        hasher.update(&[u8::from(node.protected_mainline)]);
        hash_str_set(hasher, &node.tags);
        hash_str_map(hasher, &node.metadata);
    }
}

fn sync_file_path(path: &Path) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
            action: "open_for_sync",
            detail: err.to_string(),
        })?;
    file.sync_all()
        .map_err(|err| NarrativeDialogueDeltaPatchStoreError::Io {
            action: "sync_file",
            detail: err.to_string(),
        })
}

fn persist_temp_atomic(
    mut tmp: NamedTempFile,
    target: &Path,
) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match tmp.persist(target) {
            Ok(_) => return Ok(()),
            Err(persist_err) => {
                let kind = persist_err.error.kind();
                let retryable = matches!(
                    kind,
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                );
                if retryable && attempt + 1 < ATOMIC_PERSIST_MAX_ATTEMPTS {
                    tmp = persist_err.file;
                    std::thread::yield_now();
                    continue;
                }
                return Err(NarrativeDialogueDeltaPatchStoreError::Io {
                    action: "atomic_persist",
                    detail: persist_err.error.to_string(),
                });
            }
        }
    }
    Err(NarrativeDialogueDeltaPatchStoreError::Io {
        action: "atomic_persist",
        detail: String::from("达到原子替换最大重试次数"),
    })
}

// ---------------------------------------------------------------------------
// 手写确定性 JSON 编码器（零外部依赖）
// ---------------------------------------------------------------------------

fn json_field_key(out: &mut String, first: &mut bool, key: &str) {
    if !*first {
        out.push(',');
    }
    *first = false;
    write_json_string(out, key);
    out.push(':');
}

fn json_field_str(out: &mut String, first: &mut bool, key: &str, value: &str) {
    json_field_key(out, first, key);
    write_json_string(out, value);
}

fn json_field_opt_str(out: &mut String, first: &mut bool, key: &str, value: Option<&str>) {
    json_field_key(out, first, key);
    match value {
        Some(v) => write_json_string(out, v),
        None => out.push_str("null"),
    }
}

fn json_field_u64(out: &mut String, first: &mut bool, key: &str, value: u64) {
    json_field_key(out, first, key);
    let _ = write!(out, "{value}");
}

fn json_field_bool(out: &mut String, first: &mut bool, key: &str, value: bool) {
    json_field_key(out, first, key);
    out.push_str(if value { "true" } else { "false" });
}

fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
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

fn write_json_str_set(out: &mut String, set: &BTreeSet<String>) {
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_string(out, item);
    }
    out.push(']');
}

fn write_json_str_map(out: &mut String, map: &BTreeMap<String, String>) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_string(out, k);
        out.push(':');
        write_json_string(out, v);
    }
    out.push('}');
}

fn write_json_opt_string_change(
    out: &mut String,
    change: Option<&NarrativeDialogueDeltaStringChange>,
) {
    match change {
        None => out.push_str("null"),
        Some(delta) => {
            out.push('{');
            let mut first = true;
            json_field_str(out, &mut first, "before", &delta.before);
            json_field_str(out, &mut first, "after", &delta.after);
            out.push('}');
        }
    }
}

fn write_json_choice(out: &mut String, choice: &NarrativeDialogueDeltaChoice) {
    out.push('{');
    let mut first = true;
    json_field_str(out, &mut first, "choice_id", &choice.choice_id);
    json_field_str(out, &mut first, "label_loc_key", &choice.label_loc_key);
    json_field_str(out, &mut first, "target_node_id", &choice.target_node_id);
    json_field_u64(out, &mut first, "priority", u64::from(choice.priority));
    json_field_key(out, &mut first, "required_flags");
    write_json_str_set(out, &choice.required_flags);
    json_field_key(out, &mut first, "forbidden_flags");
    write_json_str_set(out, &choice.forbidden_flags);
    json_field_key(out, &mut first, "set_flags");
    write_json_str_set(out, &choice.set_flags);
    json_field_key(out, &mut first, "clear_flags");
    write_json_str_set(out, &choice.clear_flags);
    out.push('}');
}

fn write_json_node(out: &mut String, node: &NarrativeDialogueDeltaNode) {
    out.push('{');
    let mut first = true;
    json_field_str(out, &mut first, "node_id", &node.node_id);
    json_field_str(out, &mut first, "kind", node.kind.as_str());
    json_field_opt_str(out, &mut first, "speaker_id", node.speaker_id.as_deref());
    json_field_str(out, &mut first, "text_loc_key", &node.text_loc_key);
    json_field_opt_str(
        out,
        &mut first,
        "next_node_id",
        node.next_node_id.as_deref(),
    );
    json_field_key(out, &mut first, "choices");
    out.push('[');
    for (idx, choice) in node.choices.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_choice(out, choice);
    }
    out.push(']');
    json_field_key(out, &mut first, "required_flags");
    write_json_str_set(out, &node.required_flags);
    json_field_key(out, &mut first, "forbidden_flags");
    write_json_str_set(out, &node.forbidden_flags);
    json_field_key(out, &mut first, "set_flags");
    write_json_str_set(out, &node.set_flags);
    json_field_key(out, &mut first, "clear_flags");
    write_json_str_set(out, &node.clear_flags);
    json_field_bool(
        out,
        &mut first,
        "protected_mainline",
        node.protected_mainline,
    );
    json_field_key(out, &mut first, "tags");
    write_json_str_set(out, &node.tags);
    json_field_key(out, &mut first, "metadata");
    write_json_str_map(out, &node.metadata);
    out.push('}');
}

fn write_json_graph_record(out: &mut String, graph: &NarrativeDialogueDeltaGraphRecord) {
    out.push('{');
    let mut first = true;
    json_field_str(out, &mut first, "graph_id", &graph.graph_id);
    json_field_str(out, &mut first, "display_name", &graph.display_name);
    json_field_str(out, &mut first, "description", &graph.description);
    json_field_str(out, &mut first, "protection", graph.protection.as_str());
    json_field_str(out, &mut first, "entry_node_id", &graph.entry_node_id);
    json_field_key(out, &mut first, "protected_node_ids");
    write_json_str_set(out, &graph.protected_node_ids);
    json_field_key(out, &mut first, "tags");
    write_json_str_set(out, &graph.tags);
    json_field_key(out, &mut first, "metadata");
    write_json_str_map(out, &graph.metadata);
    json_field_key(out, &mut first, "nodes");
    out.push('{');
    for (idx, (node_id, node)) in graph.nodes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_string(out, node_id);
        out.push(':');
        write_json_node(out, node);
    }
    out.push('}');
    out.push('}');
}

fn write_json_graph_change(out: &mut String, change: &NarrativeDialogueDeltaGraphChange) {
    out.push('{');
    let mut first = true;
    json_field_str(out, &mut first, "graph_id", &change.graph_id);
    json_field_str(out, &mut first, "op", change.op.as_str());
    json_field_opt_str(
        out,
        &mut first,
        "before_protection",
        change
            .before_protection
            .map(NarrativeDialogueDeltaProtectionPolicy::as_str),
    );
    json_field_key(out, &mut first, "after");
    match &change.after {
        Some(graph) => write_json_graph_record(out, graph),
        None => out.push_str("null"),
    }
    json_field_key(out, &mut first, "removed_protected_node_ids");
    write_json_str_set(out, &change.removed_protected_node_ids);
    out.push('}');
}

fn write_json_stats(out: &mut String, stats: &NarrativeDialogueDeltaPatchStats) {
    out.push('{');
    let mut first = true;
    json_field_u64(
        out,
        &mut first,
        "added_graphs",
        u64::from(stats.added_graphs),
    );
    json_field_u64(
        out,
        &mut first,
        "updated_graphs",
        u64::from(stats.updated_graphs),
    );
    json_field_u64(
        out,
        &mut first,
        "removed_graphs",
        u64::from(stats.removed_graphs),
    );
    json_field_u64(
        out,
        &mut first,
        "added_protected_mainline_graphs",
        u64::from(stats.added_protected_mainline_graphs),
    );
    json_field_u64(
        out,
        &mut first,
        "removed_protected_mainline_graphs",
        u64::from(stats.removed_protected_mainline_graphs),
    );
    json_field_u64(
        out,
        &mut first,
        "total_nodes_in_delta",
        u64::from(stats.total_nodes_in_delta),
    );
    out.push('}');
}

fn write_json_preflight_audit(out: &mut String, audit: &NarrativeDialogueDeltaPreflightAudit) {
    out.push('{');
    let mut first = true;
    json_field_str(out, &mut first, "verdict", audit.verdict.as_str());
    json_field_bool(
        out,
        &mut first,
        "requires_locked_graph_approval",
        audit.requires_locked_graph_approval,
    );
    json_field_bool(
        out,
        &mut first,
        "requires_protected_node_approval",
        audit.requires_protected_node_approval,
    );
    json_field_bool(
        out,
        &mut first,
        "requires_mainline_policy_approval",
        audit.requires_mainline_policy_approval,
    );
    json_field_key(out, &mut first, "affected_locked_graph_ids");
    write_json_str_set(out, &audit.affected_locked_graph_ids);
    json_field_key(out, &mut first, "affected_protected_node_refs");
    write_json_str_set(out, &audit.affected_protected_node_refs);
    json_field_key(out, &mut first, "findings");
    out.push('[');
    for (idx, finding) in audit.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        let mut f_first = true;
        json_field_str(out, &mut f_first, "code", &finding.code);
        json_field_str(out, &mut f_first, "severity", finding.severity.as_str());
        json_field_str(out, &mut f_first, "target", &finding.target);
        json_field_str(out, &mut f_first, "message", &finding.message);
        out.push('}');
    }
    out.push(']');
    out.push('}');
}

// ---------------------------------------------------------------------------
// 手写严格 JSON 解析器（拒绝浮点、重复键、未知字段与超深嵌套）
// ---------------------------------------------------------------------------

enum StrictJsonValue {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<StrictJsonValue>),
    Object(BTreeMap<String, StrictJsonValue>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, detail: impl Into<String>) -> NarrativeDialogueDeltaPatchStoreError {
        NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: format!("位置 {}：{}", self.pos, detail.into()),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<StrictJsonValue, NarrativeDialogueDeltaPatchStoreError> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("JSON 末尾存在多余字符"));
        }
        Ok(value)
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<StrictJsonValue, NarrativeDialogueDeltaPatchStoreError> {
        if depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(self.err("JSON 嵌套深度超过安全上限"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(StrictJsonValue::String),
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(StrictJsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(StrictJsonValue::Bool(false))
            }
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(StrictJsonValue::Null)
            }
            Some(b'0'..=b'9') => self.parse_u64().map(StrictJsonValue::U64),
            Some(b'-') => Err(self.err("本 Schema 不允许负数或浮点数")),
            Some(_) => Err(self.err("非法 JSON 值起始字符")),
            None => Err(self.err("意外到达 JSON 结尾")),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(self.err("字面量匹配失败"))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, NarrativeDialogueDeltaPatchStoreError> {
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("禁止前导零数字"));
            }
        } else {
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("确定性 JSON 严格禁止浮点数或科学计数法"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("数字 UTF-8 非法"))?;
        slice
            .parse::<u64>()
            .map_err(|_| self.err(format!("无符号整数溢出或非法：`{slice}`")))
    }

    fn parse_string(&mut self) -> Result<String, NarrativeDialogueDeltaPatchStoreError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("期望字符串起始引号"));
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
                    let esc = self.peek().ok_or_else(|| self.err("转义序列未结束"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| self.err("非法 Unicode 标量值"))?;
                            out.push(ch);
                        }
                        _ => return Err(self.err("不支持的 JSON 转义字符")),
                    }
                }
                0x00..=0x1f => return Err(self.err("字符串内禁止未转义控制字符")),
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("非法 UTF-8 序列"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("空 UTF-8 字符"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("字符串缺少闭合引号"))
    }

    fn parse_hex4(&mut self) -> Result<u16, NarrativeDialogueDeltaPatchStoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("Unicode 转义长度不足"));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("Unicode 转义 UTF-8 非法"))?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| self.err("Unicode 转义十六进制非法"))
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<StrictJsonValue, NarrativeDialogueDeltaPatchStoreError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(StrictJsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(StrictJsonValue::Array(items));
                }
                _ => return Err(self.err("数组期望 `,` 或 `]`")),
            }
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<StrictJsonValue, NarrativeDialogueDeltaPatchStoreError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(StrictJsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("对象键后期望 `:`"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("检测到重复 JSON 对象键 `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(StrictJsonValue::Object(map));
                }
                _ => return Err(self.err("对象期望 `,` 或 `}`")),
            }
        }
    }
}

fn expect_obj<'a>(
    val: &'a StrictJsonValue,
    ctx: &'static str,
) -> Result<&'a BTreeMap<String, StrictJsonValue>, NarrativeDialogueDeltaPatchStoreError> {
    match val {
        StrictJsonValue::Object(map) => Ok(map),
        _ => Err(NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: format!("`{ctx}` 必须为 JSON 对象"),
        }),
    }
}

fn ensure_known_keys(
    obj: &BTreeMap<String, StrictJsonValue>,
    allowed: &[&str],
    ctx: &'static str,
) -> Result<(), NarrativeDialogueDeltaPatchStoreError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(NarrativeDialogueDeltaPatchStoreError::Serialization {
                format: "JSON",
                detail: format!("`{ctx}` 包含未知字段 `{key}`"),
            });
        }
    }
    Ok(())
}

fn req_field<'a>(
    obj: &'a BTreeMap<String, StrictJsonValue>,
    key: &'static str,
) -> Result<&'a StrictJsonValue, NarrativeDialogueDeltaPatchStoreError> {
    obj.get(key)
        .ok_or_else(|| NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: format!("缺少必需字段 `{key}`"),
        })
}

fn as_str(
    val: &StrictJsonValue,
    field: &'static str,
) -> Result<String, NarrativeDialogueDeltaPatchStoreError> {
    match val {
        StrictJsonValue::String(s) => Ok(s.clone()),
        _ => Err(NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: format!("字段 `{field}` 必须为字符串"),
        }),
    }
}

fn as_opt_str(
    val: &StrictJsonValue,
    field: &'static str,
) -> Result<Option<String>, NarrativeDialogueDeltaPatchStoreError> {
    match val {
        StrictJsonValue::Null => Ok(None),
        StrictJsonValue::String(s) => Ok(Some(s.clone())),
        _ => Err(NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: format!("字段 `{field}` 必须为字符串或 null"),
        }),
    }
}

fn as_u64(
    val: &StrictJsonValue,
    field: &'static str,
) -> Result<u64, NarrativeDialogueDeltaPatchStoreError> {
    match val {
        StrictJsonValue::U64(n) => Ok(*n),
        _ => Err(NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: format!("字段 `{field}` 必须为非负整数"),
        }),
    }
}

fn as_u32(
    val: &StrictJsonValue,
    field: &'static str,
) -> Result<u32, NarrativeDialogueDeltaPatchStoreError> {
    let n = as_u64(val, field)?;
    u32::try_from(n).map_err(|_| NarrativeDialogueDeltaPatchStoreError::Serialization {
        format: "JSON",
        detail: format!("字段 `{field}` 超出 u32 范围"),
    })
}

fn as_bool(
    val: &StrictJsonValue,
    field: &'static str,
) -> Result<bool, NarrativeDialogueDeltaPatchStoreError> {
    match val {
        StrictJsonValue::Bool(b) => Ok(*b),
        _ => Err(NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: format!("字段 `{field}` 必须为布尔值"),
        }),
    }
}

fn as_str_set(
    val: &StrictJsonValue,
    field: &'static str,
) -> Result<BTreeSet<String>, NarrativeDialogueDeltaPatchStoreError> {
    let StrictJsonValue::Array(arr) = val else {
        return Err(NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: format!("字段 `{field}` 必须为字符串数组"),
        });
    };
    let mut set = BTreeSet::new();
    for item in arr {
        let s = as_str(item, field)?;
        if !set.insert(s.clone()) {
            return Err(NarrativeDialogueDeltaPatchStoreError::Serialization {
                format: "JSON",
                detail: format!("集合字段 `{field}` 包含重复项 `{s}`"),
            });
        }
    }
    Ok(set)
}

fn as_str_map(
    val: &StrictJsonValue,
    field: &'static str,
) -> Result<BTreeMap<String, String>, NarrativeDialogueDeltaPatchStoreError> {
    let obj = expect_obj(val, field)?;
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        map.insert(k.clone(), as_str(v, field)?);
    }
    Ok(map)
}

fn decode_opt_string_change(
    val: &StrictJsonValue,
    field: &'static str,
) -> Result<Option<NarrativeDialogueDeltaStringChange>, NarrativeDialogueDeltaPatchStoreError> {
    if matches!(val, StrictJsonValue::Null) {
        return Ok(None);
    }
    let obj = expect_obj(val, field)?;
    ensure_known_keys(obj, &["before", "after"], field)?;
    Ok(Some(NarrativeDialogueDeltaStringChange {
        before: as_str(req_field(obj, "before")?, "before")?,
        after: as_str(req_field(obj, "after")?, "after")?,
    }))
}

fn decode_choice(
    val: &StrictJsonValue,
) -> Result<NarrativeDialogueDeltaChoice, NarrativeDialogueDeltaPatchStoreError> {
    let obj = expect_obj(val, "choice")?;
    ensure_known_keys(
        obj,
        &[
            "choice_id",
            "label_loc_key",
            "target_node_id",
            "priority",
            "required_flags",
            "forbidden_flags",
            "set_flags",
            "clear_flags",
        ],
        "choice",
    )?;
    Ok(NarrativeDialogueDeltaChoice {
        choice_id: as_str(req_field(obj, "choice_id")?, "choice_id")?,
        label_loc_key: as_str(req_field(obj, "label_loc_key")?, "label_loc_key")?,
        target_node_id: as_str(req_field(obj, "target_node_id")?, "target_node_id")?,
        priority: as_u32(req_field(obj, "priority")?, "priority")?,
        required_flags: as_str_set(req_field(obj, "required_flags")?, "required_flags")?,
        forbidden_flags: as_str_set(req_field(obj, "forbidden_flags")?, "forbidden_flags")?,
        set_flags: as_str_set(req_field(obj, "set_flags")?, "set_flags")?,
        clear_flags: as_str_set(req_field(obj, "clear_flags")?, "clear_flags")?,
    })
}

fn decode_node(
    val: &StrictJsonValue,
) -> Result<NarrativeDialogueDeltaNode, NarrativeDialogueDeltaPatchStoreError> {
    let obj = expect_obj(val, "node")?;
    ensure_known_keys(
        obj,
        &[
            "node_id",
            "kind",
            "speaker_id",
            "text_loc_key",
            "next_node_id",
            "choices",
            "required_flags",
            "forbidden_flags",
            "set_flags",
            "clear_flags",
            "protected_mainline",
            "tags",
            "metadata",
        ],
        "node",
    )?;
    let StrictJsonValue::Array(choice_vals) = req_field(obj, "choices")? else {
        return Err(NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: String::from("字段 `choices` 必须为数组"),
        });
    };
    let mut choices = Vec::with_capacity(choice_vals.len());
    for item in choice_vals {
        choices.push(decode_choice(item)?);
    }
    Ok(NarrativeDialogueDeltaNode {
        node_id: as_str(req_field(obj, "node_id")?, "node_id")?,
        kind: NarrativeDialogueDeltaNodeKind::from_str_strict(&as_str(
            req_field(obj, "kind")?,
            "kind",
        )?)?,
        speaker_id: as_opt_str(req_field(obj, "speaker_id")?, "speaker_id")?,
        text_loc_key: as_str(req_field(obj, "text_loc_key")?, "text_loc_key")?,
        next_node_id: as_opt_str(req_field(obj, "next_node_id")?, "next_node_id")?,
        choices,
        required_flags: as_str_set(req_field(obj, "required_flags")?, "required_flags")?,
        forbidden_flags: as_str_set(req_field(obj, "forbidden_flags")?, "forbidden_flags")?,
        set_flags: as_str_set(req_field(obj, "set_flags")?, "set_flags")?,
        clear_flags: as_str_set(req_field(obj, "clear_flags")?, "clear_flags")?,
        protected_mainline: as_bool(req_field(obj, "protected_mainline")?, "protected_mainline")?,
        tags: as_str_set(req_field(obj, "tags")?, "tags")?,
        metadata: as_str_map(req_field(obj, "metadata")?, "metadata")?,
    })
}

fn decode_graph_record(
    val: &StrictJsonValue,
) -> Result<NarrativeDialogueDeltaGraphRecord, NarrativeDialogueDeltaPatchStoreError> {
    let obj = expect_obj(val, "graph_record")?;
    ensure_known_keys(
        obj,
        &[
            "graph_id",
            "display_name",
            "description",
            "protection",
            "entry_node_id",
            "protected_node_ids",
            "tags",
            "metadata",
            "nodes",
        ],
        "graph_record",
    )?;
    let nodes_obj = expect_obj(req_field(obj, "nodes")?, "nodes")?;
    let mut nodes = BTreeMap::new();
    for (node_id, node_val) in nodes_obj {
        nodes.insert(node_id.clone(), decode_node(node_val)?);
    }
    Ok(NarrativeDialogueDeltaGraphRecord {
        graph_id: as_str(req_field(obj, "graph_id")?, "graph_id")?,
        display_name: as_str(req_field(obj, "display_name")?, "display_name")?,
        description: as_str(req_field(obj, "description")?, "description")?,
        protection: NarrativeDialogueDeltaProtectionPolicy::from_str_strict(&as_str(
            req_field(obj, "protection")?,
            "protection",
        )?)?,
        entry_node_id: as_str(req_field(obj, "entry_node_id")?, "entry_node_id")?,
        protected_node_ids: as_str_set(
            req_field(obj, "protected_node_ids")?,
            "protected_node_ids",
        )?,
        tags: as_str_set(req_field(obj, "tags")?, "tags")?,
        metadata: as_str_map(req_field(obj, "metadata")?, "metadata")?,
        nodes,
    })
}

fn decode_graph_change(
    val: &StrictJsonValue,
) -> Result<NarrativeDialogueDeltaGraphChange, NarrativeDialogueDeltaPatchStoreError> {
    let obj = expect_obj(val, "graph_change")?;
    ensure_known_keys(
        obj,
        &[
            "graph_id",
            "op",
            "before_protection",
            "after",
            "removed_protected_node_ids",
        ],
        "graph_change",
    )?;
    let before_protection =
        match as_opt_str(req_field(obj, "before_protection")?, "before_protection")? {
            Some(s) => Some(NarrativeDialogueDeltaProtectionPolicy::from_str_strict(&s)?),
            None => None,
        };
    let after_val = req_field(obj, "after")?;
    let after = if matches!(after_val, StrictJsonValue::Null) {
        None
    } else {
        Some(decode_graph_record(after_val)?)
    };
    Ok(NarrativeDialogueDeltaGraphChange {
        graph_id: as_str(req_field(obj, "graph_id")?, "graph_id")?,
        op: NarrativeDialogueDeltaOpKind::from_str_strict(&as_str(req_field(obj, "op")?, "op")?)?,
        before_protection,
        after,
        removed_protected_node_ids: as_str_set(
            req_field(obj, "removed_protected_node_ids")?,
            "removed_protected_node_ids",
        )?,
    })
}

fn decode_snapshot_from_json(
    root: &StrictJsonValue,
) -> Result<NarrativeDialogueDeltaPatchSnapshot, NarrativeDialogueDeltaPatchStoreError> {
    let obj = expect_obj(root, "snapshot")?;
    ensure_known_keys(
        obj,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "previous_snapshot_blake3_hex",
            "author",
            "reason",
            "default_locale_delta",
            "default_graph_delta",
            "active_graph_delta",
            "graph_deltas",
            "protected_mainline_graph_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        "snapshot",
    )?;

    let graph_deltas_obj = expect_obj(req_field(obj, "graph_deltas")?, "graph_deltas")?;
    let mut graph_deltas = BTreeMap::new();
    for (k, v) in graph_deltas_obj {
        graph_deltas.insert(k.clone(), decode_graph_change(v)?);
    }

    let mainline_obj = expect_obj(
        req_field(obj, "protected_mainline_graph_deltas")?,
        "protected_mainline_graph_deltas",
    )?;
    let mut protected_mainline_graph_deltas = BTreeMap::new();
    for (k, v) in mainline_obj {
        let op = NarrativeDialogueProtectedGraphDeltaOp::from_str_strict(&as_str(
            v,
            "protected_mainline_graph_deltas",
        )?)?;
        protected_mainline_graph_deltas.insert(k.clone(), op);
    }

    let stats_obj = expect_obj(req_field(obj, "stats")?, "stats")?;
    ensure_known_keys(
        stats_obj,
        &[
            "added_graphs",
            "updated_graphs",
            "removed_graphs",
            "added_protected_mainline_graphs",
            "removed_protected_mainline_graphs",
            "total_nodes_in_delta",
        ],
        "stats",
    )?;
    let stats = NarrativeDialogueDeltaPatchStats {
        added_graphs: as_u32(req_field(stats_obj, "added_graphs")?, "added_graphs")?,
        updated_graphs: as_u32(req_field(stats_obj, "updated_graphs")?, "updated_graphs")?,
        removed_graphs: as_u32(req_field(stats_obj, "removed_graphs")?, "removed_graphs")?,
        added_protected_mainline_graphs: as_u32(
            req_field(stats_obj, "added_protected_mainline_graphs")?,
            "added_protected_mainline_graphs",
        )?,
        removed_protected_mainline_graphs: as_u32(
            req_field(stats_obj, "removed_protected_mainline_graphs")?,
            "removed_protected_mainline_graphs",
        )?,
        total_nodes_in_delta: as_u32(
            req_field(stats_obj, "total_nodes_in_delta")?,
            "total_nodes_in_delta",
        )?,
    };

    let audit_obj = expect_obj(req_field(obj, "preflight_audit")?, "preflight_audit")?;
    ensure_known_keys(
        audit_obj,
        &[
            "verdict",
            "requires_locked_graph_approval",
            "requires_protected_node_approval",
            "requires_mainline_policy_approval",
            "affected_locked_graph_ids",
            "affected_protected_node_refs",
            "findings",
        ],
        "preflight_audit",
    )?;
    let StrictJsonValue::Array(finding_vals) = req_field(audit_obj, "findings")? else {
        return Err(NarrativeDialogueDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: String::from("字段 `findings` 必须为数组"),
        });
    };
    let mut findings = Vec::with_capacity(finding_vals.len());
    for item in finding_vals {
        let f_obj = expect_obj(item, "finding")?;
        ensure_known_keys(f_obj, &["code", "severity", "target", "message"], "finding")?;
        findings.push(NarrativeDialogueDeltaAuditFinding {
            code: as_str(req_field(f_obj, "code")?, "code")?,
            severity: NarrativeDialogueDeltaAuditSeverity::from_str_strict(&as_str(
                req_field(f_obj, "severity")?,
                "severity",
            )?)?,
            target: as_str(req_field(f_obj, "target")?, "target")?,
            message: as_str(req_field(f_obj, "message")?, "message")?,
        });
    }
    let preflight_audit = NarrativeDialogueDeltaPreflightAudit {
        verdict: NarrativeDialogueDeltaPreflightVerdict::from_str_strict(&as_str(
            req_field(audit_obj, "verdict")?,
            "verdict",
        )?)?,
        requires_locked_graph_approval: as_bool(
            req_field(audit_obj, "requires_locked_graph_approval")?,
            "requires_locked_graph_approval",
        )?,
        requires_protected_node_approval: as_bool(
            req_field(audit_obj, "requires_protected_node_approval")?,
            "requires_protected_node_approval",
        )?,
        requires_mainline_policy_approval: as_bool(
            req_field(audit_obj, "requires_mainline_policy_approval")?,
            "requires_mainline_policy_approval",
        )?,
        affected_locked_graph_ids: as_str_set(
            req_field(audit_obj, "affected_locked_graph_ids")?,
            "affected_locked_graph_ids",
        )?,
        affected_protected_node_refs: as_str_set(
            req_field(audit_obj, "affected_protected_node_refs")?,
            "affected_protected_node_refs",
        )?,
        findings,
    };

    Ok(NarrativeDialogueDeltaPatchSnapshot {
        schema_version: as_u32(req_field(obj, "schema_version")?, "schema_version")?,
        patch_id: as_str(req_field(obj, "patch_id")?, "patch_id")?,
        sequence: as_u64(req_field(obj, "sequence")?, "sequence")?,
        workspace_id: as_str(req_field(obj, "workspace_id")?, "workspace_id")?,
        base_revision: as_u64(req_field(obj, "base_revision")?, "base_revision")?,
        target_revision: as_u64(req_field(obj, "target_revision")?, "target_revision")?,
        base_snapshot_blake3_hex: as_str(
            req_field(obj, "base_snapshot_blake3_hex")?,
            "base_snapshot_blake3_hex",
        )?,
        target_snapshot_blake3_hex: as_str(
            req_field(obj, "target_snapshot_blake3_hex")?,
            "target_snapshot_blake3_hex",
        )?,
        previous_snapshot_blake3_hex: as_opt_str(
            req_field(obj, "previous_snapshot_blake3_hex")?,
            "previous_snapshot_blake3_hex",
        )?,
        author: as_str(req_field(obj, "author")?, "author")?,
        reason: as_str(req_field(obj, "reason")?, "reason")?,
        default_locale_delta: decode_opt_string_change(
            req_field(obj, "default_locale_delta")?,
            "default_locale_delta",
        )?,
        default_graph_delta: decode_opt_string_change(
            req_field(obj, "default_graph_delta")?,
            "default_graph_delta",
        )?,
        active_graph_delta: decode_opt_string_change(
            req_field(obj, "active_graph_delta")?,
            "active_graph_delta",
        )?,
        graph_deltas,
        protected_mainline_graph_deltas,
        approval_notes: as_str_map(req_field(obj, "approval_notes")?, "approval_notes")?,
        stats,
        preflight_audit,
        payload_blake3_hex: as_str(req_field(obj, "payload_blake3_hex")?, "payload_blake3_hex")?,
        content_blake3_hex: as_str(req_field(obj, "content_blake3_hex")?, "content_blake3_hex")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn mk_line(node_id: &str, next: &str, protected_mainline: bool) -> NarrativeDialogueDeltaNode {
        NarrativeDialogueDeltaNode {
            node_id: node_id.to_owned(),
            kind: NarrativeDialogueDeltaNodeKind::Line,
            speaker_id: Some(String::from("npc.guide")),
            text_loc_key: format!("dlg.{node_id}.text"),
            next_node_id: Some(next.to_owned()),
            choices: Vec::new(),
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            protected_mainline,
            tags: BTreeSet::from([String::from("story")]),
            metadata: BTreeMap::from([(String::from("act"), String::from("1"))]),
        }
    }

    fn mk_end(node_id: &str) -> NarrativeDialogueDeltaNode {
        NarrativeDialogueDeltaNode {
            node_id: node_id.to_owned(),
            kind: NarrativeDialogueDeltaNodeKind::End,
            speaker_id: None,
            text_loc_key: format!("dlg.{node_id}.end"),
            next_node_id: None,
            choices: Vec::new(),
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            protected_mainline: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        }
    }

    fn mk_graph(
        graph_id: &str,
        protection: NarrativeDialogueDeltaProtectionPolicy,
    ) -> NarrativeDialogueDeltaGraphRecord {
        let mut nodes = BTreeMap::new();
        nodes.insert(String::from("n_start"), mk_line("n_start", "n_end", false));
        nodes.insert(String::from("n_end"), mk_end("n_end"));
        NarrativeDialogueDeltaGraphRecord {
            graph_id: graph_id.to_owned(),
            display_name: format!("Graph {graph_id}"),
            description: format!("Desc {graph_id}"),
            protection,
            entry_node_id: String::from("n_start"),
            protected_node_ids: BTreeSet::new(),
            tags: BTreeSet::from([String::from("spec297")]),
            metadata: BTreeMap::new(),
            nodes,
        }
    }

    fn mk_baseline_v1() -> NarrativeDialogueSetBaselineSnapshot {
        let mut main_graph = mk_graph(
            "main.prologue",
            NarrativeDialogueDeltaProtectionPolicy::MainlineCore,
        );
        main_graph
            .nodes
            .get_mut("n_start")
            .expect("start")
            .protected_mainline = true;
        let side_graph = mk_graph(
            "side.tavern",
            NarrativeDialogueDeltaProtectionPolicy::Standard,
        );
        NarrativeDialogueSetBaselineSnapshot {
            workspace_id: String::from("ws.narrative.unit"),
            revision: 1,
            default_locale: String::from("zh-CN"),
            default_graph_id: String::from("main.prologue"),
            active_graph_id: String::from("side.tavern"),
            graphs: BTreeMap::from([
                (String::from("main.prologue"), main_graph),
                (String::from("side.tavern"), side_graph),
            ]),
            protected_mainline_graph_ids: BTreeSet::from([String::from("main.prologue")]),
        }
    }

    #[test]
    fn ron_and_json_roundtrip_are_byte_deterministic() {
        let b1 = mk_baseline_v1();
        let mut b2 = b1.clone();
        b2.revision = 2;
        b2.graphs.get_mut("side.tavern").expect("side").display_name =
            String::from("Tavern Updated");

        let params = NarrativeDialogueDeltaPatchBuildParams {
            patch_id: "patch-unit-001",
            sequence: 1,
            author: "tester",
            reason: "update tavern title",
            previous_snapshot_blake3_hex: None,
            approval_notes: BTreeMap::from([(String::from("ticket"), String::from("297"))]),
        };
        let snap = NarrativeDialogueDeltaPatchSnapshot::from_baselines(&params, &b1, &b2)
            .expect("build patch");

        let ron1 = to_canonical_narrative_dialogue_delta_patch_ron(&snap).expect("ron1");
        let parsed_ron = parse_narrative_dialogue_delta_patch_ron_str(&ron1).expect("parse ron");
        let ron2 = to_canonical_narrative_dialogue_delta_patch_ron(&parsed_ron).expect("ron2");
        assert_eq!(ron1, ron2);
        assert!(!ron1.contains('\r'));

        let crlf_ron = ron1.replace('\n', "\r\n");
        let parsed_crlf = parse_narrative_dialogue_delta_patch_ron_str(&crlf_ron).expect("crlf");
        assert_eq!(parsed_crlf, snap);

        let json1 = to_canonical_narrative_dialogue_delta_patch_json(&snap).expect("json1");
        let parsed_json =
            parse_narrative_dialogue_delta_patch_json_str(&json1).expect("parse json");
        let json2 = to_canonical_narrative_dialogue_delta_patch_json(&parsed_json).expect("json2");
        assert_eq!(json1, json2);
        assert_eq!(parsed_json, snap);
    }

    #[test]
    fn json_rejects_floats_duplicate_keys_and_unknown_fields() {
        let err = parse_narrative_dialogue_delta_patch_json_str(r#"{"schema_version": 1.5}"#)
            .expect_err("float rejected");
        assert!(matches!(
            err,
            NarrativeDialogueDeltaPatchStoreError::Serialization { format: "JSON", .. }
        ));

        let err = parse_narrative_dialogue_delta_patch_json_str(
            r#"{"schema_version":1,"schema_version":1}"#,
        )
        .expect_err("dup key rejected");
        assert!(matches!(
            err,
            NarrativeDialogueDeltaPatchStoreError::Serialization { format: "JSON", .. }
        ));

        let err = parse_narrative_dialogue_delta_patch_json_str(r#"{"unknown_field":1}"#)
            .expect_err("unknown field rejected");
        assert!(matches!(
            err,
            NarrativeDialogueDeltaPatchStoreError::Serialization { format: "JSON", .. }
        ));
    }

    #[test]
    fn graph_validation_rejects_orphan_and_infinite_loop() {
        let mut graph = mk_graph("side.bad", NarrativeDialogueDeltaProtectionPolicy::Standard);
        graph
            .nodes
            .insert(String::from("n_orphan"), mk_end("n_orphan"));
        assert!(matches!(
            graph.validate(),
            Err(NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation { .. })
        ));

        let mut loop_graph = mk_graph(
            "side.loop",
            NarrativeDialogueDeltaProtectionPolicy::Standard,
        );
        loop_graph
            .nodes
            .insert(String::from("n_a"), mk_line("n_a", "n_b", false));
        loop_graph
            .nodes
            .insert(String::from("n_b"), mk_line("n_b", "n_a", false));
        let choice = NarrativeDialogueDeltaChoice::new("c1", "loc.c1", "n_a", 1).expect("c1");
        let choice2 = NarrativeDialogueDeltaChoice::new("c2", "loc.c2", "n_end", 2).expect("c2");
        let start = loop_graph.nodes.get_mut("n_start").expect("start");
        start.kind = NarrativeDialogueDeltaNodeKind::Choice;
        start.next_node_id = None;
        start.choices = vec![choice, choice2];
        assert!(matches!(
            loop_graph.validate(),
            Err(NarrativeDialogueDeltaPatchStoreError::GraphInvariantViolation { .. })
        ));
    }

    #[test]
    fn save_load_and_recover_unit_smoke() {
        let tmp = TempDir::new().expect("tempdir");
        let store = NarrativeDialogueDeltaPatchStore::open(tmp.path()).expect("open");
        let b1 = mk_baseline_v1();
        let mut b2 = b1.clone();
        b2.revision = 2;
        b2.default_locale = String::from("en-US");

        let params = NarrativeDialogueDeltaPatchBuildParams {
            patch_id: "patch-smoke-001",
            sequence: 1,
            author: "tester",
            reason: "switch default locale",
            previous_snapshot_blake3_hex: None,
            approval_notes: BTreeMap::new(),
        };
        let snap =
            NarrativeDialogueDeltaPatchSnapshot::from_baselines(&params, &b1, &b2).expect("build");
        let report = store.save_snapshot(&snap).expect("save");
        assert_eq!(report.sequence, 1);

        let loaded = store.load_active().expect("load").expect("some");
        assert_eq!(loaded, snap);

        let applied = store.apply_active_to_baseline(&b1).expect("apply");
        assert_eq!(applied, b2);
    }
}

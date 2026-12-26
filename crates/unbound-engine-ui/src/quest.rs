use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{
    GameplayTag, GameplayTagSet, HashLayer, PieParticipant, StatId, StatSet, TimeMachineError,
    TimeMachineParticipant, blake3_hash,
};
use unbound_i18n::Locale;

use crate::localization::{LocalizationTable, LocalizedResolution};
use crate::time_machine::{BinReader, BinWriter};

pub const NARRATIVE_SCHEMA_VERSION: u32 = 1;
pub const MAX_EXPR_DEPTH: usize = 16;
pub const MAX_ACTIONS_PER_STEP: usize = 64;
pub const DEFAULT_COMMAND_BUFFER_CAPACITY: usize = 256;
pub const MAX_QUEST_TRANSITIONS_PER_TICK: usize = 8;

pub const QUEST_TIME_MACHINE_PARTICIPANT_NAME: &str = "unbound_engine_ui::QuestRuntime";
pub const QUEST_SNAPSHOT_MAGIC: [u8; 4] = *b"UBQS";
pub const QUEST_SNAPSHOT_VERSION: u16 = 1;

const MAX_SNAPSHOT_STR_BYTES: usize = 4_096;
const MAX_SNAPSHOT_QUESTS: usize = 4_096;
const MAX_SNAPSHOT_OBJECTIVES: usize = 512;
const MAX_SNAPSHOT_STAGES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeError {
    UnsupportedSchemaVersion {
        graph_id: String,
        found: u32,
        expected: u32,
    },
    InvalidId {
        kind: &'static str,
        value: String,
    },
    EmptyGraph {
        graph_id: String,
    },
    MissingEntry {
        graph_id: String,
        entry_id: String,
    },
    DanglingReference {
        graph_id: String,
        from: String,
        target: String,
    },
    DuplicateId {
        graph_id: String,
        id: String,
    },
    InvalidWeight {
        graph_id: String,
        node_id: String,
    },
    TerminalStageHasTransitions {
        quest_id: String,
        stage_id: String,
    },
    ExprDepthExceeded {
        max_depth: usize,
    },
    ActionLimitExceeded {
        max_actions: usize,
    },
    CommandBufferOverflow {
        capacity: usize,
    },
    TransitionLimitExceeded {
        quest_id: String,
        max_transitions: usize,
    },
    StepLimitExceeded {
        max_steps: usize,
    },
    QuestNotFound(String),
    QuestAlreadyActive(String),
    QuestNotActive(String),
    DialogueNotFound(String),
    DialogueNotActive,
    NotAtChoiceNode,
    ChoiceIndexOutOfBounds {
        index: u16,
        available: usize,
    },
    ChoiceLocked {
        option_id: String,
    },
}

impl fmt::Display for NarrativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion {
                graph_id,
                found,
                expected,
            } => write!(
                f,
                "unsupported schema version for '{graph_id}': found {found}, expected {expected}"
            ),
            Self::InvalidId { kind, value } => {
                write!(f, "invalid {kind} identifier: '{value}'")
            }
            Self::EmptyGraph { graph_id } => {
                write!(f, "narrative graph '{graph_id}' has no nodes or stages")
            }
            Self::MissingEntry { graph_id, entry_id } => {
                write!(f, "narrative graph '{graph_id}' missing entry '{entry_id}'")
            }
            Self::DanglingReference {
                graph_id,
                from,
                target,
            } => write!(
                f,
                "dangling reference in '{graph_id}' from '{from}' to '{target}'"
            ),
            Self::DuplicateId { graph_id, id } => {
                write!(f, "duplicate identifier '{id}' in '{graph_id}'")
            }
            Self::InvalidWeight { graph_id, node_id } => {
                write!(
                    f,
                    "random branch '{node_id}' in '{graph_id}' requires positive weights"
                )
            }
            Self::TerminalStageHasTransitions { quest_id, stage_id } => {
                write!(
                    f,
                    "terminal stage '{stage_id}' in quest '{quest_id}' must not declare transitions"
                )
            }
            Self::ExprDepthExceeded { max_depth } => {
                write!(f, "condition expression depth exceeds limit {max_depth}")
            }
            Self::ActionLimitExceeded { max_actions } => {
                write!(f, "action list length exceeds step limit {max_actions}")
            }
            Self::CommandBufferOverflow { capacity } => {
                write!(f, "narrative command buffer overflow (capacity {capacity})")
            }
            Self::TransitionLimitExceeded {
                quest_id,
                max_transitions,
            } => write!(
                f,
                "quest '{quest_id}' exceeded {max_transitions} transitions in a single tick"
            ),
            Self::StepLimitExceeded { max_steps } => {
                write!(f, "dialogue auto-advance exceeded {max_steps} steps")
            }
            Self::QuestNotFound(id) => write!(f, "quest '{id}' not found"),
            Self::QuestAlreadyActive(id) => write!(f, "quest '{id}' is already active"),
            Self::QuestNotActive(id) => write!(f, "quest '{id}' is not active"),
            Self::DialogueNotFound(id) => write!(f, "dialogue '{id}' not found"),
            Self::DialogueNotActive => write!(f, "no dialogue is currently active"),
            Self::NotAtChoiceNode => write!(f, "active dialogue node is not a choice node"),
            Self::ChoiceIndexOutOfBounds { index, available } => {
                write!(
                    f,
                    "choice index {index} out of bounds for {available} options"
                )
            }
            Self::ChoiceLocked { option_id } => {
                write!(f, "dialogue choice '{option_id}' is locked by condition")
            }
        }
    }
}

impl Error for NarrativeError {}

pub fn validate_identifier(kind: &'static str, raw: &str) -> Result<(), NarrativeError> {
    if raw.is_empty() || !is_valid_segment_chain(raw, false) {
        return Err(NarrativeError::InvalidId {
            kind,
            value: raw.to_owned(),
        });
    }
    Ok(())
}

pub fn validate_loc_key(raw: &str) -> Result<(), NarrativeError> {
    if raw.is_empty() || !is_valid_segment_chain(raw, true) {
        return Err(NarrativeError::InvalidId {
            kind: "loc_key",
            value: raw.to_owned(),
        });
    }
    Ok(())
}

fn is_valid_segment_chain(raw: &str, require_dot: bool) -> bool {
    let mut segment_count = 0usize;
    for (idx, segment) in raw.split('.').enumerate() {
        segment_count += 1;
        let mut chars = segment.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !first.is_ascii_lowercase() {
            return false;
        }
        let valid_rest = if idx == 0 {
            chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        } else {
            chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        };
        if !valid_rest {
            return false;
        }
    }
    !require_dot || segment_count >= 2
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    #[must_use]
    pub const fn eval_i64(self, lhs: i64, rhs: i64) -> bool {
        match self {
            Self::Eq => lhs == rhs,
            Self::Ne => lhs != rhs,
            Self::Lt => lhs < rhs,
            Self::Le => lhs <= rhs,
            Self::Gt => lhs > rhs,
            Self::Ge => lhs >= rhs,
        }
    }

    #[must_use]
    pub const fn eval_u32(self, lhs: u32, rhs: u32) -> bool {
        match self {
            Self::Eq => lhs == rhs,
            Self::Ne => lhs != rhs,
            Self::Lt => lhs < rhs,
            Self::Le => lhs <= rhs,
            Self::Gt => lhs > rhs,
            Self::Ge => lhs >= rhs,
        }
    }

    #[must_use]
    pub const fn eval_bool(self, lhs: bool, rhs: bool) -> bool {
        match self {
            Self::Eq => lhs == rhs,
            Self::Ne => lhs != rhs,
            Self::Lt => !lhs && rhs,
            Self::Le => !lhs || rhs,
            Self::Gt => lhs && !rhs,
            Self::Ge => lhs || !rhs,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeValue {
    Bool(bool),
    I64(i64),
    Permille(i64),
}

impl NarrativeValue {
    pub(crate) fn encode_binary(self, writer: &mut BinWriter) {
        match self {
            Self::Bool(v) => {
                writer.write_u8(1);
                writer.write_bool(v);
            }
            Self::I64(v) => {
                writer.write_u8(2);
                writer.write_raw_bytes(&v.to_le_bytes());
            }
            Self::Permille(v) => {
                writer.write_u8(3);
                writer.write_raw_bytes(&v.to_le_bytes());
            }
        }
    }

    pub(crate) fn decode_binary(reader: &mut BinReader<'_>) -> Result<Self, TimeMachineError> {
        match reader.read_u8()? {
            1 => Ok(Self::Bool(reader.read_bool()?)),
            2 => Ok(Self::I64(read_i64(reader)?)),
            3 => Ok(Self::Permille(read_i64(reader)?)),
            other => Err(reader.err(format!("invalid NarrativeValue tag: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuestStatus {
    Inactive,
    Active,
    Completed,
    Failed,
    Abandoned,
}

impl QuestStatus {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Inactive => 0,
            Self::Active => 1,
            Self::Completed => 2,
            Self::Failed => 3,
            Self::Abandoned => 4,
        }
    }

    pub(crate) fn from_code(code: u8, reader: &BinReader<'_>) -> Result<Self, TimeMachineError> {
        match code {
            0 => Ok(Self::Inactive),
            1 => Ok(Self::Active),
            2 => Ok(Self::Completed),
            3 => Ok(Self::Failed),
            4 => Ok(Self::Abandoned),
            other => Err(reader.err(format!("invalid QuestStatus tag: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuestOutcome {
    Completed,
    Failed,
    Abandoned,
}

impl QuestOutcome {
    #[must_use]
    pub const fn to_status(self) -> QuestStatus {
        match self {
            Self::Completed => QuestStatus::Completed,
            Self::Failed => QuestStatus::Failed,
            Self::Abandoned => QuestStatus::Abandoned,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionExpr {
    HasTag(GameplayTag),
    HasTagPrefix(GameplayTag),
    QuestStatusIs {
        quest_id: String,
        status: QuestStatus,
    },
    QuestInStage {
        quest_id: String,
        stage_id: String,
    },
    ObjectiveCompleted {
        quest_id: String,
        objective_id: String,
    },
    ObjectiveCountCmp {
        quest_id: String,
        objective_id: String,
        op: CmpOp,
        rhs: u32,
    },
    VarCmp {
        key: String,
        op: CmpOp,
        rhs: NarrativeValue,
    },
    StatCmp {
        stat: StatId,
        op: CmpOp,
        rhs_permille: i64,
    },
    VisitedNode {
        dialogue_id: String,
        node_id: String,
    },
    All(Vec<ConditionExpr>),
    Any(Vec<ConditionExpr>),
    Not(Box<ConditionExpr>),
}

impl ConditionExpr {
    pub fn validate_depth(&self, max_depth: usize) -> Result<(), NarrativeError> {
        self.validate_depth_inner(1, max_depth)
    }

    fn validate_depth_inner(&self, depth: usize, max_depth: usize) -> Result<(), NarrativeError> {
        if depth > max_depth {
            return Err(NarrativeError::ExprDepthExceeded { max_depth });
        }
        match self {
            Self::All(items) | Self::Any(items) => {
                for item in items {
                    item.validate_depth_inner(depth + 1, max_depth)?;
                }
            }
            Self::Not(inner) => {
                inner.validate_depth_inner(depth + 1, max_depth)?;
            }
            Self::HasTag(_)
            | Self::HasTagPrefix(_)
            | Self::QuestStatusIs { .. }
            | Self::QuestInStage { .. }
            | Self::ObjectiveCompleted { .. }
            | Self::ObjectiveCountCmp { .. }
            | Self::VarCmp { .. }
            | Self::StatCmp { .. }
            | Self::VisitedNode { .. } => {}
        }
        Ok(())
    }

    pub fn evaluate(&self, ctx: &NarrativeEvalContext<'_>) -> Result<bool, NarrativeError> {
        self.evaluate_inner(ctx, 1)
    }

    fn evaluate_inner(
        &self,
        ctx: &NarrativeEvalContext<'_>,
        depth: usize,
    ) -> Result<bool, NarrativeError> {
        if depth > MAX_EXPR_DEPTH {
            return Err(NarrativeError::ExprDepthExceeded {
                max_depth: MAX_EXPR_DEPTH,
            });
        }
        let result = match self {
            Self::HasTag(tag) => ctx.tags.contains(tag),
            Self::HasTagPrefix(prefix) => ctx.tags.has_tag_or_child(prefix),
            Self::QuestStatusIs { quest_id, status } => {
                let current = ctx
                    .quests
                    .map_or(QuestStatus::Inactive, |q| q.status(quest_id));
                current == *status
            }
            Self::QuestInStage { quest_id, stage_id } => ctx
                .quests
                .and_then(|q| q.state(quest_id))
                .is_some_and(|s| s.current_stage == *stage_id),
            Self::ObjectiveCompleted {
                quest_id,
                objective_id,
            } => ctx
                .quests
                .is_some_and(|q| q.is_objective_completed(quest_id, objective_id)),
            Self::ObjectiveCountCmp {
                quest_id,
                objective_id,
                op,
                rhs,
            } => {
                let count = ctx
                    .quests
                    .map_or(0, |q| q.objective_count(quest_id, objective_id));
                op.eval_u32(count, *rhs)
            }
            Self::VarCmp { key, op, rhs } => match (ctx.vars.get(key), rhs) {
                (Some(NarrativeValue::Bool(lhs)), NarrativeValue::Bool(rhs_v)) => {
                    op.eval_bool(*lhs, *rhs_v)
                }
                (Some(NarrativeValue::I64(lhs)), NarrativeValue::I64(rhs_v)) => {
                    op.eval_i64(*lhs, *rhs_v)
                }
                (Some(NarrativeValue::Permille(lhs)), NarrativeValue::Permille(rhs_v)) => {
                    op.eval_i64(*lhs, *rhs_v)
                }
                _ => false,
            },
            Self::StatCmp {
                stat,
                op,
                rhs_permille,
            } => ctx
                .stats
                .and_then(|s| s.get_value(stat))
                .filter(|v| v.is_finite())
                .is_some_and(|val| {
                    let lhs_permille = (val * 1000.0).round() as i64;
                    op.eval_i64(lhs_permille, *rhs_permille)
                }),
            Self::VisitedNode {
                dialogue_id,
                node_id,
            } => ctx
                .visited_nodes
                .is_some_and(|visited| visited.contains(&(dialogue_id.clone(), node_id.clone()))),
            Self::All(items) => {
                let mut all_ok = true;
                for item in items {
                    if !item.evaluate_inner(ctx, depth + 1)? {
                        all_ok = false;
                        break;
                    }
                }
                all_ok
            }
            Self::Any(items) => {
                let mut any_ok = false;
                for item in items {
                    if item.evaluate_inner(ctx, depth + 1)? {
                        any_ok = true;
                        break;
                    }
                }
                any_ok
            }
            Self::Not(inner) => !inner.evaluate_inner(ctx, depth + 1)?,
        };
        Ok(result)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionExpr {
    AddTag(GameplayTag),
    RemoveTag(GameplayTag),
    SetVar {
        key: String,
        value: NarrativeValue,
    },
    AddVar {
        key: String,
        delta: i64,
    },
    StartQuest(String),
    AdvanceQuestStage {
        quest_id: String,
        stage_id: String,
    },
    IncrementObjective {
        quest_id: String,
        objective_id: String,
        delta: u32,
    },
    FinishQuest {
        quest_id: String,
        outcome: QuestOutcome,
    },
    GrantItem {
        item_id: String,
        count: u32,
    },
    ConsumeItem {
        item_id: String,
        count: u32,
    },
    EmitEvent {
        topic: String,
        payload: BTreeMap<String, NarrativeValue>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCommandBuffer {
    capacity: usize,
    commands: Vec<ActionExpr>,
}

impl Default for NarrativeCommandBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl NarrativeCommandBuffer {
    #[must_use]
    pub const fn new() -> Self {
        Self::with_capacity(DEFAULT_COMMAND_BUFFER_CAPACITY)
    }

    #[must_use]
    pub const fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            commands: Vec::new(),
        }
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.commands.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.commands.is_empty()
    }

    #[must_use]
    pub fn commands(&self) -> &[ActionExpr] {
        &self.commands
    }

    pub fn push(&mut self, action: ActionExpr) -> Result<(), NarrativeError> {
        if self.commands.len() >= self.capacity {
            return Err(NarrativeError::CommandBufferOverflow {
                capacity: self.capacity,
            });
        }
        self.commands.push(action);
        Ok(())
    }

    pub fn extend_bounded(&mut self, actions: &[ActionExpr]) -> Result<(), NarrativeError> {
        if actions.len() > MAX_ACTIONS_PER_STEP {
            return Err(NarrativeError::ActionLimitExceeded {
                max_actions: MAX_ACTIONS_PER_STEP,
            });
        }
        if self.commands.len().saturating_add(actions.len()) > self.capacity {
            return Err(NarrativeError::CommandBufferOverflow {
                capacity: self.capacity,
            });
        }
        self.commands.extend(actions.iter().cloned());
        Ok(())
    }

    pub fn drain_all(&mut self) -> Vec<ActionExpr> {
        std::mem::take(&mut self.commands)
    }

    pub fn clear(&mut self) {
        self.commands.clear();
    }
}

pub struct NarrativeEvalContext<'a> {
    pub tags: &'a GameplayTagSet,
    pub stats: Option<&'a StatSet>,
    pub vars: &'a BTreeMap<String, NarrativeValue>,
    pub quests: Option<&'a QuestRuntime>,
    pub visited_nodes: Option<&'a BTreeSet<(String, String)>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuestStageKind {
    Active,
    Terminal(QuestOutcome),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestObjectiveDef {
    pub objective_id: String,
    pub desc_key: String,
    pub required_count: u32,
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestTransitionDef {
    pub condition: ConditionExpr,
    pub actions: Vec<ActionExpr>,
    pub next_stage: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestStageDef {
    pub title_key: String,
    pub kind: QuestStageKind,
    pub objectives: Vec<QuestObjectiveDef>,
    pub on_enter: Vec<ActionExpr>,
    pub transitions: Vec<QuestTransitionDef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestGraphDef {
    pub schema_version: u32,
    pub quest_id: String,
    pub title_key: String,
    pub summary_key: String,
    pub entry_stage: String,
    pub stages: BTreeMap<String, QuestStageDef>,
}

impl QuestGraphDef {
    pub fn validate(&self) -> Result<(), NarrativeError> {
        if self.schema_version != NARRATIVE_SCHEMA_VERSION {
            return Err(NarrativeError::UnsupportedSchemaVersion {
                graph_id: self.quest_id.clone(),
                found: self.schema_version,
                expected: NARRATIVE_SCHEMA_VERSION,
            });
        }
        validate_identifier("quest_id", &self.quest_id)?;
        validate_loc_key(&self.title_key)?;
        validate_loc_key(&self.summary_key)?;
        validate_identifier("entry_stage", &self.entry_stage)?;
        if self.stages.is_empty() {
            return Err(NarrativeError::EmptyGraph {
                graph_id: self.quest_id.clone(),
            });
        }
        if !self.stages.contains_key(&self.entry_stage) {
            return Err(NarrativeError::MissingEntry {
                graph_id: self.quest_id.clone(),
                entry_id: self.entry_stage.clone(),
            });
        }

        for (stage_id, stage) in &self.stages {
            validate_identifier("stage_id", stage_id)?;
            validate_loc_key(&stage.title_key)?;
            if stage.on_enter.len() > MAX_ACTIONS_PER_STEP {
                return Err(NarrativeError::ActionLimitExceeded {
                    max_actions: MAX_ACTIONS_PER_STEP,
                });
            }
            if matches!(stage.kind, QuestStageKind::Terminal(_)) && !stage.transitions.is_empty() {
                return Err(NarrativeError::TerminalStageHasTransitions {
                    quest_id: self.quest_id.clone(),
                    stage_id: stage_id.clone(),
                });
            }

            let mut seen_objectives = BTreeSet::new();
            for obj in &stage.objectives {
                validate_identifier("objective_id", &obj.objective_id)?;
                validate_loc_key(&obj.desc_key)?;
                if !seen_objectives.insert(obj.objective_id.as_str()) {
                    return Err(NarrativeError::DuplicateId {
                        graph_id: self.quest_id.clone(),
                        id: obj.objective_id.clone(),
                    });
                }
            }

            for transition in &stage.transitions {
                transition.condition.validate_depth(MAX_EXPR_DEPTH)?;
                if transition.actions.len() > MAX_ACTIONS_PER_STEP {
                    return Err(NarrativeError::ActionLimitExceeded {
                        max_actions: MAX_ACTIONS_PER_STEP,
                    });
                }
                if !self.stages.contains_key(&transition.next_stage) {
                    return Err(NarrativeError::DanglingReference {
                        graph_id: self.quest_id.clone(),
                        from: stage_id.clone(),
                        target: transition.next_stage.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn referenced_loc_keys(&self) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        keys.insert(self.title_key.clone());
        keys.insert(self.summary_key.clone());
        for stage in self.stages.values() {
            keys.insert(stage.title_key.clone());
            for obj in &stage.objectives {
                keys.insert(obj.desc_key.clone());
            }
        }
        keys
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestInstanceState {
    pub status: QuestStatus,
    pub current_stage: String,
    pub objective_counts: BTreeMap<String, u32>,
    pub completed_stages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedObjectiveView {
    pub objective_id: String,
    pub description: LocalizedResolution,
    pub current_count: u32,
    pub required_count: u32,
    pub completed: bool,
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedQuestView {
    pub quest_id: String,
    pub status: QuestStatus,
    pub title: LocalizedResolution,
    pub summary: LocalizedResolution,
    pub stage_id: String,
    pub stage_title: LocalizedResolution,
    pub objectives: Vec<ResolvedObjectiveView>,
}

#[derive(Debug, Clone, Default)]
pub struct QuestRuntime {
    definitions: BTreeMap<String, QuestGraphDef>,
    states: BTreeMap<String, QuestInstanceState>,
    pie_snapshot_slot: Option<Vec<u8>>,
}

impl QuestRuntime {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            definitions: BTreeMap::new(),
            states: BTreeMap::new(),
            pie_snapshot_slot: None,
        }
    }

    pub fn register_quest(&mut self, def: QuestGraphDef) -> Result<(), NarrativeError> {
        def.validate()?;
        self.definitions.insert(def.quest_id.clone(), def);
        Ok(())
    }

    #[must_use]
    pub fn definition(&self, quest_id: &str) -> Option<&QuestGraphDef> {
        self.definitions.get(quest_id)
    }

    #[must_use]
    pub fn quest_count(&self) -> usize {
        self.definitions.len()
    }

    #[must_use]
    pub fn status(&self, quest_id: &str) -> QuestStatus {
        self.states
            .get(quest_id)
            .map_or(QuestStatus::Inactive, |state| state.status)
    }

    #[must_use]
    pub fn state(&self, quest_id: &str) -> Option<&QuestInstanceState> {
        self.states.get(quest_id)
    }

    #[must_use]
    pub fn active_quest_ids(&self) -> Vec<String> {
        self.states
            .iter()
            .filter(|(_, s)| s.status == QuestStatus::Active)
            .map(|(id, _)| id.clone())
            .collect()
    }

    #[must_use]
    pub fn objective_count(&self, quest_id: &str, objective_id: &str) -> u32 {
        self.states
            .get(quest_id)
            .and_then(|s| s.objective_counts.get(objective_id))
            .copied()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn is_objective_completed(&self, quest_id: &str, objective_id: &str) -> bool {
        let Some(def) = self.definitions.get(quest_id) else {
            return false;
        };
        let Some(state) = self.states.get(quest_id) else {
            return false;
        };
        let Some(stage) = def.stages.get(&state.current_stage) else {
            return false;
        };
        let Some(obj_def) = stage
            .objectives
            .iter()
            .find(|obj| obj.objective_id == objective_id)
        else {
            return false;
        };
        let count = state
            .objective_counts
            .get(objective_id)
            .copied()
            .unwrap_or(0);
        count >= obj_def.required_count
    }

    pub fn start_quest(
        &mut self,
        quest_id: &str,
        commands: &mut NarrativeCommandBuffer,
    ) -> Result<(), NarrativeError> {
        let Some(def) = self.definitions.get(quest_id) else {
            return Err(NarrativeError::QuestNotFound(quest_id.to_owned()));
        };
        if self.status(quest_id) == QuestStatus::Active {
            return Err(NarrativeError::QuestAlreadyActive(quest_id.to_owned()));
        }
        let entry_stage = def.entry_stage.clone();
        let Some(stage_def) = def.stages.get(&entry_stage) else {
            return Err(NarrativeError::MissingEntry {
                graph_id: quest_id.to_owned(),
                entry_id: entry_stage,
            });
        };
        let initial_status = match stage_def.kind {
            QuestStageKind::Active => QuestStatus::Active,
            QuestStageKind::Terminal(outcome) => outcome.to_status(),
        };
        let mut objective_counts = BTreeMap::new();
        for obj in &stage_def.objectives {
            objective_counts.insert(obj.objective_id.clone(), 0);
        }
        commands.extend_bounded(&stage_def.on_enter)?;
        self.states.insert(
            quest_id.to_owned(),
            QuestInstanceState {
                status: initial_status,
                current_stage: entry_stage,
                objective_counts,
                completed_stages: Vec::new(),
            },
        );
        Ok(())
    }

    pub fn increment_objective(
        &mut self,
        quest_id: &str,
        objective_id: &str,
        delta: u32,
    ) -> Result<u32, NarrativeError> {
        let Some(def) = self.definitions.get(quest_id) else {
            return Err(NarrativeError::QuestNotFound(quest_id.to_owned()));
        };
        let Some(state) = self.states.get_mut(quest_id) else {
            return Err(NarrativeError::QuestNotActive(quest_id.to_owned()));
        };
        if state.status != QuestStatus::Active {
            return Err(NarrativeError::QuestNotActive(quest_id.to_owned()));
        }
        let required = def
            .stages
            .get(&state.current_stage)
            .and_then(|stage| {
                stage
                    .objectives
                    .iter()
                    .find(|obj| obj.objective_id == objective_id)
            })
            .map(|obj| obj.required_count);
        let entry = state
            .objective_counts
            .entry(objective_id.to_owned())
            .or_insert(0);
        let updated = entry.saturating_add(delta);
        *entry = match required {
            Some(limit) => updated.min(limit),
            None => updated,
        };
        Ok(*entry)
    }

    pub fn advance_stage(
        &mut self,
        quest_id: &str,
        target_stage: &str,
        commands: &mut NarrativeCommandBuffer,
    ) -> Result<(), NarrativeError> {
        let Some(def) = self.definitions.get(quest_id) else {
            return Err(NarrativeError::QuestNotFound(quest_id.to_owned()));
        };
        let Some(next_stage_def) = def.stages.get(target_stage) else {
            return Err(NarrativeError::DanglingReference {
                graph_id: quest_id.to_owned(),
                from: self
                    .states
                    .get(quest_id)
                    .map_or_else(String::new, |s| s.current_stage.clone()),
                target: target_stage.to_owned(),
            });
        };
        let Some(state) = self.states.get_mut(quest_id) else {
            return Err(NarrativeError::QuestNotActive(quest_id.to_owned()));
        };
        if state.status != QuestStatus::Active {
            return Err(NarrativeError::QuestNotActive(quest_id.to_owned()));
        }

        commands.extend_bounded(&next_stage_def.on_enter)?;
        let prev_stage = std::mem::replace(&mut state.current_stage, target_stage.to_owned());
        state.completed_stages.push(prev_stage);
        for obj in &next_stage_def.objectives {
            state
                .objective_counts
                .entry(obj.objective_id.clone())
                .or_insert(0);
        }
        if let QuestStageKind::Terminal(outcome) = next_stage_def.kind {
            state.status = outcome.to_status();
        }
        Ok(())
    }

    pub fn finish_quest(
        &mut self,
        quest_id: &str,
        outcome: QuestOutcome,
    ) -> Result<(), NarrativeError> {
        let Some(state) = self.states.get_mut(quest_id) else {
            return Err(NarrativeError::QuestNotActive(quest_id.to_owned()));
        };
        if state.status != QuestStatus::Active {
            return Err(NarrativeError::QuestNotActive(quest_id.to_owned()));
        }
        state.status = outcome.to_status();
        Ok(())
    }

    pub fn evaluate_transitions(
        &mut self,
        tags: &GameplayTagSet,
        stats: Option<&StatSet>,
        vars: &BTreeMap<String, NarrativeValue>,
        visited_nodes: Option<&BTreeSet<(String, String)>>,
        commands: &mut NarrativeCommandBuffer,
    ) -> Result<usize, NarrativeError> {
        let active_ids = self.active_quest_ids();
        let mut total_transitions = 0usize;

        for quest_id in active_ids {
            let mut quest_transitions = 0usize;
            loop {
                let matched = {
                    let Some(def) = self.definitions.get(&quest_id) else {
                        break;
                    };
                    let Some(state) = self.states.get(&quest_id) else {
                        break;
                    };
                    if state.status != QuestStatus::Active {
                        break;
                    }
                    let Some(stage_def) = def.stages.get(&state.current_stage) else {
                        break;
                    };
                    let eval_ctx = NarrativeEvalContext {
                        tags,
                        stats,
                        vars,
                        quests: Some(self),
                        visited_nodes,
                    };
                    let mut chosen = None;
                    for transition in &stage_def.transitions {
                        if transition.condition.evaluate(&eval_ctx)? {
                            chosen =
                                Some((transition.actions.clone(), transition.next_stage.clone()));
                            break;
                        }
                    }
                    chosen
                };

                let Some((transition_actions, next_stage)) = matched else {
                    break;
                };
                if quest_transitions >= MAX_QUEST_TRANSITIONS_PER_TICK {
                    return Err(NarrativeError::TransitionLimitExceeded {
                        quest_id,
                        max_transitions: MAX_QUEST_TRANSITIONS_PER_TICK,
                    });
                }
                commands.extend_bounded(&transition_actions)?;
                self.advance_stage(&quest_id, &next_stage, commands)?;
                quest_transitions += 1;
                total_transitions += 1;
            }
        }

        Ok(total_transitions)
    }

    #[must_use]
    pub fn resolve_quest_view(
        &self,
        quest_id: &str,
        locale: Locale,
        loc: &LocalizationTable,
    ) -> Option<ResolvedQuestView> {
        let def = self.definitions.get(quest_id)?;
        let state = self.states.get(quest_id)?;
        let stage_def = def.stages.get(&state.current_stage)?;

        let title = loc.lookup(locale, &def.title_key);
        let summary = loc.lookup(locale, &def.summary_key);
        let stage_title = loc.lookup(locale, &stage_def.title_key);

        let mut objectives = Vec::with_capacity(stage_def.objectives.len());
        for obj in &stage_def.objectives {
            let current_count = state
                .objective_counts
                .get(&obj.objective_id)
                .copied()
                .unwrap_or(0);
            let current_str = current_count.to_string();
            let required_str = obj.required_count.to_string();
            let description = loc.format(
                locale,
                &obj.desc_key,
                &[
                    ("current", current_str.as_str()),
                    ("required", required_str.as_str()),
                ],
            );
            objectives.push(ResolvedObjectiveView {
                objective_id: obj.objective_id.clone(),
                description,
                current_count,
                required_count: obj.required_count,
                completed: current_count >= obj.required_count,
                optional: obj.optional,
            });
        }

        Some(ResolvedQuestView {
            quest_id: quest_id.to_owned(),
            status: state.status,
            title,
            summary,
            stage_id: state.current_stage.clone(),
            stage_title,
            objectives,
        })
    }

    #[must_use]
    pub fn missing_loc_keys(&self, locale: Locale, loc: &LocalizationTable) -> Vec<String> {
        let mut referenced = BTreeSet::new();
        for def in self.definitions.values() {
            referenced.extend(def.referenced_loc_keys());
        }
        referenced
            .into_iter()
            .filter(|key| !loc.contains_key(locale, key))
            .collect()
    }

    pub fn reset_runtime_state(&mut self) {
        self.states.clear();
    }

    pub(crate) fn encode_state_body(&self, writer: &mut BinWriter) {
        writer.write_len(self.states.len());
        for (quest_id, state) in &self.states {
            writer.write_str(quest_id);
            writer.write_u8(state.status.code());
            writer.write_str(&state.current_stage);
            writer.write_len(state.objective_counts.len());
            for (obj_id, count) in &state.objective_counts {
                writer.write_str(obj_id);
                writer.write_u32(*count);
            }
            writer.write_len(state.completed_stages.len());
            for stage in &state.completed_stages {
                writer.write_str(stage);
            }
        }
    }

    pub(crate) fn decode_state_body(
        reader: &mut BinReader<'_>,
    ) -> Result<BTreeMap<String, QuestInstanceState>, TimeMachineError> {
        let quest_count = reader.read_len(MAX_SNAPSHOT_QUESTS, "quest_states")?;
        let mut states = BTreeMap::new();
        for _ in 0..quest_count {
            let quest_id = reader.read_string(MAX_SNAPSHOT_STR_BYTES)?;
            let status = QuestStatus::from_code(reader.read_u8()?, reader)?;
            let current_stage = reader.read_string(MAX_SNAPSHOT_STR_BYTES)?;

            let obj_count = reader.read_len(MAX_SNAPSHOT_OBJECTIVES, "objective_counts")?;
            let mut objective_counts = BTreeMap::new();
            for _ in 0..obj_count {
                let obj_id = reader.read_string(MAX_SNAPSHOT_STR_BYTES)?;
                let count = reader.read_u32()?;
                objective_counts.insert(obj_id, count);
            }

            let stage_count = reader.read_len(MAX_SNAPSHOT_STAGES, "completed_stages")?;
            let mut completed_stages = Vec::with_capacity(stage_count);
            for _ in 0..stage_count {
                completed_stages.push(reader.read_string(MAX_SNAPSHOT_STR_BYTES)?);
            }

            states.insert(
                quest_id,
                QuestInstanceState {
                    status,
                    current_stage,
                    objective_counts,
                    completed_stages,
                },
            );
        }
        Ok(states)
    }

    pub(crate) fn apply_decoded_states(&mut self, states: BTreeMap<String, QuestInstanceState>) {
        self.states = states;
    }

    #[must_use]
    pub fn encode_time_machine_snapshot(&self) -> Vec<u8> {
        let mut writer = BinWriter::new();
        writer.write_raw_bytes(&QUEST_SNAPSHOT_MAGIC);
        writer.write_u16(QUEST_SNAPSHOT_VERSION);
        writer.write_u16(0);
        self.encode_state_body(&mut writer);
        writer.into_bytes()
    }

    pub fn decode_time_machine_snapshot(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinReader::new(bytes, QUEST_TIME_MACHINE_PARTICIPANT_NAME);
        let magic = reader.read_exact(4)?;
        if magic != QUEST_SNAPSHOT_MAGIC {
            return Err(reader.err("invalid quest snapshot magic"));
        }
        let version = reader.read_u16()?;
        if version != QUEST_SNAPSHOT_VERSION {
            return Err(reader.err(format!("unsupported quest snapshot version: {version}")));
        }
        let _reserved = reader.read_u16()?;
        let states = Self::decode_state_body(&mut reader)?;
        reader.finish()?;
        self.states = states;
        Ok(())
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        blake3_hash(&self.encode_time_machine_snapshot())
    }
}

impl PieParticipant for QuestRuntime {
    fn participant_name(&self) -> &'static str {
        QUEST_TIME_MACHINE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot_slot = Some(self.encode_time_machine_snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.reset_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(blob) = self.pie_snapshot_slot.clone() {
            let _ = self.decode_time_machine_snapshot(&blob);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

impl TimeMachineParticipant for QuestRuntime {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Input
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        self.encode_time_machine_snapshot()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        self.decode_time_machine_snapshot(bytes)
    }
}

pub(crate) fn read_i64(reader: &mut BinReader<'_>) -> Result<i64, TimeMachineError> {
    let slice = reader.read_exact(8)?;
    Ok(i64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use unbound_engine_core::{GameplayTag, GameplayTagSet, PieParticipant};
    use unbound_i18n::Locale;

    use super::{
        ActionExpr, CmpOp, ConditionExpr, MAX_EXPR_DEPTH, NARRATIVE_SCHEMA_VERSION,
        NarrativeCommandBuffer, NarrativeError, NarrativeValue, QuestGraphDef, QuestObjectiveDef,
        QuestOutcome, QuestRuntime, QuestStageDef, QuestStageKind, QuestStatus, QuestTransitionDef,
    };
    use crate::localization::{LocalizationStatus, LocalizationTable};

    fn sample_forge_quest() -> QuestGraphDef {
        let mut stages = BTreeMap::new();
        stages.insert(
            "s_collect_ore".to_owned(),
            QuestStageDef {
                title_key: "quest.forge_blade.s_collect_ore.title".to_owned(),
                kind: QuestStageKind::Active,
                objectives: vec![QuestObjectiveDef {
                    objective_id: "obj_iron_ore".to_owned(),
                    desc_key: "quest.forge_blade.obj_iron_ore".to_owned(),
                    required_count: 3,
                    optional: false,
                }],
                on_enter: Vec::new(),
                transitions: vec![QuestTransitionDef {
                    condition: ConditionExpr::ObjectiveCompleted {
                        quest_id: "quest.forge_blade".to_owned(),
                        objective_id: "obj_iron_ore".to_owned(),
                    },
                    actions: Vec::new(),
                    next_stage: "s_return_npc".to_owned(),
                }],
            },
        );
        stages.insert(
            "s_return_npc".to_owned(),
            QuestStageDef {
                title_key: "quest.forge_blade.s_return_npc.title".to_owned(),
                kind: QuestStageKind::Active,
                objectives: Vec::new(),
                on_enter: vec![ActionExpr::AddTag(
                    GameplayTag::new("quest.forge.ready_turnin").expect("valid tag"),
                )],
                transitions: vec![QuestTransitionDef {
                    condition: ConditionExpr::HasTag(
                        GameplayTag::new("quest.forge.turned_in").expect("valid tag"),
                    ),
                    actions: vec![ActionExpr::GrantItem {
                        item_id: "item.iron_sword".to_owned(),
                        count: 1,
                    }],
                    next_stage: "s_completed".to_owned(),
                }],
            },
        );
        stages.insert(
            "s_completed".to_owned(),
            QuestStageDef {
                title_key: "quest.forge_blade.s_completed.title".to_owned(),
                kind: QuestStageKind::Terminal(QuestOutcome::Completed),
                objectives: Vec::new(),
                on_enter: vec![ActionExpr::RemoveTag(
                    GameplayTag::new("quest.forge.ready_turnin").expect("valid tag"),
                )],
                transitions: Vec::new(),
            },
        );
        QuestGraphDef {
            schema_version: NARRATIVE_SCHEMA_VERSION,
            quest_id: "quest.forge_blade".to_owned(),
            title_key: "quest.forge_blade.title".to_owned(),
            summary_key: "quest.forge_blade.summary".to_owned(),
            entry_stage: "s_collect_ore".to_owned(),
            stages,
        }
    }

    #[test]
    fn quest_lifecycle_localization_and_snapshot_roundtrip() {
        let mut runtime = QuestRuntime::new();
        runtime
            .register_quest(sample_forge_quest())
            .expect("register forge quest");

        let mut loc = LocalizationTable::new();
        loc.insert_batch(
            Locale::ZhCn,
            [
                ("quest.forge_blade.title", "锻造铁剑"),
                ("quest.forge_blade.summary", "为铁匠收集铁矿石"),
                ("quest.forge_blade.s_collect_ore.title", "收集矿石"),
                (
                    "quest.forge_blade.obj_iron_ore",
                    "收集铁矿石（{current}/{required}）",
                ),
                ("quest.forge_blade.s_return_npc.title", "向铁匠交付"),
                ("quest.forge_blade.s_completed.title", "已完成"),
            ],
        );
        assert!(runtime.missing_loc_keys(Locale::ZhCn, &loc).is_empty());

        let mut commands = NarrativeCommandBuffer::new();
        runtime
            .start_quest("quest.forge_blade", &mut commands)
            .expect("start quest");
        assert_eq!(runtime.status("quest.forge_blade"), QuestStatus::Active);

        let count = runtime
            .increment_objective("quest.forge_blade", "obj_iron_ore", 2)
            .expect("increment objective");
        assert_eq!(count, 2);

        let view = runtime
            .resolve_quest_view("quest.forge_blade", Locale::ZhCn, &loc)
            .expect("resolve quest view");
        assert_eq!(view.title.status, LocalizationStatus::Exact);
        assert_eq!(view.title.text, "锻造铁剑");
        assert_eq!(view.objectives[0].description.text, "收集铁矿石（2/3）");
        assert!(!view.objectives[0].completed);

        let snap_before = runtime.encode_time_machine_snapshot();
        let hash_before = PieParticipant::state_hash(&runtime);

        runtime
            .increment_objective("quest.forge_blade", "obj_iron_ore", 5)
            .expect("clamp objective at required");
        assert_eq!(
            runtime.objective_count("quest.forge_blade", "obj_iron_ore"),
            3
        );

        let mut tags = GameplayTagSet::new();
        let vars = BTreeMap::new();
        let moved = runtime
            .evaluate_transitions(&tags, None, &vars, None, &mut commands)
            .expect("evaluate transitions");
        assert_eq!(moved, 1);
        assert_eq!(
            runtime
                .state("quest.forge_blade")
                .expect("state")
                .current_stage,
            "s_return_npc"
        );
        assert_eq!(commands.len(), 1);

        tags.insert(GameplayTag::new("quest.forge.turned_in").expect("tag"));
        commands.clear();
        let moved_final = runtime
            .evaluate_transitions(&tags, None, &vars, None, &mut commands)
            .expect("complete quest");
        assert_eq!(moved_final, 1);
        assert_eq!(runtime.status("quest.forge_blade"), QuestStatus::Completed);
        assert_ne!(PieParticipant::state_hash(&runtime), hash_before);

        runtime
            .decode_time_machine_snapshot(&snap_before)
            .expect("restore snapshot");
        assert_eq!(PieParticipant::state_hash(&runtime), hash_before);
        assert_eq!(
            runtime.objective_count("quest.forge_blade", "obj_iron_ore"),
            2
        );
        assert_eq!(
            runtime
                .state("quest.forge_blade")
                .expect("state")
                .current_stage,
            "s_collect_ore"
        );
    }

    #[test]
    fn quest_validation_rejects_dangling_stage_and_deep_expr() {
        let mut quest = sample_forge_quest();
        quest
            .stages
            .get_mut("s_collect_ore")
            .expect("stage")
            .transitions[0]
            .next_stage = "s_missing".to_owned();
        assert!(matches!(
            quest.validate(),
            Err(NarrativeError::DanglingReference { .. })
        ));

        let mut deep = ConditionExpr::VarCmp {
            key: "flag".to_owned(),
            op: CmpOp::Eq,
            rhs: NarrativeValue::Bool(true),
        };
        for _ in 0..MAX_EXPR_DEPTH {
            deep = ConditionExpr::Not(Box::new(deep));
        }
        assert!(matches!(
            deep.validate_depth(MAX_EXPR_DEPTH),
            Err(NarrativeError::ExprDepthExceeded { .. })
        ));
    }
}

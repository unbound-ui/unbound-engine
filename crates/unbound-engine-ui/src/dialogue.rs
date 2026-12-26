use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{
    Blake3Hasher, DeterministicRng, GameplayTag, GameplayTagSet, HashLayer, PieParticipant,
    StatSet, TimeMachineError, TimeMachineParticipant, blake3_hash,
};
use unbound_i18n::Locale;

use crate::localization::{LocalizationTable, LocalizedResolution};
use crate::quest::{
    ActionExpr, ConditionExpr, MAX_ACTIONS_PER_STEP, MAX_EXPR_DEPTH, NARRATIVE_SCHEMA_VERSION,
    NarrativeCommandBuffer, NarrativeError, NarrativeEvalContext, NarrativeValue, QuestRuntime,
    validate_identifier, validate_loc_key,
};
use crate::time_machine::{BinReader, BinWriter};

pub const MAX_AUTO_ADVANCE_STEPS: usize = 32;

pub const DIALOGUE_TIME_MACHINE_PARTICIPANT_NAME: &str = "unbound_engine_ui::DialogueRuntime";
pub const DIALOGUE_SNAPSHOT_MAGIC: [u8; 4] = *b"UBDL";
pub const DIALOGUE_SNAPSHOT_VERSION: u16 = 1;

pub const NARRATIVE_TIME_MACHINE_PARTICIPANT_NAME: &str = "unbound_engine_ui::NarrativeRuntime";
pub const NARRATIVE_SNAPSHOT_MAGIC: [u8; 4] = *b"UBNR";
pub const NARRATIVE_SNAPSHOT_VERSION: u16 = 1;

const MAX_SNAPSHOT_STR_BYTES: usize = 4_096;
const MAX_SNAPSHOT_VISITED_NODES: usize = 16_384;
const MAX_SNAPSHOT_VARS: usize = 4_096;
const MAX_SNAPSHOT_TAGS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DialogueEndReason {
    Completed,
    Cancelled,
    Aborted,
}

impl DialogueEndReason {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Completed => 1,
            Self::Cancelled => 2,
            Self::Aborted => 3,
        }
    }

    fn from_code(code: u8, reader: &BinReader<'_>) -> Result<Self, TimeMachineError> {
        match code {
            1 => Ok(Self::Completed),
            2 => Ok(Self::Cancelled),
            3 => Ok(Self::Aborted),
            other => Err(reader.err(format!("invalid DialogueEndReason tag: {other}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChoiceLockPolicy {
    Hide,
    DisableWithReason(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChoiceOptionDef {
    pub option_id: String,
    pub label_key: String,
    pub condition: Option<ConditionExpr>,
    pub lock_policy: ChoiceLockPolicy,
    pub actions: Vec<ActionExpr>,
    pub next: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogueNodeDef {
    Line {
        speaker_id: String,
        speaker_name_key: String,
        text_key: String,
        voice_cue: Option<String>,
        actions: Vec<ActionExpr>,
        next: String,
    },
    Choice {
        speaker_id: String,
        speaker_name_key: String,
        prompt_key: String,
        options: Vec<ChoiceOptionDef>,
    },
    Branch {
        cases: Vec<(ConditionExpr, String)>,
        default_next: String,
    },
    RandomBranch {
        weighted_targets: Vec<(u32, String)>,
    },
    Jump {
        target_dialogue: String,
        target_node: String,
        actions: Vec<ActionExpr>,
    },
    End {
        reason: DialogueEndReason,
        actions: Vec<ActionExpr>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogueGraphDef {
    pub schema_version: u32,
    pub dialogue_id: String,
    pub entry_node: String,
    pub nodes: BTreeMap<String, DialogueNodeDef>,
}

impl DialogueGraphDef {
    pub fn validate(&self) -> Result<(), NarrativeError> {
        if self.schema_version != NARRATIVE_SCHEMA_VERSION {
            return Err(NarrativeError::UnsupportedSchemaVersion {
                graph_id: self.dialogue_id.clone(),
                found: self.schema_version,
                expected: NARRATIVE_SCHEMA_VERSION,
            });
        }
        validate_identifier("dialogue_id", &self.dialogue_id)?;
        validate_identifier("entry_node", &self.entry_node)?;
        if self.nodes.is_empty() {
            return Err(NarrativeError::EmptyGraph {
                graph_id: self.dialogue_id.clone(),
            });
        }
        if !self.nodes.contains_key(&self.entry_node) {
            return Err(NarrativeError::MissingEntry {
                graph_id: self.dialogue_id.clone(),
                entry_id: self.entry_node.clone(),
            });
        }

        for (node_id, node) in &self.nodes {
            validate_identifier("node_id", node_id)?;
            match node {
                DialogueNodeDef::Line {
                    speaker_id,
                    speaker_name_key,
                    text_key,
                    actions,
                    next,
                    ..
                } => {
                    validate_identifier("speaker_id", speaker_id)?;
                    validate_loc_key(speaker_name_key)?;
                    validate_loc_key(text_key)?;
                    if actions.len() > MAX_ACTIONS_PER_STEP {
                        return Err(NarrativeError::ActionLimitExceeded {
                            max_actions: MAX_ACTIONS_PER_STEP,
                        });
                    }
                    if !self.nodes.contains_key(next) {
                        return Err(NarrativeError::DanglingReference {
                            graph_id: self.dialogue_id.clone(),
                            from: node_id.clone(),
                            target: next.clone(),
                        });
                    }
                }
                DialogueNodeDef::Choice {
                    speaker_id,
                    speaker_name_key,
                    prompt_key,
                    options,
                } => {
                    validate_identifier("speaker_id", speaker_id)?;
                    validate_loc_key(speaker_name_key)?;
                    validate_loc_key(prompt_key)?;
                    let mut seen_options = BTreeSet::new();
                    for opt in options {
                        validate_identifier("option_id", &opt.option_id)?;
                        validate_loc_key(&opt.label_key)?;
                        if !seen_options.insert(opt.option_id.as_str()) {
                            return Err(NarrativeError::DuplicateId {
                                graph_id: self.dialogue_id.clone(),
                                id: opt.option_id.clone(),
                            });
                        }
                        if let Some(cond) = &opt.condition {
                            cond.validate_depth(MAX_EXPR_DEPTH)?;
                        }
                        if let ChoiceLockPolicy::DisableWithReason(reason_key) = &opt.lock_policy {
                            validate_loc_key(reason_key)?;
                        }
                        if opt.actions.len() > MAX_ACTIONS_PER_STEP {
                            return Err(NarrativeError::ActionLimitExceeded {
                                max_actions: MAX_ACTIONS_PER_STEP,
                            });
                        }
                        if !self.nodes.contains_key(&opt.next) {
                            return Err(NarrativeError::DanglingReference {
                                graph_id: self.dialogue_id.clone(),
                                from: node_id.clone(),
                                target: opt.next.clone(),
                            });
                        }
                    }
                }
                DialogueNodeDef::Branch {
                    cases,
                    default_next,
                } => {
                    for (cond, target) in cases {
                        cond.validate_depth(MAX_EXPR_DEPTH)?;
                        if !self.nodes.contains_key(target) {
                            return Err(NarrativeError::DanglingReference {
                                graph_id: self.dialogue_id.clone(),
                                from: node_id.clone(),
                                target: target.clone(),
                            });
                        }
                    }
                    if !self.nodes.contains_key(default_next) {
                        return Err(NarrativeError::DanglingReference {
                            graph_id: self.dialogue_id.clone(),
                            from: node_id.clone(),
                            target: default_next.clone(),
                        });
                    }
                }
                DialogueNodeDef::RandomBranch { weighted_targets } => {
                    if weighted_targets.is_empty() {
                        return Err(NarrativeError::InvalidWeight {
                            graph_id: self.dialogue_id.clone(),
                            node_id: node_id.clone(),
                        });
                    }
                    let mut total_weight = 0u64;
                    for (weight, target) in weighted_targets {
                        if *weight == 0 {
                            return Err(NarrativeError::InvalidWeight {
                                graph_id: self.dialogue_id.clone(),
                                node_id: node_id.clone(),
                            });
                        }
                        total_weight = total_weight.saturating_add(u64::from(*weight));
                        if !self.nodes.contains_key(target) {
                            return Err(NarrativeError::DanglingReference {
                                graph_id: self.dialogue_id.clone(),
                                from: node_id.clone(),
                                target: target.clone(),
                            });
                        }
                    }
                    if total_weight == 0 {
                        return Err(NarrativeError::InvalidWeight {
                            graph_id: self.dialogue_id.clone(),
                            node_id: node_id.clone(),
                        });
                    }
                }
                DialogueNodeDef::Jump {
                    target_dialogue,
                    target_node,
                    actions,
                } => {
                    validate_identifier("target_dialogue", target_dialogue)?;
                    validate_identifier("target_node", target_node)?;
                    if actions.len() > MAX_ACTIONS_PER_STEP {
                        return Err(NarrativeError::ActionLimitExceeded {
                            max_actions: MAX_ACTIONS_PER_STEP,
                        });
                    }
                }
                DialogueNodeDef::End { actions, .. } => {
                    if actions.len() > MAX_ACTIONS_PER_STEP {
                        return Err(NarrativeError::ActionLimitExceeded {
                            max_actions: MAX_ACTIONS_PER_STEP,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn referenced_loc_keys(&self) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        for node in self.nodes.values() {
            match node {
                DialogueNodeDef::Line {
                    speaker_name_key,
                    text_key,
                    ..
                } => {
                    keys.insert(speaker_name_key.clone());
                    keys.insert(text_key.clone());
                }
                DialogueNodeDef::Choice {
                    speaker_name_key,
                    prompt_key,
                    options,
                    ..
                } => {
                    keys.insert(speaker_name_key.clone());
                    keys.insert(prompt_key.clone());
                    for opt in options {
                        keys.insert(opt.label_key.clone());
                        if let ChoiceLockPolicy::DisableWithReason(reason_key) = &opt.lock_policy {
                            keys.insert(reason_key.clone());
                        }
                    }
                }
                DialogueNodeDef::Branch { .. }
                | DialogueNodeDef::RandomBranch { .. }
                | DialogueNodeDef::Jump { .. }
                | DialogueNodeDef::End { .. } => {}
            }
        }
        keys
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogueInputEvent {
    Advance,
    SelectChoice { choice_index: u16 },
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveDialogueCursor {
    pub dialogue_id: String,
    pub node_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedChoiceOption {
    pub option_index: u16,
    pub option_id: String,
    pub label: LocalizedResolution,
    pub enabled: bool,
    pub disabled_reason: Option<LocalizedResolution>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogueView {
    Line {
        dialogue_id: String,
        node_id: String,
        speaker_id: String,
        speaker_name: LocalizedResolution,
        text: LocalizedResolution,
        voice_cue: Option<String>,
    },
    Choice {
        dialogue_id: String,
        node_id: String,
        speaker_id: String,
        speaker_name: LocalizedResolution,
        prompt: LocalizedResolution,
        options: Vec<ResolvedChoiceOption>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogueStepOutcome {
    WaitingForInput,
    Ended(DialogueEndReason),
}

#[derive(Debug, Clone)]
pub struct DialogueRuntime {
    world_seed: u64,
    graphs: BTreeMap<String, DialogueGraphDef>,
    active: Option<ActiveDialogueCursor>,
    visited_nodes: BTreeSet<(String, String)>,
    visit_counts: BTreeMap<(String, String), u32>,
    vars: BTreeMap<String, NarrativeValue>,
    last_end_reason: Option<DialogueEndReason>,
    pie_snapshot_slot: Option<Vec<u8>>,
}

impl Default for DialogueRuntime {
    fn default() -> Self {
        Self::new(0x5EED_D1A1_060E_0001)
    }
}

impl DialogueRuntime {
    #[must_use]
    pub const fn new(world_seed: u64) -> Self {
        Self {
            world_seed,
            graphs: BTreeMap::new(),
            active: None,
            visited_nodes: BTreeSet::new(),
            visit_counts: BTreeMap::new(),
            vars: BTreeMap::new(),
            last_end_reason: None,
            pie_snapshot_slot: None,
        }
    }

    #[must_use]
    pub const fn world_seed(&self) -> u64 {
        self.world_seed
    }

    pub fn register_graph(&mut self, graph: DialogueGraphDef) -> Result<(), NarrativeError> {
        graph.validate()?;
        self.graphs.insert(graph.dialogue_id.clone(), graph);
        Ok(())
    }

    pub fn validate_cross_graph_references(&self) -> Result<(), NarrativeError> {
        for (dialogue_id, graph) in &self.graphs {
            for (node_id, node) in &graph.nodes {
                if let DialogueNodeDef::Jump {
                    target_dialogue,
                    target_node,
                    ..
                } = node
                {
                    let Some(target_graph) = self.graphs.get(target_dialogue) else {
                        return Err(NarrativeError::DanglingReference {
                            graph_id: dialogue_id.clone(),
                            from: node_id.clone(),
                            target: target_dialogue.clone(),
                        });
                    };
                    if !target_graph.nodes.contains_key(target_node) {
                        return Err(NarrativeError::DanglingReference {
                            graph_id: dialogue_id.clone(),
                            from: node_id.clone(),
                            target: format!("{target_dialogue}::{target_node}"),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn graph_count(&self) -> usize {
        self.graphs.len()
    }

    #[must_use]
    pub fn active_cursor(&self) -> Option<&ActiveDialogueCursor> {
        self.active.as_ref()
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    #[must_use]
    pub fn visited_nodes(&self) -> &BTreeSet<(String, String)> {
        &self.visited_nodes
    }

    #[must_use]
    pub fn vars(&self) -> &BTreeMap<String, NarrativeValue> {
        &self.vars
    }

    pub fn vars_mut(&mut self) -> &mut BTreeMap<String, NarrativeValue> {
        &mut self.vars
    }

    #[must_use]
    pub const fn last_end_reason(&self) -> Option<DialogueEndReason> {
        self.last_end_reason
    }

    pub fn start_dialogue(
        &mut self,
        dialogue_id: &str,
        tags: &GameplayTagSet,
        stats: Option<&StatSet>,
        quests: Option<&QuestRuntime>,
        commands: &mut NarrativeCommandBuffer,
    ) -> Result<DialogueStepOutcome, NarrativeError> {
        let Some(graph) = self.graphs.get(dialogue_id) else {
            return Err(NarrativeError::DialogueNotFound(dialogue_id.to_owned()));
        };
        self.last_end_reason = None;
        self.active = Some(ActiveDialogueCursor {
            dialogue_id: dialogue_id.to_owned(),
            node_id: graph.entry_node.clone(),
        });
        self.settle_auto_nodes(tags, stats, quests, commands)
    }

    pub fn apply_input(
        &mut self,
        input: DialogueInputEvent,
        tags: &GameplayTagSet,
        stats: Option<&StatSet>,
        quests: Option<&QuestRuntime>,
        commands: &mut NarrativeCommandBuffer,
    ) -> Result<DialogueStepOutcome, NarrativeError> {
        let Some(cursor) = self.active.clone() else {
            return Err(NarrativeError::DialogueNotActive);
        };

        if matches!(input, DialogueInputEvent::Cancel) {
            self.active = None;
            self.last_end_reason = Some(DialogueEndReason::Cancelled);
            return Ok(DialogueStepOutcome::Ended(DialogueEndReason::Cancelled));
        }

        let Some(graph) = self.graphs.get(&cursor.dialogue_id) else {
            return Err(NarrativeError::DialogueNotFound(cursor.dialogue_id));
        };
        let Some(node) = graph.nodes.get(&cursor.node_id) else {
            return Err(NarrativeError::DanglingReference {
                graph_id: cursor.dialogue_id,
                from: cursor.node_id.clone(),
                target: cursor.node_id,
            });
        };

        match (input, node) {
            (DialogueInputEvent::Advance, DialogueNodeDef::Line { actions, next, .. }) => {
                commands.extend_bounded(actions)?;
                self.active = Some(ActiveDialogueCursor {
                    dialogue_id: cursor.dialogue_id,
                    node_id: next.clone(),
                });
                self.settle_auto_nodes(tags, stats, quests, commands)
            }
            (DialogueInputEvent::Advance, DialogueNodeDef::Choice { .. }) => {
                Err(NarrativeError::NotAtChoiceNode)
            }
            (
                DialogueInputEvent::SelectChoice { choice_index },
                DialogueNodeDef::Choice { options, .. },
            ) => {
                let eval_ctx = NarrativeEvalContext {
                    tags,
                    stats,
                    vars: &self.vars,
                    quests,
                    visited_nodes: Some(&self.visited_nodes),
                };
                let mut visible_options = Vec::new();
                for opt in options {
                    let condition_ok = match &opt.condition {
                        Some(cond) => cond.evaluate(&eval_ctx)?,
                        None => true,
                    };
                    if condition_ok {
                        visible_options.push((opt, true));
                    } else if matches!(opt.lock_policy, ChoiceLockPolicy::DisableWithReason(_)) {
                        visible_options.push((opt, false));
                    }
                }

                let idx = usize::from(choice_index);
                let Some((selected, enabled)) = visible_options.get(idx).copied() else {
                    return Err(NarrativeError::ChoiceIndexOutOfBounds {
                        index: choice_index,
                        available: visible_options.len(),
                    });
                };
                if !enabled {
                    return Err(NarrativeError::ChoiceLocked {
                        option_id: selected.option_id.clone(),
                    });
                }

                let actions = selected.actions.clone();
                let next = selected.next.clone();
                commands.extend_bounded(&actions)?;
                self.active = Some(ActiveDialogueCursor {
                    dialogue_id: cursor.dialogue_id,
                    node_id: next,
                });
                self.settle_auto_nodes(tags, stats, quests, commands)
            }
            (DialogueInputEvent::SelectChoice { .. }, _) => Err(NarrativeError::NotAtChoiceNode),
            _ => self.settle_auto_nodes(tags, stats, quests, commands),
        }
    }

    pub fn current_view(
        &self,
        locale: Locale,
        loc: &LocalizationTable,
        placeholders: &BTreeMap<String, String>,
        tags: &GameplayTagSet,
        stats: Option<&StatSet>,
        quests: Option<&QuestRuntime>,
    ) -> Result<Option<DialogueView>, NarrativeError> {
        let Some(cursor) = &self.active else {
            return Ok(None);
        };
        let Some(graph) = self.graphs.get(&cursor.dialogue_id) else {
            return Err(NarrativeError::DialogueNotFound(cursor.dialogue_id.clone()));
        };
        let Some(node) = graph.nodes.get(&cursor.node_id) else {
            return Err(NarrativeError::DanglingReference {
                graph_id: cursor.dialogue_id.clone(),
                from: cursor.node_id.clone(),
                target: cursor.node_id.clone(),
            });
        };

        match node {
            DialogueNodeDef::Line {
                speaker_id,
                speaker_name_key,
                text_key,
                voice_cue,
                ..
            } => Ok(Some(DialogueView::Line {
                dialogue_id: cursor.dialogue_id.clone(),
                node_id: cursor.node_id.clone(),
                speaker_id: speaker_id.clone(),
                speaker_name: loc.format_map(locale, speaker_name_key, placeholders),
                text: loc.format_map(locale, text_key, placeholders),
                voice_cue: voice_cue.clone(),
            })),
            DialogueNodeDef::Choice {
                speaker_id,
                speaker_name_key,
                prompt_key,
                options,
            } => {
                let eval_ctx = NarrativeEvalContext {
                    tags,
                    stats,
                    vars: &self.vars,
                    quests,
                    visited_nodes: Some(&self.visited_nodes),
                };
                let mut resolved_options = Vec::new();
                for opt in options {
                    let condition_ok = match &opt.condition {
                        Some(cond) => cond.evaluate(&eval_ctx)?,
                        None => true,
                    };
                    if condition_ok {
                        let option_index =
                            u16::try_from(resolved_options.len()).unwrap_or(u16::MAX);
                        resolved_options.push(ResolvedChoiceOption {
                            option_index,
                            option_id: opt.option_id.clone(),
                            label: loc.format_map(locale, &opt.label_key, placeholders),
                            enabled: true,
                            disabled_reason: None,
                        });
                    } else if let ChoiceLockPolicy::DisableWithReason(reason_key) = &opt.lock_policy
                    {
                        let option_index =
                            u16::try_from(resolved_options.len()).unwrap_or(u16::MAX);
                        resolved_options.push(ResolvedChoiceOption {
                            option_index,
                            option_id: opt.option_id.clone(),
                            label: loc.format_map(locale, &opt.label_key, placeholders),
                            enabled: false,
                            disabled_reason: Some(loc.format_map(
                                locale,
                                reason_key,
                                placeholders,
                            )),
                        });
                    }
                }
                Ok(Some(DialogueView::Choice {
                    dialogue_id: cursor.dialogue_id.clone(),
                    node_id: cursor.node_id.clone(),
                    speaker_id: speaker_id.clone(),
                    speaker_name: loc.format_map(locale, speaker_name_key, placeholders),
                    prompt: loc.format_map(locale, prompt_key, placeholders),
                    options: resolved_options,
                }))
            }
            DialogueNodeDef::Branch { .. }
            | DialogueNodeDef::RandomBranch { .. }
            | DialogueNodeDef::Jump { .. }
            | DialogueNodeDef::End { .. } => Ok(None),
        }
    }

    #[must_use]
    pub fn missing_loc_keys(&self, locale: Locale, loc: &LocalizationTable) -> Vec<String> {
        let mut referenced = BTreeSet::new();
        for graph in self.graphs.values() {
            referenced.extend(graph.referenced_loc_keys());
        }
        referenced
            .into_iter()
            .filter(|key| !loc.contains_key(locale, key))
            .collect()
    }

    pub fn reset_runtime_state(&mut self) {
        self.active = None;
        self.visited_nodes.clear();
        self.visit_counts.clear();
        self.vars.clear();
        self.last_end_reason = None;
    }

    fn settle_auto_nodes(
        &mut self,
        tags: &GameplayTagSet,
        stats: Option<&StatSet>,
        quests: Option<&QuestRuntime>,
        commands: &mut NarrativeCommandBuffer,
    ) -> Result<DialogueStepOutcome, NarrativeError> {
        for _ in 0..MAX_AUTO_ADVANCE_STEPS {
            let Some(cursor) = self.active.clone() else {
                return Ok(DialogueStepOutcome::Ended(
                    self.last_end_reason.unwrap_or(DialogueEndReason::Aborted),
                ));
            };

            let visit_key = (cursor.dialogue_id.clone(), cursor.node_id.clone());
            self.visited_nodes.insert(visit_key.clone());
            let visit_count = {
                let entry = self.visit_counts.entry(visit_key).or_insert(0);
                *entry = entry.saturating_add(1);
                *entry
            };

            let Some(graph) = self.graphs.get(&cursor.dialogue_id) else {
                return Err(NarrativeError::DialogueNotFound(cursor.dialogue_id));
            };
            let Some(node) = graph.nodes.get(&cursor.node_id).cloned() else {
                return Err(NarrativeError::DanglingReference {
                    graph_id: cursor.dialogue_id,
                    from: cursor.node_id.clone(),
                    target: cursor.node_id,
                });
            };

            match node {
                DialogueNodeDef::Line { .. } | DialogueNodeDef::Choice { .. } => {
                    return Ok(DialogueStepOutcome::WaitingForInput);
                }
                DialogueNodeDef::Branch {
                    cases,
                    default_next,
                } => {
                    let eval_ctx = NarrativeEvalContext {
                        tags,
                        stats,
                        vars: &self.vars,
                        quests,
                        visited_nodes: Some(&self.visited_nodes),
                    };
                    let mut chosen = default_next;
                    for (cond, target) in &cases {
                        if cond.evaluate(&eval_ctx)? {
                            chosen = target.clone();
                            break;
                        }
                    }
                    self.active = Some(ActiveDialogueCursor {
                        dialogue_id: cursor.dialogue_id,
                        node_id: chosen,
                    });
                }
                DialogueNodeDef::RandomBranch { weighted_targets } => {
                    let chosen = select_weighted_target(
                        self.world_seed,
                        &cursor.dialogue_id,
                        &cursor.node_id,
                        visit_count,
                        &weighted_targets,
                    )?;
                    self.active = Some(ActiveDialogueCursor {
                        dialogue_id: cursor.dialogue_id,
                        node_id: chosen,
                    });
                }
                DialogueNodeDef::Jump {
                    target_dialogue,
                    target_node,
                    actions,
                } => {
                    if !self
                        .graphs
                        .get(&target_dialogue)
                        .is_some_and(|g| g.nodes.contains_key(&target_node))
                    {
                        return Err(NarrativeError::DanglingReference {
                            graph_id: cursor.dialogue_id,
                            from: cursor.node_id,
                            target: format!("{target_dialogue}::{target_node}"),
                        });
                    }
                    commands.extend_bounded(&actions)?;
                    self.active = Some(ActiveDialogueCursor {
                        dialogue_id: target_dialogue,
                        node_id: target_node,
                    });
                }
                DialogueNodeDef::End { reason, actions } => {
                    commands.extend_bounded(&actions)?;
                    self.active = None;
                    self.last_end_reason = Some(reason);
                    return Ok(DialogueStepOutcome::Ended(reason));
                }
            }
        }

        Err(NarrativeError::StepLimitExceeded {
            max_steps: MAX_AUTO_ADVANCE_STEPS,
        })
    }

    pub(crate) fn encode_state_body(&self, writer: &mut BinWriter) {
        writer.write_u64(self.world_seed);
        match &self.active {
            Some(cursor) => {
                writer.write_u8(1);
                writer.write_str(&cursor.dialogue_id);
                writer.write_str(&cursor.node_id);
            }
            None => writer.write_u8(0),
        }
        writer.write_len(self.visited_nodes.len());
        for (dlg_id, node_id) in &self.visited_nodes {
            writer.write_str(dlg_id);
            writer.write_str(node_id);
        }
        writer.write_len(self.visit_counts.len());
        for ((dlg_id, node_id), count) in &self.visit_counts {
            writer.write_str(dlg_id);
            writer.write_str(node_id);
            writer.write_u32(*count);
        }
        writer.write_len(self.vars.len());
        for (key, value) in &self.vars {
            writer.write_str(key);
            value.encode_binary(writer);
        }
        match self.last_end_reason {
            Some(reason) => {
                writer.write_u8(1);
                writer.write_u8(reason.code());
            }
            None => writer.write_u8(0),
        }
    }

    pub(crate) fn decode_state_body(
        reader: &mut BinReader<'_>,
    ) -> Result<DecodedDialogueState, TimeMachineError> {
        let world_seed = reader.read_u64()?;
        let active = match reader.read_u8()? {
            0 => None,
            1 => Some(ActiveDialogueCursor {
                dialogue_id: reader.read_string(MAX_SNAPSHOT_STR_BYTES)?,
                node_id: reader.read_string(MAX_SNAPSHOT_STR_BYTES)?,
            }),
            other => return Err(reader.err(format!("invalid active cursor tag: {other}"))),
        };

        let visited_len = reader.read_len(MAX_SNAPSHOT_VISITED_NODES, "visited_nodes")?;
        let mut visited_nodes = BTreeSet::new();
        for _ in 0..visited_len {
            let dlg = reader.read_string(MAX_SNAPSHOT_STR_BYTES)?;
            let node = reader.read_string(MAX_SNAPSHOT_STR_BYTES)?;
            visited_nodes.insert((dlg, node));
        }

        let counts_len = reader.read_len(MAX_SNAPSHOT_VISITED_NODES, "visit_counts")?;
        let mut visit_counts = BTreeMap::new();
        for _ in 0..counts_len {
            let dlg = reader.read_string(MAX_SNAPSHOT_STR_BYTES)?;
            let node = reader.read_string(MAX_SNAPSHOT_STR_BYTES)?;
            let count = reader.read_u32()?;
            visit_counts.insert((dlg, node), count);
        }

        let vars_len = reader.read_len(MAX_SNAPSHOT_VARS, "vars")?;
        let mut vars = BTreeMap::new();
        for _ in 0..vars_len {
            let key = reader.read_string(MAX_SNAPSHOT_STR_BYTES)?;
            let value = NarrativeValue::decode_binary(reader)?;
            vars.insert(key, value);
        }

        let last_end_reason = match reader.read_u8()? {
            0 => None,
            1 => Some(DialogueEndReason::from_code(reader.read_u8()?, reader)?),
            other => return Err(reader.err(format!("invalid last_end_reason tag: {other}"))),
        };

        Ok(DecodedDialogueState {
            world_seed,
            active,
            visited_nodes,
            visit_counts,
            vars,
            last_end_reason,
        })
    }

    pub(crate) fn apply_decoded_state(&mut self, decoded: DecodedDialogueState) {
        self.world_seed = decoded.world_seed;
        self.active = decoded.active;
        self.visited_nodes = decoded.visited_nodes;
        self.visit_counts = decoded.visit_counts;
        self.vars = decoded.vars;
        self.last_end_reason = decoded.last_end_reason;
    }

    #[must_use]
    pub fn encode_time_machine_snapshot(&self) -> Vec<u8> {
        let mut writer = BinWriter::new();
        writer.write_raw_bytes(&DIALOGUE_SNAPSHOT_MAGIC);
        writer.write_u16(DIALOGUE_SNAPSHOT_VERSION);
        writer.write_u16(0);
        self.encode_state_body(&mut writer);
        writer.into_bytes()
    }

    pub fn decode_time_machine_snapshot(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinReader::new(bytes, DIALOGUE_TIME_MACHINE_PARTICIPANT_NAME);
        let magic = reader.read_exact(4)?;
        if magic != DIALOGUE_SNAPSHOT_MAGIC {
            return Err(reader.err("invalid dialogue snapshot magic"));
        }
        let version = reader.read_u16()?;
        if version != DIALOGUE_SNAPSHOT_VERSION {
            return Err(reader.err(format!("unsupported dialogue snapshot version: {version}")));
        }
        let _reserved = reader.read_u16()?;
        let decoded = Self::decode_state_body(&mut reader)?;
        reader.finish()?;
        self.apply_decoded_state(decoded);
        Ok(())
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        blake3_hash(&self.encode_time_machine_snapshot())
    }
}

pub(crate) struct DecodedDialogueState {
    world_seed: u64,
    active: Option<ActiveDialogueCursor>,
    visited_nodes: BTreeSet<(String, String)>,
    visit_counts: BTreeMap<(String, String), u32>,
    vars: BTreeMap<String, NarrativeValue>,
    last_end_reason: Option<DialogueEndReason>,
}

impl PieParticipant for DialogueRuntime {
    fn participant_name(&self) -> &'static str {
        DIALOGUE_TIME_MACHINE_PARTICIPANT_NAME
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

impl TimeMachineParticipant for DialogueRuntime {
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

#[derive(Debug, Clone)]
pub struct NarrativeRuntime {
    pub dialogue: DialogueRuntime,
    pub quests: QuestRuntime,
    pub tags: GameplayTagSet,
    pub commands: NarrativeCommandBuffer,
    pie_snapshot_slot: Option<Vec<u8>>,
}

impl Default for NarrativeRuntime {
    fn default() -> Self {
        Self::new(0x5EED_D1A1_060E_0001)
    }
}

impl NarrativeRuntime {
    #[must_use]
    pub const fn new(world_seed: u64) -> Self {
        Self {
            dialogue: DialogueRuntime::new(world_seed),
            quests: QuestRuntime::new(),
            tags: GameplayTagSet::new(),
            commands: NarrativeCommandBuffer::new(),
            pie_snapshot_slot: None,
        }
    }

    pub fn start_dialogue(
        &mut self,
        dialogue_id: &str,
        stats: Option<&StatSet>,
    ) -> Result<DialogueStepOutcome, NarrativeError> {
        self.dialogue.start_dialogue(
            dialogue_id,
            &self.tags,
            stats,
            Some(&self.quests),
            &mut self.commands,
        )
    }

    pub fn apply_dialogue_input(
        &mut self,
        input: DialogueInputEvent,
        stats: Option<&StatSet>,
    ) -> Result<DialogueStepOutcome, NarrativeError> {
        self.dialogue.apply_input(
            input,
            &self.tags,
            stats,
            Some(&self.quests),
            &mut self.commands,
        )
    }

    pub fn current_dialogue_view(
        &self,
        locale: Locale,
        loc: &LocalizationTable,
        placeholders: &BTreeMap<String, String>,
        stats: Option<&StatSet>,
    ) -> Result<Option<DialogueView>, NarrativeError> {
        self.dialogue.current_view(
            locale,
            loc,
            placeholders,
            &self.tags,
            stats,
            Some(&self.quests),
        )
    }

    pub fn flush_commands_and_evaluate_quests(
        &mut self,
        stats: Option<&StatSet>,
    ) -> Result<Vec<ActionExpr>, NarrativeError> {
        let mut external_actions = Vec::new();
        let mut guard = 0usize;
        loop {
            let drained = self.commands.drain_all();
            for action in drained {
                match action {
                    ActionExpr::AddTag(tag) => {
                        self.tags.insert(tag);
                    }
                    ActionExpr::RemoveTag(tag) => {
                        self.tags.remove(&tag);
                    }
                    ActionExpr::SetVar { key, value } => {
                        self.dialogue.vars_mut().insert(key, value);
                    }
                    ActionExpr::AddVar { key, delta } => {
                        let entry = self
                            .dialogue
                            .vars_mut()
                            .entry(key)
                            .or_insert(NarrativeValue::I64(0));
                        match entry {
                            NarrativeValue::I64(v) => *v = v.saturating_add(delta),
                            NarrativeValue::Permille(v) => *v = v.saturating_add(delta),
                            NarrativeValue::Bool(_) => *entry = NarrativeValue::I64(delta),
                        }
                    }
                    ActionExpr::StartQuest(quest_id) => {
                        self.quests.start_quest(&quest_id, &mut self.commands)?;
                    }
                    ActionExpr::AdvanceQuestStage { quest_id, stage_id } => {
                        self.quests
                            .advance_stage(&quest_id, &stage_id, &mut self.commands)?;
                    }
                    ActionExpr::IncrementObjective {
                        quest_id,
                        objective_id,
                        delta,
                    } => {
                        let _ = self
                            .quests
                            .increment_objective(&quest_id, &objective_id, delta)?;
                    }
                    ActionExpr::FinishQuest { quest_id, outcome } => {
                        self.quests.finish_quest(&quest_id, outcome)?;
                    }
                    external @ (ActionExpr::GrantItem { .. }
                    | ActionExpr::ConsumeItem { .. }
                    | ActionExpr::EmitEvent { .. }) => {
                        external_actions.push(external);
                    }
                }
            }

            let transitioned = self.quests.evaluate_transitions(
                &self.tags,
                stats,
                self.dialogue.vars(),
                Some(self.dialogue.visited_nodes()),
                &mut self.commands,
            )?;

            if self.commands.is_empty() && transitioned == 0 {
                break;
            }
            guard += 1;
            if guard > MAX_AUTO_ADVANCE_STEPS {
                return Err(NarrativeError::StepLimitExceeded {
                    max_steps: MAX_AUTO_ADVANCE_STEPS,
                });
            }
        }
        Ok(external_actions)
    }

    pub fn reset_runtime_state(&mut self) {
        self.dialogue.reset_runtime_state();
        self.quests.reset_runtime_state();
        self.tags.clear();
        self.commands.clear();
    }

    #[must_use]
    pub fn encode_time_machine_snapshot(&self) -> Vec<u8> {
        let mut writer = BinWriter::new();
        writer.write_raw_bytes(&NARRATIVE_SNAPSHOT_MAGIC);
        writer.write_u16(NARRATIVE_SNAPSHOT_VERSION);
        writer.write_u16(0);

        self.dialogue.encode_state_body(&mut writer);
        self.quests.encode_state_body(&mut writer);

        writer.write_len(self.tags.len());
        for tag in self.tags.tags() {
            writer.write_str(tag.as_str());
        }

        writer.into_bytes()
    }

    pub fn decode_time_machine_snapshot(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinReader::new(bytes, NARRATIVE_TIME_MACHINE_PARTICIPANT_NAME);
        let magic = reader.read_exact(4)?;
        if magic != NARRATIVE_SNAPSHOT_MAGIC {
            return Err(reader.err("invalid narrative snapshot magic"));
        }
        let version = reader.read_u16()?;
        if version != NARRATIVE_SNAPSHOT_VERSION {
            return Err(reader.err(format!(
                "unsupported narrative snapshot version: {version}"
            )));
        }
        let _reserved = reader.read_u16()?;

        let dialogue_state = DialogueRuntime::decode_state_body(&mut reader)?;
        let quest_states = QuestRuntime::decode_state_body(&mut reader)?;

        let tag_count = reader.read_len(MAX_SNAPSHOT_TAGS, "gameplay_tags")?;
        let mut tags = GameplayTagSet::new();
        for _ in 0..tag_count {
            let raw = reader.read_string(MAX_SNAPSHOT_STR_BYTES)?;
            let tag = GameplayTag::new(raw)
                .map_err(|err| reader.err(format!("invalid gameplay tag in snapshot: {err}")))?;
            tags.insert(tag);
        }

        reader.finish()?;

        self.dialogue.apply_decoded_state(dialogue_state);
        self.quests.apply_decoded_states(quest_states);
        self.tags = tags;
        self.commands.clear();
        Ok(())
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        blake3_hash(&self.encode_time_machine_snapshot())
    }
}

impl PieParticipant for NarrativeRuntime {
    fn participant_name(&self) -> &'static str {
        NARRATIVE_TIME_MACHINE_PARTICIPANT_NAME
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

impl TimeMachineParticipant for NarrativeRuntime {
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

fn select_weighted_target(
    world_seed: u64,
    dialogue_id: &str,
    node_id: &str,
    visit_count: u32,
    weighted_targets: &[(u32, String)],
) -> Result<String, NarrativeError> {
    let mut total_weight = 0u64;
    for (weight, _) in weighted_targets {
        total_weight = total_weight.saturating_add(u64::from(*weight));
    }
    if total_weight == 0 {
        return Err(NarrativeError::InvalidWeight {
            graph_id: dialogue_id.to_owned(),
            node_id: node_id.to_owned(),
        });
    }

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(b"unbound-engine:dialogue:random_branch:v1");
    hasher.write_u64(world_seed);
    hasher.write_str(dialogue_id);
    hasher.write_str(node_id);
    hasher.write_u32(visit_count);
    let digest = hasher.finalize();

    let seed = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let mut rng = DeterministicRng::new(seed);
    let roll = rng.next_u64() % total_weight;

    let mut cursor = 0u64;
    for (weight, target) in weighted_targets {
        cursor = cursor.saturating_add(u64::from(*weight));
        if roll < cursor {
            return Ok(target.clone());
        }
    }
    Ok(weighted_targets[0].1.clone())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use unbound_engine_core::{GameplayTag, GameplayTagSet, PieParticipant};
    use unbound_i18n::Locale;

    use super::{
        ChoiceLockPolicy, ChoiceOptionDef, DialogueEndReason, DialogueGraphDef, DialogueInputEvent,
        DialogueNodeDef, DialogueRuntime, DialogueStepOutcome, DialogueView,
    };
    use crate::localization::{LocalizationStatus, LocalizationTable};
    use crate::quest::{
        ActionExpr, ConditionExpr, NARRATIVE_SCHEMA_VERSION, NarrativeCommandBuffer,
    };

    fn sample_blacksmith_dialogue() -> DialogueGraphDef {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "n_greet".to_owned(),
            DialogueNodeDef::Line {
                speaker_id: "npc.blacksmith".to_owned(),
                speaker_name_key: "npc.blacksmith.name".to_owned(),
                text_key: "dlg.blacksmith.intro.greet".to_owned(),
                voice_cue: Some("vo/blacksmith/intro_01".to_owned()),
                actions: Vec::new(),
                next: "n_choice".to_owned(),
            },
        );
        nodes.insert(
            "n_choice".to_owned(),
            DialogueNodeDef::Choice {
                speaker_id: "npc.blacksmith".to_owned(),
                speaker_name_key: "npc.blacksmith.name".to_owned(),
                prompt_key: "dlg.blacksmith.intro.prompt".to_owned(),
                options: vec![
                    ChoiceOptionDef {
                        option_id: "opt_accept".to_owned(),
                        label_key: "dlg.blacksmith.intro.opt_accept".to_owned(),
                        condition: Some(ConditionExpr::Not(Box::new(ConditionExpr::HasTag(
                            GameplayTag::new("quest.forge.started").expect("tag"),
                        )))),
                        lock_policy: ChoiceLockPolicy::DisableWithReason(
                            "dlg.blacksmith.intro.already_started".to_owned(),
                        ),
                        actions: vec![
                            ActionExpr::AddTag(
                                GameplayTag::new("quest.forge.started").expect("tag"),
                            ),
                            ActionExpr::StartQuest("quest.forge_blade".to_owned()),
                        ],
                        next: "n_end_accept".to_owned(),
                    },
                    ChoiceOptionDef {
                        option_id: "opt_leave".to_owned(),
                        label_key: "dlg.blacksmith.intro.opt_leave".to_owned(),
                        condition: None,
                        lock_policy: ChoiceLockPolicy::Hide,
                        actions: Vec::new(),
                        next: "n_end_leave".to_owned(),
                    },
                ],
            },
        );
        nodes.insert(
            "n_end_accept".to_owned(),
            DialogueNodeDef::End {
                reason: DialogueEndReason::Completed,
                actions: Vec::new(),
            },
        );
        nodes.insert(
            "n_end_leave".to_owned(),
            DialogueNodeDef::End {
                reason: DialogueEndReason::Cancelled,
                actions: Vec::new(),
            },
        );
        DialogueGraphDef {
            schema_version: NARRATIVE_SCHEMA_VERSION,
            dialogue_id: "dlg.blacksmith.intro".to_owned(),
            entry_node: "n_greet".to_owned(),
            nodes,
        }
    }

    #[test]
    fn dialogue_flow_localization_and_deterministic_random_branch() {
        let mut loc = LocalizationTable::new();
        loc.insert_batch(
            Locale::EnUs,
            [
                ("npc.blacksmith.name", "Blacksmith"),
                ("dlg.blacksmith.intro.greet", "Welcome, {player_name}."),
                ("dlg.blacksmith.intro.prompt", "Need a blade?"),
                ("dlg.blacksmith.intro.opt_accept", "Forge me a sword."),
                ("dlg.blacksmith.intro.opt_leave", "Maybe later."),
                (
                    "dlg.blacksmith.intro.already_started",
                    "Quest already active.",
                ),
            ],
        );
        loc.insert(
            Locale::ZhCn,
            "dlg.blacksmith.intro.greet",
            "欢迎来到铁匠铺，{player_name}。",
        );

        let mut rt = DialogueRuntime::new(42);
        rt.register_graph(sample_blacksmith_dialogue())
            .expect("register dialogue");
        assert!(rt.missing_loc_keys(Locale::EnUs, &loc).is_empty());

        let tags = GameplayTagSet::new();
        let mut commands = NarrativeCommandBuffer::new();
        let outcome = rt
            .start_dialogue("dlg.blacksmith.intro", &tags, None, None, &mut commands)
            .expect("start dialogue");
        assert_eq!(outcome, DialogueStepOutcome::WaitingForInput);

        let mut placeholders = BTreeMap::new();
        placeholders.insert("player_name".to_owned(), "Aria".to_owned());

        let view = rt
            .current_view(Locale::ZhCn, &loc, &placeholders, &tags, None, None)
            .expect("resolve view")
            .expect("active view");
        match view {
            DialogueView::Line {
                speaker_name, text, ..
            } => {
                assert_eq!(text.status, LocalizationStatus::Exact);
                assert_eq!(text.text, "欢迎来到铁匠铺，Aria。");
                assert_eq!(speaker_name.status, LocalizationStatus::FallbackLocale);
                assert_eq!(speaker_name.text, "Blacksmith");
            }
            DialogueView::Choice { .. } => panic!("expected Line node"),
        }

        let snap = rt.encode_time_machine_snapshot();
        let hash = PieParticipant::state_hash(&rt);

        let step = rt
            .apply_input(
                DialogueInputEvent::Advance,
                &tags,
                None,
                None,
                &mut commands,
            )
            .expect("advance to choice");
        assert_eq!(step, DialogueStepOutcome::WaitingForInput);

        let finished = rt
            .apply_input(
                DialogueInputEvent::SelectChoice { choice_index: 0 },
                &tags,
                None,
                None,
                &mut commands,
            )
            .expect("select accept");
        assert_eq!(
            finished,
            DialogueStepOutcome::Ended(DialogueEndReason::Completed)
        );
        assert_eq!(commands.len(), 2);
        assert_ne!(PieParticipant::state_hash(&rt), hash);

        rt.decode_time_machine_snapshot(&snap)
            .expect("restore snapshot");
        assert_eq!(PieParticipant::state_hash(&rt), hash);
        assert_eq!(
            rt.active_cursor().expect("cursor").node_id,
            "n_greet"
        );
    }
}

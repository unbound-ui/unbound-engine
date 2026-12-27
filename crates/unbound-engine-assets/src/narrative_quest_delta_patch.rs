use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_i18n_overlay::{normalize_locale_tag, validate_i18n_key};

pub const NARRATIVE_QUEST_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_NARRATIVE_QUEST_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_NARRATIVE_QUEST_WORKSPACE_ID_LEN: usize = 128;
pub const MAX_NARRATIVE_QUEST_ID_LEN: usize = 64;
pub const MAX_NARRATIVE_QUEST_STAGE_ID_LEN: usize = 64;
pub const MAX_NARRATIVE_QUEST_OBJECTIVE_ID_LEN: usize = 64;
pub const MAX_NARRATIVE_QUEST_TRANSITION_ID_LEN: usize = 64;
pub const MAX_NARRATIVE_QUEST_FLAG_ID_LEN: usize = 64;
pub const MAX_NARRATIVE_QUESTS_PER_SET: usize = 128;
pub const MAX_NARRATIVE_QUEST_STAGES_PER_QUEST: usize = 256;
pub const MAX_NARRATIVE_QUEST_OBJECTIVES_PER_STAGE: usize = 32;
pub const MAX_NARRATIVE_QUEST_TRANSITIONS_PER_STAGE: usize = 32;
pub const MAX_NARRATIVE_QUEST_FLAGS_PER_ELEMENT: usize = 32;
pub const MAX_NARRATIVE_QUEST_PREREQUISITES: usize = 32;
pub const MAX_NARRATIVE_QUEST_REWARD_TAGS: usize = 32;
pub const MAX_NARRATIVE_QUEST_TAGS: usize = 32;
pub const MAX_NARRATIVE_QUEST_TAG_LEN: usize = 64;
pub const MAX_NARRATIVE_QUEST_METADATA_ENTRIES: usize = 32;
pub const MAX_NARRATIVE_QUEST_METADATA_KEY_LEN: usize = 64;
pub const MAX_NARRATIVE_QUEST_METADATA_VALUE_LEN: usize = 256;

pub const NARRATIVE_QUEST_SET_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-quest-set-snapshot:v1\0";
pub const NARRATIVE_QUEST_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-quest-delta-payload:v1\0";
pub const NARRATIVE_QUEST_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-quest-delta-patch:v1\0";
pub const NARRATIVE_QUEST_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-quest-delta-rollback:v1\0";
pub const NARRATIVE_QUEST_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-quest-delta-verification:v1\0";
pub const NARRATIVE_QUEST_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-quest-delta-diagnostic:v1\0";
pub const NARRATIVE_QUEST_CONFLICT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-quest-conflict-report:v1\0";

const MAX_JSON_DEPTH: usize = 64;

mod hex32_serde {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut hex = String::with_capacity(64);
        for byte in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        serializer.serialize_str(&hex)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        super::decode_hex32(&s).map_err(de::Error::custom)
    }
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex32(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!(
            "expected 64-character lowercase hex digest, got length {}",
            raw.len()
        ));
    }
    let mut out = [0u8; 32];
    let bytes = raw.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(format!(
            "invalid lowercase hex character '{}'",
            char::from(b)
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum QuestProtectionPolicy {
    Standard,
    Locked,
    MainlineCore,
}

impl QuestProtectionPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Locked => "Locked",
            Self::MainlineCore => "MainlineCore",
        }
    }

    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Locked | Self::MainlineCore)
    }

    #[must_use]
    pub const fn strictness_rank(self) -> u8 {
        match self {
            Self::Standard => 1,
            Self::Locked => 2,
            Self::MainlineCore => 3,
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Standard" => Ok(Self::Standard),
            "Locked" => Ok(Self::Locked),
            "MainlineCore" => Ok(Self::MainlineCore),
            other => Err(format!("unknown QuestProtectionPolicy '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        self.strictness_rank()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum QuestStageKind {
    Start,
    Active,
    Checkpoint,
    Branch,
    Completed,
    Failed,
    Abandoned,
}

impl QuestStageKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "Start",
            Self::Active => "Active",
            Self::Checkpoint => "Checkpoint",
            Self::Branch => "Branch",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Abandoned => "Abandoned",
        }
    }

    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Abandoned)
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Start" => Ok(Self::Start),
            "Active" => Ok(Self::Active),
            "Checkpoint" => Ok(Self::Checkpoint),
            "Branch" => Ok(Self::Branch),
            "Completed" => Ok(Self::Completed),
            "Failed" => Ok(Self::Failed),
            "Abandoned" => Ok(Self::Abandoned),
            other => Err(format!("unknown QuestStageKind '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Start => 1,
            Self::Active => 2,
            Self::Checkpoint => 3,
            Self::Branch => 4,
            Self::Completed => 5,
            Self::Failed => 6,
            Self::Abandoned => 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuestObjective {
    pub objective_id: String,
    pub label_loc_key: String,
    pub required_count: u32,
    pub optional: bool,
    pub required_flags: BTreeSet<String>,
    pub forbidden_flags: BTreeSet<String>,
}

impl QuestObjective {
    pub fn new(
        objective_id: impl Into<String>,
        label_loc_key: impl Into<String>,
        required_count: u32,
    ) -> Self {
        Self {
            objective_id: objective_id.into(),
            label_loc_key: label_loc_key.into(),
            required_count,
            optional: false,
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
        }
    }

    #[must_use]
    pub const fn with_optional(mut self, optional: bool) -> Self {
        self.optional = optional;
        self
    }

    #[must_use]
    pub fn with_required_flag(mut self, flag: impl Into<String>) -> Self {
        self.required_flags.insert(flag.into());
        self
    }

    #[must_use]
    pub fn with_forbidden_flag(mut self, flag: impl Into<String>) -> Self {
        self.forbidden_flags.insert(flag.into());
        self
    }

    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaError> {
        validate_narrative_quest_objective_id(&self.objective_id)?;
        validate_narrative_quest_loc_key(&self.label_loc_key)?;
        if self.required_count == 0 {
            return Err(NarrativeQuestDeltaError::InvalidQuestField {
                field: "objective.required_count",
                detail: format!(
                    "objective '{}' must have required_count >= 1",
                    self.objective_id
                ),
            });
        }
        validate_flag_pair(
            &self.objective_id,
            &self.required_flags,
            &self.forbidden_flags,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuestTransition {
    pub transition_id: String,
    pub target_stage_id: String,
    pub priority: u32,
    pub required_flags: BTreeSet<String>,
    pub forbidden_flags: BTreeSet<String>,
    pub set_flags: BTreeSet<String>,
    pub clear_flags: BTreeSet<String>,
    pub reward_tags: BTreeSet<String>,
}

impl QuestTransition {
    pub fn new(
        transition_id: impl Into<String>,
        target_stage_id: impl Into<String>,
        priority: u32,
    ) -> Self {
        Self {
            transition_id: transition_id.into(),
            target_stage_id: target_stage_id.into(),
            priority,
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn with_required_flag(mut self, flag: impl Into<String>) -> Self {
        self.required_flags.insert(flag.into());
        self
    }

    #[must_use]
    pub fn with_forbidden_flag(mut self, flag: impl Into<String>) -> Self {
        self.forbidden_flags.insert(flag.into());
        self
    }

    #[must_use]
    pub fn with_set_flag(mut self, flag: impl Into<String>) -> Self {
        self.set_flags.insert(flag.into());
        self
    }

    #[must_use]
    pub fn with_clear_flag(mut self, flag: impl Into<String>) -> Self {
        self.clear_flags.insert(flag.into());
        self
    }

    #[must_use]
    pub fn with_reward_tag(mut self, reward_tag: impl Into<String>) -> Self {
        self.reward_tags.insert(reward_tag.into());
        self
    }

    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaError> {
        validate_narrative_quest_transition_id(&self.transition_id)?;
        validate_narrative_quest_stage_id(&self.target_stage_id)?;
        validate_flag_sets(
            &self.transition_id,
            &self.required_flags,
            &self.forbidden_flags,
            &self.set_flags,
            &self.clear_flags,
        )?;
        validate_tags(
            "transition.reward_tags",
            &self.reward_tags,
            MAX_NARRATIVE_QUEST_REWARD_TAGS,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuestStage {
    pub stage_id: String,
    pub kind: QuestStageKind,
    pub title_loc_key: String,
    pub journal_loc_key: String,
    pub objectives: Vec<QuestObjective>,
    pub transitions: Vec<QuestTransition>,
    pub required_flags: BTreeSet<String>,
    pub forbidden_flags: BTreeSet<String>,
    pub set_flags: BTreeSet<String>,
    pub clear_flags: BTreeSet<String>,
    pub reward_tags: BTreeSet<String>,
    pub protected_milestone: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl QuestStage {
    pub fn new(
        stage_id: impl Into<String>,
        kind: QuestStageKind,
        title_loc_key: impl Into<String>,
        journal_loc_key: impl Into<String>,
    ) -> Self {
        Self {
            stage_id: stage_id.into(),
            kind,
            title_loc_key: title_loc_key.into(),
            journal_loc_key: journal_loc_key.into(),
            objectives: Vec::new(),
            transitions: Vec::new(),
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            protected_milestone: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_objective(mut self, objective: QuestObjective) -> Self {
        self.objectives.push(objective);
        self
    }

    #[must_use]
    pub fn with_transition(mut self, transition: QuestTransition) -> Self {
        self.transitions.push(transition);
        self
    }

    #[must_use]
    pub fn with_required_flag(mut self, flag: impl Into<String>) -> Self {
        self.required_flags.insert(flag.into());
        self
    }

    #[must_use]
    pub fn with_forbidden_flag(mut self, flag: impl Into<String>) -> Self {
        self.forbidden_flags.insert(flag.into());
        self
    }

    #[must_use]
    pub fn with_set_flag(mut self, flag: impl Into<String>) -> Self {
        self.set_flags.insert(flag.into());
        self
    }

    #[must_use]
    pub fn with_clear_flag(mut self, flag: impl Into<String>) -> Self {
        self.clear_flags.insert(flag.into());
        self
    }

    #[must_use]
    pub fn with_reward_tag(mut self, reward_tag: impl Into<String>) -> Self {
        self.reward_tags.insert(reward_tag.into());
        self
    }

    #[must_use]
    pub const fn with_protected_milestone(mut self, protected: bool) -> Self {
        self.protected_milestone = protected;
        self
    }

    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }

    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaError> {
        validate_narrative_quest_stage_id(&self.stage_id)?;
        validate_narrative_quest_loc_key(&self.title_loc_key)?;
        validate_narrative_quest_loc_key(&self.journal_loc_key)?;
        if self.objectives.len() > MAX_NARRATIVE_QUEST_OBJECTIVES_PER_STAGE {
            return Err(NarrativeQuestDeltaError::LimitExceeded {
                field: "stage.objectives",
                actual: self.objectives.len(),
                max_allowed: MAX_NARRATIVE_QUEST_OBJECTIVES_PER_STAGE,
            });
        }
        let mut seen_obj = BTreeSet::new();
        for obj in &self.objectives {
            obj.validate()?;
            if !seen_obj.insert(obj.objective_id.as_str()) {
                return Err(NarrativeQuestDeltaError::DuplicateObjectiveId {
                    stage_id: self.stage_id.clone(),
                    objective_id: obj.objective_id.clone(),
                });
            }
        }
        if self.transitions.len() > MAX_NARRATIVE_QUEST_TRANSITIONS_PER_STAGE {
            return Err(NarrativeQuestDeltaError::LimitExceeded {
                field: "stage.transitions",
                actual: self.transitions.len(),
                max_allowed: MAX_NARRATIVE_QUEST_TRANSITIONS_PER_STAGE,
            });
        }
        let mut seen_trans = BTreeSet::new();
        for trans in &self.transitions {
            trans.validate()?;
            if !seen_trans.insert(trans.transition_id.as_str()) {
                return Err(NarrativeQuestDeltaError::DuplicateTransitionId {
                    stage_id: self.stage_id.clone(),
                    transition_id: trans.transition_id.clone(),
                });
            }
            if trans.target_stage_id == self.stage_id {
                return Err(NarrativeQuestDeltaError::NoExitStronglyConnectedCycle {
                    quest_id: String::new(),
                    stage_id: self.stage_id.clone(),
                    detail: format!(
                        "transition '{}' on stage '{}' directly self-loops",
                        trans.transition_id, self.stage_id
                    ),
                });
            }
        }
        if self.kind.is_terminal() {
            if !self.transitions.is_empty() {
                return Err(NarrativeQuestDeltaError::InvalidQuestField {
                    field: "stage.transitions",
                    detail: format!(
                        "terminal {} stage '{}' must not declare outgoing transitions",
                        self.kind.as_str(),
                        self.stage_id
                    ),
                });
            }
        } else if self.transitions.is_empty() {
            return Err(NarrativeQuestDeltaError::NonTerminalDeadEnd {
                quest_id: String::new(),
                stage_id: self.stage_id.clone(),
            });
        }
        validate_flag_sets(
            &self.stage_id,
            &self.required_flags,
            &self.forbidden_flags,
            &self.set_flags,
            &self.clear_flags,
        )?;
        validate_tags(
            "stage.reward_tags",
            &self.reward_tags,
            MAX_NARRATIVE_QUEST_REWARD_TAGS,
        )?;
        validate_tags("stage.tags", &self.tags, MAX_NARRATIVE_QUEST_TAGS)?;
        validate_metadata("stage.metadata", &self.metadata)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuestGraphRecord {
    pub quest_id: String,
    pub title_loc_key: String,
    pub summary_loc_key: String,
    pub protection: QuestProtectionPolicy,
    pub entry_stage_id: String,
    pub protected_stage_ids: BTreeSet<String>,
    pub prerequisite_quest_ids: BTreeSet<String>,
    pub reward_tags: BTreeSet<String>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub stages: BTreeMap<String, QuestStage>,
}

impl QuestGraphRecord {
    pub fn new(
        quest_id: impl Into<String>,
        title_loc_key: impl Into<String>,
        summary_loc_key: impl Into<String>,
        entry_stage_id: impl Into<String>,
    ) -> Self {
        Self {
            quest_id: quest_id.into(),
            title_loc_key: title_loc_key.into(),
            summary_loc_key: summary_loc_key.into(),
            protection: QuestProtectionPolicy::Standard,
            entry_stage_id: entry_stage_id.into(),
            protected_stage_ids: BTreeSet::new(),
            prerequisite_quest_ids: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            stages: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn with_protection(mut self, protection: QuestProtectionPolicy) -> Self {
        self.protection = protection;
        self
    }

    #[must_use]
    pub fn with_protected_stage(mut self, stage_id: impl Into<String>) -> Self {
        self.protected_stage_ids.insert(stage_id.into());
        self
    }

    #[must_use]
    pub fn with_prerequisite_quest(mut self, quest_id: impl Into<String>) -> Self {
        self.prerequisite_quest_ids.insert(quest_id.into());
        self
    }

    #[must_use]
    pub fn with_reward_tag(mut self, reward_tag: impl Into<String>) -> Self {
        self.reward_tags.insert(reward_tag.into());
        self
    }

    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }

    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    #[must_use]
    pub fn with_stage(mut self, stage: QuestStage) -> Self {
        self.stages.insert(stage.stage_id.clone(), stage);
        self
    }

    #[must_use]
    pub fn effective_protected_stages(&self) -> BTreeSet<String> {
        let mut set = self.protected_stage_ids.clone();
        if self.protection.is_protected() {
            set.insert(self.entry_stage_id.clone());
        }
        for (id, stage) in &self.stages {
            if stage.protected_milestone {
                set.insert(id.clone());
            }
        }
        set
    }

    #[must_use]
    pub fn reachable_stage_ids(&self) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        if !self.stages.contains_key(&self.entry_stage_id) {
            return visited;
        }
        let mut queue = VecDeque::new();
        visited.insert(self.entry_stage_id.clone());
        queue.push_back(self.entry_stage_id.as_str());
        while let Some(curr) = queue.pop_front() {
            if let Some(stage) = self.stages.get(curr) {
                for trans in &stage.transitions {
                    if self.stages.contains_key(&trans.target_stage_id)
                        && visited.insert(trans.target_stage_id.clone())
                    {
                        queue.push_back(trans.target_stage_id.as_str());
                    }
                }
            }
        }
        visited
    }

    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaError> {
        validate_narrative_quest_id(&self.quest_id)?;
        validate_narrative_quest_loc_key(&self.title_loc_key)?;
        validate_narrative_quest_loc_key(&self.summary_loc_key)?;
        validate_narrative_quest_stage_id(&self.entry_stage_id)?;
        if self.prerequisite_quest_ids.len() > MAX_NARRATIVE_QUEST_PREREQUISITES {
            return Err(NarrativeQuestDeltaError::LimitExceeded {
                field: "quest.prerequisite_quest_ids",
                actual: self.prerequisite_quest_ids.len(),
                max_allowed: MAX_NARRATIVE_QUEST_PREREQUISITES,
            });
        }
        for prereq in &self.prerequisite_quest_ids {
            validate_narrative_quest_id(prereq)?;
            if prereq == &self.quest_id {
                return Err(NarrativeQuestDeltaError::InvalidQuestField {
                    field: "quest.prerequisite_quest_ids",
                    detail: format!(
                        "quest '{}' cannot list itself as a prerequisite",
                        self.quest_id
                    ),
                });
            }
        }
        validate_tags(
            "quest.reward_tags",
            &self.reward_tags,
            MAX_NARRATIVE_QUEST_REWARD_TAGS,
        )?;
        validate_tags("quest.tags", &self.tags, MAX_NARRATIVE_QUEST_TAGS)?;
        validate_metadata("quest.metadata", &self.metadata)?;
        if self.stages.is_empty() {
            return Err(NarrativeQuestDeltaError::MissingEntryStage {
                quest_id: self.quest_id.clone(),
                entry_stage_id: self.entry_stage_id.clone(),
            });
        }
        if self.stages.len() > MAX_NARRATIVE_QUEST_STAGES_PER_QUEST {
            return Err(NarrativeQuestDeltaError::LimitExceeded {
                field: "quest.stages",
                actual: self.stages.len(),
                max_allowed: MAX_NARRATIVE_QUEST_STAGES_PER_QUEST,
            });
        }
        if !self.stages.contains_key(&self.entry_stage_id) {
            return Err(NarrativeQuestDeltaError::MissingEntryStage {
                quest_id: self.quest_id.clone(),
                entry_stage_id: self.entry_stage_id.clone(),
            });
        }
        for protected_id in &self.protected_stage_ids {
            validate_narrative_quest_stage_id(protected_id)?;
            if !self.stages.contains_key(protected_id) {
                return Err(NarrativeQuestDeltaError::DanglingProtectedStage {
                    quest_id: self.quest_id.clone(),
                    stage_id: protected_id.clone(),
                });
            }
        }
        for (key, stage) in &self.stages {
            validate_narrative_quest_stage_id(key)?;
            if key != &stage.stage_id {
                return Err(NarrativeQuestDeltaError::InvalidQuestField {
                    field: "quest.stages",
                    detail: format!(
                        "map key '{key}' does not match stage.stage_id '{}'",
                        stage.stage_id
                    ),
                });
            }
            stage.validate().map_err(|err| match err {
                NarrativeQuestDeltaError::NoExitStronglyConnectedCycle {
                    stage_id, detail, ..
                } => NarrativeQuestDeltaError::NoExitStronglyConnectedCycle {
                    quest_id: self.quest_id.clone(),
                    stage_id,
                    detail,
                },
                NarrativeQuestDeltaError::NonTerminalDeadEnd { stage_id, .. } => {
                    NarrativeQuestDeltaError::NonTerminalDeadEnd {
                        quest_id: self.quest_id.clone(),
                        stage_id,
                    }
                }
                other => other,
            })?;
            for trans in &stage.transitions {
                if !self.stages.contains_key(&trans.target_stage_id) {
                    return Err(NarrativeQuestDeltaError::DanglingStageTransition {
                        quest_id: self.quest_id.clone(),
                        from_stage_id: stage.stage_id.clone(),
                        target_stage_id: trans.target_stage_id.clone(),
                    });
                }
            }
        }
        let reachable = self.reachable_stage_ids();
        for stage_id in self.stages.keys() {
            if !reachable.contains(stage_id) {
                return Err(NarrativeQuestDeltaError::UnreachableStage {
                    quest_id: self.quest_id.clone(),
                    stage_id: stage_id.clone(),
                });
            }
        }
        let can_reach_terminal = compute_stages_reaching_terminal(self);
        for stage_id in &reachable {
            if !can_reach_terminal.contains(stage_id.as_str()) {
                return Err(NarrativeQuestDeltaError::NoExitStronglyConnectedCycle {
                    quest_id: self.quest_id.clone(),
                    stage_id: stage_id.clone(),
                    detail: format!(
                        "stage '{stage_id}' in quest '{}' cannot reach any terminal stage (no-exit cycle)",
                        self.quest_id
                    ),
                });
            }
        }
        Ok(())
    }
}

fn compute_stages_reaching_terminal(quest: &QuestGraphRecord) -> BTreeSet<&str> {
    let mut rev_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut can_reach = BTreeSet::new();

    for (id, stage) in &quest.stages {
        if stage.kind.is_terminal() {
            can_reach.insert(id.as_str());
            queue.push_back(id.as_str());
        }
        for trans in &stage.transitions {
            if quest.stages.contains_key(&trans.target_stage_id) {
                rev_adj
                    .entry(trans.target_stage_id.as_str())
                    .or_default()
                    .push(id.as_str());
            }
        }
    }

    while let Some(curr) = queue.pop_front() {
        if let Some(preds) = rev_adj.get(curr) {
            for &pred in preds {
                if can_reach.insert(pred) {
                    queue.push_back(pred);
                }
            }
        }
    }
    can_reach
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestSetSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub revision: u64,
    pub default_locale: String,
    pub quests: BTreeMap<String, QuestGraphRecord>,
    pub protected_mainline_quest_ids: BTreeSet<String>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct NarrativeQuestSetSnapshotBuilder {
    workspace_id: String,
    revision: u64,
    default_locale: String,
    quests: BTreeMap<String, QuestGraphRecord>,
    protected_mainline_quest_ids: BTreeSet<String>,
}

impl NarrativeQuestSetSnapshotBuilder {
    pub fn new(workspace_id: impl Into<String>, revision: u64) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            revision,
            default_locale: "en-US".to_owned(),
            quests: BTreeMap::new(),
            protected_mainline_quest_ids: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn default_locale(mut self, locale: impl Into<String>) -> Self {
        self.default_locale = locale.into();
        self
    }

    #[must_use]
    pub fn quest(mut self, record: QuestGraphRecord) -> Self {
        self.quests.insert(record.quest_id.clone(), record);
        self
    }

    #[must_use]
    pub fn protected_mainline_quest(mut self, quest_id: impl Into<String>) -> Self {
        self.protected_mainline_quest_ids.insert(quest_id.into());
        self
    }

    #[must_use]
    pub fn protected_mainline_quests(
        mut self,
        quest_ids: impl IntoIterator<Item = String>,
    ) -> Self {
        self.protected_mainline_quest_ids.extend(quest_ids);
        self
    }

    pub fn build(self) -> Result<NarrativeQuestSetSnapshot, NarrativeQuestDeltaError> {
        let mut snapshot = NarrativeQuestSetSnapshot {
            schema_version: NARRATIVE_QUEST_DELTA_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            revision: self.revision,
            default_locale: self.default_locale,
            quests: self.quests,
            protected_mainline_quest_ids: self.protected_mainline_quest_ids,
            snapshot_digest_blake3: [0u8; 32],
        };
        snapshot.validate_fields()?;
        let mut scratch = Vec::with_capacity(512);
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3_into(&mut scratch);
        Ok(snapshot)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestScalarDelta {
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaOpKind {
    Add,
    Update,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestGraphDeltaOp {
    Add {
        after: Box<QuestGraphRecord>,
    },
    Update {
        before: Box<QuestGraphRecord>,
        after: Box<QuestGraphRecord>,
    },
    Remove {
        before: Box<QuestGraphRecord>,
    },
}

impl NarrativeQuestGraphDeltaOp {
    #[must_use]
    pub const fn kind(&self) -> NarrativeQuestDeltaOpKind {
        match self {
            Self::Add { .. } => NarrativeQuestDeltaOpKind::Add,
            Self::Update { .. } => NarrativeQuestDeltaOpKind::Update,
            Self::Remove { .. } => NarrativeQuestDeltaOpKind::Remove,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestGraphDelta {
    pub quest_id: String,
    pub op: NarrativeQuestGraphDeltaOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestProtectedDeltaOp {
    Add,
    Remove,
}

impl NarrativeQuestProtectedDeltaOp {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("unknown NarrativeQuestProtectedDeltaOp '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Remove => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestProtectedDelta {
    pub quest_id: String,
    pub op: NarrativeQuestProtectedDeltaOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaStats {
    pub default_locale_changed: bool,
    pub added_quests: u32,
    pub updated_quests: u32,
    pub removed_quests: u32,
    pub protected_quests_added: u32,
    pub protected_quests_removed: u32,
    pub total_operations: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatch {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    pub default_locale_delta: Option<NarrativeQuestScalarDelta>,
    pub quest_deltas: Vec<NarrativeQuestGraphDelta>,
    pub protected_mainline_quest_deltas: Vec<NarrativeQuestProtectedDelta>,
    pub stats: NarrativeQuestDeltaStats,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaRollbackPlan {
    pub schema_version: u32,
    pub workspace_id: String,
    pub from_revision: u64,
    pub to_revision: u64,
    #[serde(with = "hex32_serde")]
    pub expected_current_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub restored_digest_blake3: [u8; 32],
    pub inverse_patch: NarrativeQuestDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPreflightOptions {
    pub allow_locked_quest_mutation: bool,
    pub allow_protected_stage_mutation: bool,
    pub allow_protected_mainline_policy_change: bool,
    pub allow_noop_patch: bool,
    pub allow_idempotent_replay: bool,
    pub require_strictly_increasing_revision: bool,
    pub approved_locked_quest_ids: BTreeSet<String>,
    pub approved_protected_stage_ids: BTreeSet<String>,
}

impl Default for NarrativeQuestDeltaPreflightOptions {
    fn default() -> Self {
        Self {
            allow_locked_quest_mutation: false,
            allow_protected_stage_mutation: false,
            allow_protected_mainline_policy_change: false,
            allow_noop_patch: true,
            allow_idempotent_replay: false,
            require_strictly_increasing_revision: true,
            approved_locked_quest_ids: BTreeSet::new(),
            approved_protected_stage_ids: BTreeSet::new(),
        }
    }
}

impl NarrativeQuestDeltaPreflightOptions {
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_locked_quest_mutation: true,
            allow_protected_stage_mutation: true,
            allow_protected_mainline_policy_change: true,
            allow_noop_patch: true,
            allow_idempotent_replay: false,
            require_strictly_increasing_revision: false,
            approved_locked_quest_ids: BTreeSet::new(),
            approved_protected_stage_ids: BTreeSet::new(),
        }
    }

    fn is_locked_quest_approved(&self, quest_id: &str) -> bool {
        self.allow_locked_quest_mutation || self.approved_locked_quest_ids.contains(quest_id)
    }

    fn is_protected_stage_approved(&self, quest_id: &str, stage_id: &str) -> bool {
        self.allow_protected_stage_mutation
            || self.approved_protected_stage_ids.contains(stage_id)
            || self
                .approved_protected_stage_ids
                .contains(&format!("{quest_id}::{stage_id}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl NarrativeQuestDeltaDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Error" => Ok(Self::Error),
            other => Err(format!(
                "unknown NarrativeQuestDeltaDiagnosticSeverity '{other}'"
            )),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidWorkspaceId,
    WorkspaceIdMismatch,
    InvalidLocale,
    InvalidQuestId,
    InvalidStageId,
    InvalidObjectiveId,
    InvalidTransitionId,
    InvalidFlagId,
    InvalidLocKey,
    InvalidQuestField,
    InvalidRevision,
    RevisionDrift,
    SnapshotDigestMismatch,
    BaseDigestDrift,
    PayloadDigestMismatch,
    PatchDigestMismatch,
    TargetDigestMismatch,
    EmptyQuestSet,
    MissingEntryStage,
    DanglingStageTransition,
    DanglingProtectedStage,
    DanglingProtectedQuest,
    DanglingPrerequisiteQuest,
    UnreachableStage,
    NonTerminalDeadEnd,
    NoExitStronglyConnectedCycle,
    ContradictoryFlagCondition,
    DuplicateObjectiveId,
    DuplicateTransitionId,
    LockedQuestMutationDenied,
    ProtectedStageMutationDenied,
    ProtectedMainlinePolicyMutationDenied,
    MissingTargetForRemoval,
    MissingTargetForUpdate,
    DuplicateTargetOnAdd,
    BeforeStateMismatch,
    UnsortedOrDuplicateDelta,
    StatsMismatch,
    NoOpPatchDisallowed,
    AlreadyAppliedIdempotent,
    LimitExceeded,
}

impl NarrativeQuestDeltaDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidWorkspaceId => "InvalidWorkspaceId",
            Self::WorkspaceIdMismatch => "WorkspaceIdMismatch",
            Self::InvalidLocale => "InvalidLocale",
            Self::InvalidQuestId => "InvalidQuestId",
            Self::InvalidStageId => "InvalidStageId",
            Self::InvalidObjectiveId => "InvalidObjectiveId",
            Self::InvalidTransitionId => "InvalidTransitionId",
            Self::InvalidFlagId => "InvalidFlagId",
            Self::InvalidLocKey => "InvalidLocKey",
            Self::InvalidQuestField => "InvalidQuestField",
            Self::InvalidRevision => "InvalidRevision",
            Self::RevisionDrift => "RevisionDrift",
            Self::SnapshotDigestMismatch => "SnapshotDigestMismatch",
            Self::BaseDigestDrift => "BaseDigestDrift",
            Self::PayloadDigestMismatch => "PayloadDigestMismatch",
            Self::PatchDigestMismatch => "PatchDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::EmptyQuestSet => "EmptyQuestSet",
            Self::MissingEntryStage => "MissingEntryStage",
            Self::DanglingStageTransition => "DanglingStageTransition",
            Self::DanglingProtectedStage => "DanglingProtectedStage",
            Self::DanglingProtectedQuest => "DanglingProtectedQuest",
            Self::DanglingPrerequisiteQuest => "DanglingPrerequisiteQuest",
            Self::UnreachableStage => "UnreachableStage",
            Self::NonTerminalDeadEnd => "NonTerminalDeadEnd",
            Self::NoExitStronglyConnectedCycle => "NoExitStronglyConnectedCycle",
            Self::ContradictoryFlagCondition => "ContradictoryFlagCondition",
            Self::DuplicateObjectiveId => "DuplicateObjectiveId",
            Self::DuplicateTransitionId => "DuplicateTransitionId",
            Self::LockedQuestMutationDenied => "LockedQuestMutationDenied",
            Self::ProtectedStageMutationDenied => "ProtectedStageMutationDenied",
            Self::ProtectedMainlinePolicyMutationDenied => "ProtectedMainlinePolicyMutationDenied",
            Self::MissingTargetForRemoval => "MissingTargetForRemoval",
            Self::MissingTargetForUpdate => "MissingTargetForUpdate",
            Self::DuplicateTargetOnAdd => "DuplicateTargetOnAdd",
            Self::BeforeStateMismatch => "BeforeStateMismatch",
            Self::UnsortedOrDuplicateDelta => "UnsortedOrDuplicateDelta",
            Self::StatsMismatch => "StatsMismatch",
            Self::NoOpPatchDisallowed => "NoOpPatchDisallowed",
            Self::AlreadyAppliedIdempotent => "AlreadyAppliedIdempotent",
            Self::LimitExceeded => "LimitExceeded",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "UnsupportedSchemaVersion" => Ok(Self::UnsupportedSchemaVersion),
            "InvalidWorkspaceId" => Ok(Self::InvalidWorkspaceId),
            "WorkspaceIdMismatch" => Ok(Self::WorkspaceIdMismatch),
            "InvalidLocale" => Ok(Self::InvalidLocale),
            "InvalidQuestId" => Ok(Self::InvalidQuestId),
            "InvalidStageId" => Ok(Self::InvalidStageId),
            "InvalidObjectiveId" => Ok(Self::InvalidObjectiveId),
            "InvalidTransitionId" => Ok(Self::InvalidTransitionId),
            "InvalidFlagId" => Ok(Self::InvalidFlagId),
            "InvalidLocKey" => Ok(Self::InvalidLocKey),
            "InvalidQuestField" => Ok(Self::InvalidQuestField),
            "InvalidRevision" => Ok(Self::InvalidRevision),
            "RevisionDrift" => Ok(Self::RevisionDrift),
            "SnapshotDigestMismatch" => Ok(Self::SnapshotDigestMismatch),
            "BaseDigestDrift" => Ok(Self::BaseDigestDrift),
            "PayloadDigestMismatch" => Ok(Self::PayloadDigestMismatch),
            "PatchDigestMismatch" => Ok(Self::PatchDigestMismatch),
            "TargetDigestMismatch" => Ok(Self::TargetDigestMismatch),
            "EmptyQuestSet" => Ok(Self::EmptyQuestSet),
            "MissingEntryStage" => Ok(Self::MissingEntryStage),
            "DanglingStageTransition" => Ok(Self::DanglingStageTransition),
            "DanglingProtectedStage" => Ok(Self::DanglingProtectedStage),
            "DanglingProtectedQuest" => Ok(Self::DanglingProtectedQuest),
            "DanglingPrerequisiteQuest" => Ok(Self::DanglingPrerequisiteQuest),
            "UnreachableStage" => Ok(Self::UnreachableStage),
            "NonTerminalDeadEnd" => Ok(Self::NonTerminalDeadEnd),
            "NoExitStronglyConnectedCycle" => Ok(Self::NoExitStronglyConnectedCycle),
            "ContradictoryFlagCondition" => Ok(Self::ContradictoryFlagCondition),
            "DuplicateObjectiveId" => Ok(Self::DuplicateObjectiveId),
            "DuplicateTransitionId" => Ok(Self::DuplicateTransitionId),
            "LockedQuestMutationDenied" => Ok(Self::LockedQuestMutationDenied),
            "ProtectedStageMutationDenied" => Ok(Self::ProtectedStageMutationDenied),
            "ProtectedMainlinePolicyMutationDenied" => {
                Ok(Self::ProtectedMainlinePolicyMutationDenied)
            }
            "MissingTargetForRemoval" => Ok(Self::MissingTargetForRemoval),
            "MissingTargetForUpdate" => Ok(Self::MissingTargetForUpdate),
            "DuplicateTargetOnAdd" => Ok(Self::DuplicateTargetOnAdd),
            "BeforeStateMismatch" => Ok(Self::BeforeStateMismatch),
            "UnsortedOrDuplicateDelta" => Ok(Self::UnsortedOrDuplicateDelta),
            "StatsMismatch" => Ok(Self::StatsMismatch),
            "NoOpPatchDisallowed" => Ok(Self::NoOpPatchDisallowed),
            "AlreadyAppliedIdempotent" => Ok(Self::AlreadyAppliedIdempotent),
            "LimitExceeded" => Ok(Self::LimitExceeded),
            other => Err(format!(
                "unknown NarrativeQuestDeltaDiagnosticCode '{other}'"
            )),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidWorkspaceId => 2,
            Self::WorkspaceIdMismatch => 3,
            Self::InvalidLocale => 4,
            Self::InvalidQuestId => 5,
            Self::InvalidStageId => 6,
            Self::InvalidObjectiveId => 7,
            Self::InvalidTransitionId => 8,
            Self::InvalidFlagId => 9,
            Self::InvalidLocKey => 10,
            Self::InvalidQuestField => 11,
            Self::InvalidRevision => 12,
            Self::RevisionDrift => 13,
            Self::SnapshotDigestMismatch => 14,
            Self::BaseDigestDrift => 15,
            Self::PayloadDigestMismatch => 16,
            Self::PatchDigestMismatch => 17,
            Self::TargetDigestMismatch => 18,
            Self::EmptyQuestSet => 19,
            Self::MissingEntryStage => 20,
            Self::DanglingStageTransition => 21,
            Self::DanglingProtectedStage => 22,
            Self::DanglingProtectedQuest => 23,
            Self::DanglingPrerequisiteQuest => 24,
            Self::UnreachableStage => 25,
            Self::NonTerminalDeadEnd => 26,
            Self::NoExitStronglyConnectedCycle => 27,
            Self::ContradictoryFlagCondition => 28,
            Self::DuplicateObjectiveId => 29,
            Self::DuplicateTransitionId => 30,
            Self::LockedQuestMutationDenied => 31,
            Self::ProtectedStageMutationDenied => 32,
            Self::ProtectedMainlinePolicyMutationDenied => 33,
            Self::MissingTargetForRemoval => 34,
            Self::MissingTargetForUpdate => 35,
            Self::DuplicateTargetOnAdd => 36,
            Self::BeforeStateMismatch => 37,
            Self::UnsortedOrDuplicateDelta => 38,
            Self::StatsMismatch => 39,
            Self::NoOpPatchDisallowed => 40,
            Self::AlreadyAppliedIdempotent => 41,
            Self::LimitExceeded => 42,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaDiagnostic {
    pub severity: NarrativeQuestDeltaDiagnosticSeverity,
    pub code: NarrativeQuestDeltaDiagnosticCode,
    pub target_key: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaDiagnosticSummary {
    pub error_count: u32,
    pub warning_count: u32,
    pub info_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaDiagnosticReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub passed: bool,
    pub idempotent_noop: bool,
    pub summary: NarrativeQuestDeltaDiagnosticSummary,
    pub diagnostics: Vec<NarrativeQuestDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaVerificationReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub idempotent_noop: bool,
    pub stats: NarrativeQuestDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaApplyOutcome {
    pub applied_snapshot: NarrativeQuestSetSnapshot,
    pub rollback_plan: NarrativeQuestDeltaRollbackPlan,
    pub verification_report: NarrativeQuestDeltaVerificationReport,
    pub idempotent_noop: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestConflictKind {
    WorkspaceMismatch,
    BaseDigestDivergence,
    DefaultLocaleConflict,
    QuestGraphConflict,
    ProtectedMainlineQuestConflict,
}

impl NarrativeQuestConflictKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceMismatch => "WorkspaceMismatch",
            Self::BaseDigestDivergence => "BaseDigestDivergence",
            Self::DefaultLocaleConflict => "DefaultLocaleConflict",
            Self::QuestGraphConflict => "QuestGraphConflict",
            Self::ProtectedMainlineQuestConflict => "ProtectedMainlineQuestConflict",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "WorkspaceMismatch" => Ok(Self::WorkspaceMismatch),
            "BaseDigestDivergence" => Ok(Self::BaseDigestDivergence),
            "DefaultLocaleConflict" => Ok(Self::DefaultLocaleConflict),
            "QuestGraphConflict" => Ok(Self::QuestGraphConflict),
            "ProtectedMainlineQuestConflict" => Ok(Self::ProtectedMainlineQuestConflict),
            other => Err(format!("unknown NarrativeQuestConflictKind '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::WorkspaceMismatch => 1,
            Self::BaseDigestDivergence => 2,
            Self::DefaultLocaleConflict => 3,
            Self::QuestGraphConflict => 4,
            Self::ProtectedMainlineQuestConflict => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestConflictItem {
    pub kind: NarrativeQuestConflictKind,
    pub target_key: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestConflictReport {
    pub schema_version: u32,
    pub workspace_id: String,
    #[serde(with = "hex32_serde")]
    pub left_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub right_patch_digest_blake3: [u8; 32],
    pub is_conflict_free: bool,
    pub conflicts: Vec<NarrativeQuestConflictItem>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeQuestDeltaError {
    UnsupportedSchemaVersion {
        kind: &'static str,
        expected: u32,
        found: u32,
    },
    InvalidWorkspaceId {
        workspace_id: String,
        detail: String,
    },
    WorkspaceIdMismatch {
        base: String,
        target: String,
    },
    InvalidLocale {
        locale: String,
        detail: String,
    },
    InvalidQuestId {
        quest_id: String,
        detail: String,
    },
    InvalidStageId {
        stage_id: String,
        detail: String,
    },
    InvalidObjectiveId {
        objective_id: String,
        detail: String,
    },
    InvalidTransitionId {
        transition_id: String,
        detail: String,
    },
    InvalidFlagId {
        flag_id: String,
        detail: String,
    },
    InvalidLocKey {
        loc_key: String,
        detail: String,
    },
    InvalidQuestField {
        field: &'static str,
        detail: String,
    },
    InvalidRevision {
        revision: u64,
        detail: String,
    },
    EmptyQuestSet,
    MissingEntryStage {
        quest_id: String,
        entry_stage_id: String,
    },
    DanglingStageTransition {
        quest_id: String,
        from_stage_id: String,
        target_stage_id: String,
    },
    DanglingProtectedStage {
        quest_id: String,
        stage_id: String,
    },
    DanglingProtectedQuest {
        quest_id: String,
    },
    DanglingPrerequisiteQuest {
        quest_id: String,
        prerequisite_quest_id: String,
    },
    UnreachableStage {
        quest_id: String,
        stage_id: String,
    },
    NonTerminalDeadEnd {
        quest_id: String,
        stage_id: String,
    },
    NoExitStronglyConnectedCycle {
        quest_id: String,
        stage_id: String,
        detail: String,
    },
    ContradictoryFlagCondition {
        subject: String,
        flag_id: String,
        detail: String,
    },
    DuplicateObjectiveId {
        stage_id: String,
        objective_id: String,
    },
    DuplicateTransitionId {
        stage_id: String,
        transition_id: String,
    },
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max_allowed: usize,
    },
    DigestMismatch {
        kind: &'static str,
        expected: String,
        actual: String,
    },
    PreflightFailed {
        report: Box<NarrativeQuestDeltaDiagnosticReport>,
    },
    PayloadTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },
    Serialize {
        detail: String,
    },
    Deserialize {
        detail: String,
    },
}

impl fmt::Display for NarrativeQuestDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion {
                kind,
                expected,
                found,
            } => write!(
                f,
                "unsupported {kind} schema_version: expected {expected}, found {found}"
            ),
            Self::InvalidWorkspaceId {
                workspace_id,
                detail,
            } => write!(f, "invalid workspace_id '{workspace_id}': {detail}"),
            Self::WorkspaceIdMismatch { base, target } => {
                write!(f, "workspace_id mismatch: base='{base}', target='{target}'")
            }
            Self::InvalidLocale { locale, detail } => {
                write!(f, "invalid locale '{locale}': {detail}")
            }
            Self::InvalidQuestId { quest_id, detail } => {
                write!(f, "invalid quest_id '{quest_id}': {detail}")
            }
            Self::InvalidStageId { stage_id, detail } => {
                write!(f, "invalid stage_id '{stage_id}': {detail}")
            }
            Self::InvalidObjectiveId {
                objective_id,
                detail,
            } => write!(f, "invalid objective_id '{objective_id}': {detail}"),
            Self::InvalidTransitionId {
                transition_id,
                detail,
            } => write!(f, "invalid transition_id '{transition_id}': {detail}"),
            Self::InvalidFlagId { flag_id, detail } => {
                write!(f, "invalid flag_id '{flag_id}': {detail}")
            }
            Self::InvalidLocKey { loc_key, detail } => {
                write!(f, "invalid localization key '{loc_key}': {detail}")
            }
            Self::InvalidQuestField { field, detail } => {
                write!(f, "invalid field '{field}': {detail}")
            }
            Self::InvalidRevision { revision, detail } => {
                write!(f, "invalid revision {revision}: {detail}")
            }
            Self::EmptyQuestSet => {
                write!(f, "narrative quest set must contain at least one quest")
            }
            Self::MissingEntryStage {
                quest_id,
                entry_stage_id,
            } => write!(
                f,
                "quest '{quest_id}' missing entry stage '{entry_stage_id}'"
            ),
            Self::DanglingStageTransition {
                quest_id,
                from_stage_id,
                target_stage_id,
            } => write!(
                f,
                "dangling target stage '{target_stage_id}' referenced from '{from_stage_id}' in quest '{quest_id}'"
            ),
            Self::DanglingProtectedStage { quest_id, stage_id } => write!(
                f,
                "dangling protected stage '{stage_id}' in quest '{quest_id}'"
            ),
            Self::DanglingProtectedQuest { quest_id } => write!(
                f,
                "dangling protected_mainline_quest_ids reference to missing quest '{quest_id}'"
            ),
            Self::DanglingPrerequisiteQuest {
                quest_id,
                prerequisite_quest_id,
            } => write!(
                f,
                "quest '{quest_id}' references missing prerequisite quest '{prerequisite_quest_id}'"
            ),
            Self::UnreachableStage { quest_id, stage_id } => {
                write!(f, "unreachable stage '{stage_id}' in quest '{quest_id}'")
            }
            Self::NonTerminalDeadEnd { quest_id, stage_id } => write!(
                f,
                "non-terminal dead-end stage '{stage_id}' in quest '{quest_id}'"
            ),
            Self::NoExitStronglyConnectedCycle {
                quest_id,
                stage_id,
                detail,
            } => write!(
                f,
                "no-exit cycle at stage '{stage_id}' in quest '{quest_id}': {detail}"
            ),
            Self::ContradictoryFlagCondition {
                subject,
                flag_id,
                detail,
            } => write!(f, "contradictory flag '{flag_id}' on '{subject}': {detail}"),
            Self::DuplicateObjectiveId {
                stage_id,
                objective_id,
            } => write!(
                f,
                "duplicate objective_id '{objective_id}' inside stage '{stage_id}'"
            ),
            Self::DuplicateTransitionId {
                stage_id,
                transition_id,
            } => write!(
                f,
                "duplicate transition_id '{transition_id}' inside stage '{stage_id}'"
            ),
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(
                f,
                "limit exceeded for '{field}': actual {actual}, max allowed {max_allowed}"
            ),
            Self::DigestMismatch {
                kind,
                expected,
                actual,
            } => write!(
                f,
                "{kind} digest mismatch: expected {expected}, actual {actual}"
            ),
            Self::PreflightFailed { report } => write!(
                f,
                "narrative quest delta preflight failed with {} error(s) for workspace '{}'",
                report.summary.error_count, report.workspace_id
            ),
            Self::PayloadTooLarge {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "serialized payload too large: {actual_bytes} bytes exceeds limit {max_bytes}"
            ),
            Self::Serialize { detail } => write!(f, "serialization error: {detail}"),
            Self::Deserialize { detail } => write!(f, "deserialization error: {detail}"),
        }
    }
}

impl std::error::Error for NarrativeQuestDeltaError {}

impl From<NarrativeQuestDeltaError> for AssetError {
    fn from(value: NarrativeQuestDeltaError) -> Self {
        AssetError::Serialize {
            message: value.to_string(),
        }
    }
}

pub fn validate_narrative_quest_workspace_id(
    workspace_id: &str,
) -> Result<(), NarrativeQuestDeltaError> {
    if workspace_id.is_empty() || workspace_id.len() > MAX_NARRATIVE_QUEST_WORKSPACE_ID_LEN {
        return Err(NarrativeQuestDeltaError::InvalidWorkspaceId {
            workspace_id: workspace_id.to_owned(),
            detail: format!("length must be in 1..={MAX_NARRATIVE_QUEST_WORKSPACE_ID_LEN}"),
        });
    }
    if workspace_id.starts_with('.') || workspace_id.ends_with('.') || workspace_id.contains("..") {
        return Err(NarrativeQuestDeltaError::InvalidWorkspaceId {
            workspace_id: workspace_id.to_owned(),
            detail: "must not start/end with '.' or contain '..'".to_owned(),
        });
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(NarrativeQuestDeltaError::InvalidWorkspaceId {
            workspace_id: workspace_id.to_owned(),
            detail:
                "contains disallowed characters (allowed: ASCII alphanumeric, '.', '_', '-', ':')"
                    .to_owned(),
        });
    }
    Ok(())
}

fn validate_lower_dotted_id(raw: &str, max_len: usize) -> Result<(), String> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(format!("length must be in 1..={max_len}"));
    }
    if raw.contains("..") || raw.contains('/') || raw.contains('\\') || raw.contains('\0') {
        return Err("must not contain path traversal or separator characters".to_owned());
    }
    if raw.starts_with('.') || raw.ends_with('.') {
        return Err("must not start or end with '.'".to_owned());
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err("must start with a lowercase ASCII alphanumeric character".to_owned());
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.'))
    {
        return Err("allowed characters are lowercase ASCII [a-z0-9._-]".to_owned());
    }
    Ok(())
}

pub fn validate_narrative_quest_id(quest_id: &str) -> Result<(), NarrativeQuestDeltaError> {
    validate_lower_dotted_id(quest_id, MAX_NARRATIVE_QUEST_ID_LEN).map_err(|detail| {
        NarrativeQuestDeltaError::InvalidQuestId {
            quest_id: quest_id.to_owned(),
            detail,
        }
    })
}

pub fn validate_narrative_quest_stage_id(stage_id: &str) -> Result<(), NarrativeQuestDeltaError> {
    validate_lower_dotted_id(stage_id, MAX_NARRATIVE_QUEST_STAGE_ID_LEN).map_err(|detail| {
        NarrativeQuestDeltaError::InvalidStageId {
            stage_id: stage_id.to_owned(),
            detail,
        }
    })
}

pub fn validate_narrative_quest_objective_id(
    objective_id: &str,
) -> Result<(), NarrativeQuestDeltaError> {
    validate_lower_dotted_id(objective_id, MAX_NARRATIVE_QUEST_OBJECTIVE_ID_LEN).map_err(|detail| {
        NarrativeQuestDeltaError::InvalidObjectiveId {
            objective_id: objective_id.to_owned(),
            detail,
        }
    })
}

pub fn validate_narrative_quest_transition_id(
    transition_id: &str,
) -> Result<(), NarrativeQuestDeltaError> {
    validate_lower_dotted_id(transition_id, MAX_NARRATIVE_QUEST_TRANSITION_ID_LEN).map_err(
        |detail| NarrativeQuestDeltaError::InvalidTransitionId {
            transition_id: transition_id.to_owned(),
            detail,
        },
    )
}

pub fn validate_narrative_quest_flag_id(flag_id: &str) -> Result<(), NarrativeQuestDeltaError> {
    validate_lower_dotted_id(flag_id, MAX_NARRATIVE_QUEST_FLAG_ID_LEN).map_err(|detail| {
        NarrativeQuestDeltaError::InvalidFlagId {
            flag_id: flag_id.to_owned(),
            detail,
        }
    })
}

pub fn validate_narrative_quest_loc_key(loc_key: &str) -> Result<(), NarrativeQuestDeltaError> {
    let trimmed = loc_key.trim();
    validate_i18n_key(trimmed).map_err(|err| NarrativeQuestDeltaError::InvalidLocKey {
        loc_key: loc_key.to_owned(),
        detail: err.to_string(),
    })?;
    if trimmed != loc_key {
        return Err(NarrativeQuestDeltaError::InvalidLocKey {
            loc_key: loc_key.to_owned(),
            detail: format!("expected trimmed canonical loc_key '{trimmed}'"),
        });
    }
    Ok(())
}

fn validate_canonical_locale(raw: &str) -> Result<(), NarrativeQuestDeltaError> {
    let normalized =
        normalize_locale_tag(raw).map_err(|err| NarrativeQuestDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            detail: err.to_string(),
        })?;
    if normalized != raw {
        return Err(NarrativeQuestDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            detail: format!("expected canonical locale '{normalized}'"),
        });
    }
    Ok(())
}

fn validate_flag_pair(
    subject: &str,
    required: &BTreeSet<String>,
    forbidden: &BTreeSet<String>,
) -> Result<(), NarrativeQuestDeltaError> {
    for (field, set) in [("required_flags", required), ("forbidden_flags", forbidden)] {
        if set.len() > MAX_NARRATIVE_QUEST_FLAGS_PER_ELEMENT {
            return Err(NarrativeQuestDeltaError::LimitExceeded {
                field,
                actual: set.len(),
                max_allowed: MAX_NARRATIVE_QUEST_FLAGS_PER_ELEMENT,
            });
        }
        for flag in set {
            validate_narrative_quest_flag_id(flag)?;
        }
    }
    for flag in required {
        if forbidden.contains(flag) {
            return Err(NarrativeQuestDeltaError::ContradictoryFlagCondition {
                subject: subject.to_owned(),
                flag_id: flag.clone(),
                detail: "flag appears in both required_flags and forbidden_flags".to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_flag_sets(
    subject: &str,
    required: &BTreeSet<String>,
    forbidden: &BTreeSet<String>,
    set_flags: &BTreeSet<String>,
    clear_flags: &BTreeSet<String>,
) -> Result<(), NarrativeQuestDeltaError> {
    validate_flag_pair(subject, required, forbidden)?;
    for (field, set) in [("set_flags", set_flags), ("clear_flags", clear_flags)] {
        if set.len() > MAX_NARRATIVE_QUEST_FLAGS_PER_ELEMENT {
            return Err(NarrativeQuestDeltaError::LimitExceeded {
                field,
                actual: set.len(),
                max_allowed: MAX_NARRATIVE_QUEST_FLAGS_PER_ELEMENT,
            });
        }
        for flag in set {
            validate_narrative_quest_flag_id(flag)?;
        }
    }
    for flag in set_flags {
        if clear_flags.contains(flag) {
            return Err(NarrativeQuestDeltaError::ContradictoryFlagCondition {
                subject: subject.to_owned(),
                flag_id: flag.clone(),
                detail: "flag appears in both set_flags and clear_flags".to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_tags(
    field: &'static str,
    tags: &BTreeSet<String>,
    max_allowed: usize,
) -> Result<(), NarrativeQuestDeltaError> {
    if tags.len() > max_allowed {
        return Err(NarrativeQuestDeltaError::LimitExceeded {
            field,
            actual: tags.len(),
            max_allowed,
        });
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_NARRATIVE_QUEST_TAG_LEN
            || tag.trim() != tag
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(NarrativeQuestDeltaError::InvalidQuestField {
                field,
                detail: format!("invalid tag '{tag}'"),
            });
        }
    }
    Ok(())
}

fn validate_metadata(
    field: &'static str,
    metadata: &BTreeMap<String, String>,
) -> Result<(), NarrativeQuestDeltaError> {
    if metadata.len() > MAX_NARRATIVE_QUEST_METADATA_ENTRIES {
        return Err(NarrativeQuestDeltaError::LimitExceeded {
            field,
            actual: metadata.len(),
            max_allowed: MAX_NARRATIVE_QUEST_METADATA_ENTRIES,
        });
    }
    for (k, v) in metadata {
        if k.is_empty()
            || k.len() > MAX_NARRATIVE_QUEST_METADATA_KEY_LEN
            || k.trim() != k
            || k.chars().any(char::is_control)
        {
            return Err(NarrativeQuestDeltaError::InvalidQuestField {
                field,
                detail: format!("invalid metadata key '{k}'"),
            });
        }
        if v.len() > MAX_NARRATIVE_QUEST_METADATA_VALUE_LEN
            || v.trim() != v
            || v.chars().any(char::is_control)
        {
            return Err(NarrativeQuestDeltaError::InvalidQuestField {
                field,
                detail: format!("invalid metadata value for key '{k}'"),
            });
        }
    }
    Ok(())
}

fn push_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

fn push_bool(out: &mut Vec<u8>, v: bool) {
    out.push(u8::from(v));
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_u32(out, u32::try_from(s.len()).unwrap_or(u32::MAX));
    out.extend_from_slice(s.as_bytes());
}

fn push_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            push_u8(out, 1);
            push_str(out, v);
        }
        None => push_u8(out, 0),
    }
}

fn push_str_set(out: &mut Vec<u8>, set: &BTreeSet<String>) {
    push_u32(out, u32::try_from(set.len()).unwrap_or(u32::MAX));
    for item in set {
        push_str(out, item);
    }
}

fn push_str_map(out: &mut Vec<u8>, map: &BTreeMap<String, String>) {
    push_u32(out, u32::try_from(map.len()).unwrap_or(u32::MAX));
    for (k, v) in map {
        push_str(out, k);
        push_str(out, v);
    }
}

fn encode_objective(out: &mut Vec<u8>, obj: &QuestObjective) {
    push_str(out, &obj.objective_id);
    push_str(out, &obj.label_loc_key);
    push_u32(out, obj.required_count);
    push_bool(out, obj.optional);
    push_str_set(out, &obj.required_flags);
    push_str_set(out, &obj.forbidden_flags);
}

fn encode_transition(out: &mut Vec<u8>, trans: &QuestTransition) {
    push_str(out, &trans.transition_id);
    push_str(out, &trans.target_stage_id);
    push_u32(out, trans.priority);
    push_str_set(out, &trans.required_flags);
    push_str_set(out, &trans.forbidden_flags);
    push_str_set(out, &trans.set_flags);
    push_str_set(out, &trans.clear_flags);
    push_str_set(out, &trans.reward_tags);
}

fn encode_stage(out: &mut Vec<u8>, stage: &QuestStage) {
    push_str(out, &stage.stage_id);
    push_u8(out, stage.kind.tag_byte());
    push_str(out, &stage.title_loc_key);
    push_str(out, &stage.journal_loc_key);
    push_u32(
        out,
        u32::try_from(stage.objectives.len()).unwrap_or(u32::MAX),
    );
    for obj in &stage.objectives {
        encode_objective(out, obj);
    }
    push_u32(
        out,
        u32::try_from(stage.transitions.len()).unwrap_or(u32::MAX),
    );
    for trans in &stage.transitions {
        encode_transition(out, trans);
    }
    push_str_set(out, &stage.required_flags);
    push_str_set(out, &stage.forbidden_flags);
    push_str_set(out, &stage.set_flags);
    push_str_set(out, &stage.clear_flags);
    push_str_set(out, &stage.reward_tags);
    push_bool(out, stage.protected_milestone);
    push_str_set(out, &stage.tags);
    push_str_map(out, &stage.metadata);
}

fn encode_quest_record(out: &mut Vec<u8>, record: &QuestGraphRecord) {
    push_str(out, &record.quest_id);
    push_str(out, &record.title_loc_key);
    push_str(out, &record.summary_loc_key);
    push_u8(out, record.protection.tag_byte());
    push_str(out, &record.entry_stage_id);
    push_str_set(out, &record.protected_stage_ids);
    push_str_set(out, &record.prerequisite_quest_ids);
    push_str_set(out, &record.reward_tags);
    push_str_set(out, &record.tags);
    push_str_map(out, &record.metadata);
    push_u32(out, u32::try_from(record.stages.len()).unwrap_or(u32::MAX));
    for (id, stage) in &record.stages {
        push_str(out, id);
        encode_stage(out, stage);
    }
}

fn encode_stats(out: &mut Vec<u8>, stats: &NarrativeQuestDeltaStats) {
    push_bool(out, stats.default_locale_changed);
    push_u32(out, stats.added_quests);
    push_u32(out, stats.updated_quests);
    push_u32(out, stats.removed_quests);
    push_u32(out, stats.protected_quests_added);
    push_u32(out, stats.protected_quests_removed);
    push_u32(out, stats.total_operations);
}

fn encode_opt_scalar_delta(out: &mut Vec<u8>, delta: Option<&NarrativeQuestScalarDelta>) {
    match delta {
        Some(d) => {
            push_u8(out, 1);
            push_str(out, &d.before);
            push_str(out, &d.after);
        }
        None => push_u8(out, 0),
    }
}

fn blake3_domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn canonical_ron_config() -> PrettyConfig {
    PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n".to_owned())
}

fn serialize_canonical_ron_into<T: Serialize>(
    value: &T,
    out: &mut String,
) -> Result<(), NarrativeQuestDeltaError> {
    out.clear();
    let rendered = ron::ser::to_string_pretty(value, canonical_ron_config()).map_err(|err| {
        NarrativeQuestDeltaError::Serialize {
            detail: err.to_string(),
        }
    })?;
    out.reserve(rendered.len() + 1);
    for ch in rendered.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

fn check_payload_size(raw: &str) -> Result<(), NarrativeQuestDeltaError> {
    if raw.len() > MAX_NARRATIVE_QUEST_DELTA_BYTES {
        return Err(NarrativeQuestDeltaError::PayloadTooLarge {
            max_bytes: MAX_NARRATIVE_QUEST_DELTA_BYTES,
            actual_bytes: raw.len(),
        });
    }
    Ok(())
}

impl NarrativeQuestSetSnapshot {
    #[must_use]
    pub fn builder(
        workspace_id: impl Into<String>,
        revision: u64,
    ) -> NarrativeQuestSetSnapshotBuilder {
        NarrativeQuestSetSnapshotBuilder::new(workspace_id, revision)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.revision);
        push_str(out, &self.default_locale);
        push_u32(out, u32::try_from(self.quests.len()).unwrap_or(u32::MAX));
        for (id, record) in &self.quests {
            push_str(out, id);
            encode_quest_record(out, record);
        }
        push_str_set(out, &self.protected_mainline_quest_ids);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(NARRATIVE_QUEST_SET_SNAPSHOT_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.snapshot_digest_blake3
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        encode_hex32(&self.snapshot_digest_blake3)
    }

    fn validate_fields(&self) -> Result<(), NarrativeQuestDeltaError> {
        if self.schema_version != NARRATIVE_QUEST_DELTA_SCHEMA_VERSION {
            return Err(NarrativeQuestDeltaError::UnsupportedSchemaVersion {
                kind: "NarrativeQuestSetSnapshot",
                expected: NARRATIVE_QUEST_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_narrative_quest_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(NarrativeQuestDeltaError::InvalidRevision {
                revision: self.revision,
                detail: "snapshot revision must be >= 1".to_owned(),
            });
        }
        validate_canonical_locale(&self.default_locale)?;
        if self.quests.is_empty() {
            return Err(NarrativeQuestDeltaError::EmptyQuestSet);
        }
        if self.quests.len() > MAX_NARRATIVE_QUESTS_PER_SET {
            return Err(NarrativeQuestDeltaError::LimitExceeded {
                field: "quests",
                actual: self.quests.len(),
                max_allowed: MAX_NARRATIVE_QUESTS_PER_SET,
            });
        }
        for (key, record) in &self.quests {
            validate_narrative_quest_id(key)?;
            if key != &record.quest_id {
                return Err(NarrativeQuestDeltaError::InvalidQuestField {
                    field: "quests",
                    detail: format!(
                        "map key '{key}' does not match record.quest_id '{}'",
                        record.quest_id
                    ),
                });
            }
            record.validate()?;
            for prereq in &record.prerequisite_quest_ids {
                if !self.quests.contains_key(prereq) {
                    return Err(NarrativeQuestDeltaError::DanglingPrerequisiteQuest {
                        quest_id: record.quest_id.clone(),
                        prerequisite_quest_id: prereq.clone(),
                    });
                }
            }
        }
        for protected_id in &self.protected_mainline_quest_ids {
            validate_narrative_quest_id(protected_id)?;
            if !self.quests.contains_key(protected_id) {
                return Err(NarrativeQuestDeltaError::DanglingProtectedQuest {
                    quest_id: protected_id.clone(),
                });
            }
        }
        Ok(())
    }

    pub fn validate_integrity(&self) -> Result<(), NarrativeQuestDeltaError> {
        self.validate_fields()?;
        let mut scratch = Vec::with_capacity(512);
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.snapshot_digest_blake3 {
            return Err(NarrativeQuestDeltaError::DigestMismatch {
                kind: "NarrativeQuestSetSnapshot",
                expected: encode_hex32(&self.snapshot_digest_blake3),
                actual: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), NarrativeQuestDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeQuestDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| NarrativeQuestDeltaError::Deserialize {
                detail: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_snapshot(self);
        out.push('\n');
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_snapshot()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| NarrativeQuestDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl NarrativeQuestDeltaPatch {
    pub fn encode_payload_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        encode_opt_scalar_delta(out, self.default_locale_delta.as_ref());
        push_u32(
            out,
            u32::try_from(self.quest_deltas.len()).unwrap_or(u32::MAX),
        );
        for delta in &self.quest_deltas {
            push_str(out, &delta.quest_id);
            match &delta.op {
                NarrativeQuestGraphDeltaOp::Add { after } => {
                    push_u8(out, 1);
                    encode_quest_record(out, after);
                }
                NarrativeQuestGraphDeltaOp::Update { before, after } => {
                    push_u8(out, 2);
                    encode_quest_record(out, before);
                    encode_quest_record(out, after);
                }
                NarrativeQuestGraphDeltaOp::Remove { before } => {
                    push_u8(out, 3);
                    encode_quest_record(out, before);
                }
            }
        }
        push_u32(
            out,
            u32::try_from(self.protected_mainline_quest_deltas.len()).unwrap_or(u32::MAX),
        );
        for delta in &self.protected_mainline_quest_deltas {
            push_str(out, &delta.quest_id);
            push_u8(out, delta.op.tag_byte());
        }
    }

    pub fn compute_payload_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_payload_canonical_bytes_into(scratch);
        blake3_domain_digest(NARRATIVE_QUEST_DELTA_PAYLOAD_DIGEST_DOMAIN, scratch)
    }

    pub fn encode_envelope_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.base_revision);
        push_u64(out, self.target_revision);
        out.extend_from_slice(&self.base_digest_blake3);
        out.extend_from_slice(&self.target_digest_blake3);
        encode_stats(out, &self.stats);
        out.extend_from_slice(&self.payload_digest_blake3);
    }

    pub fn compute_patch_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_envelope_canonical_bytes_into(scratch);
        blake3_domain_digest(NARRATIVE_QUEST_DELTA_PATCH_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        let payload_ok =
            self.compute_payload_digest_blake3_into(&mut scratch) == self.payload_digest_blake3;
        let envelope_ok =
            self.compute_patch_digest_blake3_into(&mut scratch) == self.patch_digest_blake3;
        payload_ok && envelope_ok
    }

    #[must_use]
    pub fn payload_digest_hex(&self) -> String {
        encode_hex32(&self.payload_digest_blake3)
    }

    #[must_use]
    pub fn patch_digest_hex(&self) -> String {
        encode_hex32(&self.patch_digest_blake3)
    }

    #[must_use]
    pub fn recompute_stats(&self) -> NarrativeQuestDeltaStats {
        let default_locale_changed = self.default_locale_delta.is_some();
        let mut added_quests = 0u32;
        let mut updated_quests = 0u32;
        let mut removed_quests = 0u32;
        for delta in &self.quest_deltas {
            match delta.op {
                NarrativeQuestGraphDeltaOp::Add { .. } => added_quests += 1,
                NarrativeQuestGraphDeltaOp::Update { .. } => updated_quests += 1,
                NarrativeQuestGraphDeltaOp::Remove { .. } => removed_quests += 1,
            }
        }
        let mut protected_quests_added = 0u32;
        let mut protected_quests_removed = 0u32;
        for delta in &self.protected_mainline_quest_deltas {
            match delta.op {
                NarrativeQuestProtectedDeltaOp::Add => protected_quests_added += 1,
                NarrativeQuestProtectedDeltaOp::Remove => protected_quests_removed += 1,
            }
        }
        let total_operations = u32::from(default_locale_changed)
            + added_quests
            + updated_quests
            + removed_quests
            + protected_quests_added
            + protected_quests_removed;
        NarrativeQuestDeltaStats {
            default_locale_changed,
            added_quests,
            updated_quests,
            removed_quests,
            protected_quests_added,
            protected_quests_removed,
            total_operations,
        }
    }

    pub fn validate_integrity(&self) -> Result<(), NarrativeQuestDeltaError> {
        if self.schema_version != NARRATIVE_QUEST_DELTA_SCHEMA_VERSION {
            return Err(NarrativeQuestDeltaError::UnsupportedSchemaVersion {
                kind: "NarrativeQuestDeltaPatch",
                expected: NARRATIVE_QUEST_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_narrative_quest_workspace_id(&self.workspace_id)?;
        let mut scratch = Vec::with_capacity(512);
        let actual_payload = self.compute_payload_digest_blake3_into(&mut scratch);
        if actual_payload != self.payload_digest_blake3 {
            return Err(NarrativeQuestDeltaError::DigestMismatch {
                kind: "NarrativeQuestDeltaPatch.payload",
                expected: encode_hex32(&self.payload_digest_blake3),
                actual: encode_hex32(&actual_payload),
            });
        }
        let actual_patch = self.compute_patch_digest_blake3_into(&mut scratch);
        if actual_patch != self.patch_digest_blake3 {
            return Err(NarrativeQuestDeltaError::DigestMismatch {
                kind: "NarrativeQuestDeltaPatch.envelope",
                expected: encode_hex32(&self.patch_digest_blake3),
                actual: encode_hex32(&actual_patch),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), NarrativeQuestDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeQuestDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| NarrativeQuestDeltaError::Deserialize {
                detail: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_patch(self);
        out.push('\n');
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_patch()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| NarrativeQuestDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl NarrativeQuestDeltaRollbackPlan {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.from_revision);
        push_u64(out, self.to_revision);
        out.extend_from_slice(&self.expected_current_digest_blake3);
        out.extend_from_slice(&self.restored_digest_blake3);
        out.extend_from_slice(&self.inverse_patch.payload_digest_blake3);
        out.extend_from_slice(&self.inverse_patch.patch_digest_blake3);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(NARRATIVE_QUEST_DELTA_ROLLBACK_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.inverse_patch.verify_self_digest()
            && self.compute_digest_blake3_into(&mut scratch) == self.rollback_digest_blake3
    }

    #[must_use]
    pub fn rollback_digest_hex(&self) -> String {
        encode_hex32(&self.rollback_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), NarrativeQuestDeltaError> {
        if self.schema_version != NARRATIVE_QUEST_DELTA_SCHEMA_VERSION {
            return Err(NarrativeQuestDeltaError::UnsupportedSchemaVersion {
                kind: "NarrativeQuestDeltaRollbackPlan",
                expected: NARRATIVE_QUEST_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_narrative_quest_workspace_id(&self.workspace_id)?;
        self.inverse_patch.validate_integrity()?;
        let mut scratch = Vec::with_capacity(256);
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.rollback_digest_blake3 {
            return Err(NarrativeQuestDeltaError::DigestMismatch {
                kind: "NarrativeQuestDeltaRollbackPlan",
                expected: encode_hex32(&self.rollback_digest_blake3),
                actual: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), NarrativeQuestDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeQuestDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| NarrativeQuestDeltaError::Deserialize {
                detail: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_rollback_plan(self);
        out.push('\n');
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_rollback_plan()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| NarrativeQuestDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl NarrativeQuestDeltaVerificationReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.base_revision);
        push_u64(out, self.target_revision);
        out.extend_from_slice(&self.base_digest_blake3);
        out.extend_from_slice(&self.target_digest_blake3);
        out.extend_from_slice(&self.payload_digest_blake3);
        out.extend_from_slice(&self.patch_digest_blake3);
        push_bool(out, self.idempotent_noop);
        encode_stats(out, &self.stats);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(NARRATIVE_QUEST_DELTA_VERIFICATION_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        encode_hex32(&self.report_digest_blake3)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), NarrativeQuestDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeQuestDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| NarrativeQuestDeltaError::Deserialize {
                detail: err.to_string(),
            })?;
        if !parsed.verify_self_digest() {
            return Err(NarrativeQuestDeltaError::DigestMismatch {
                kind: "NarrativeQuestDeltaVerificationReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_verification_report(self);
        out.push('\n');
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_verification_report()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| NarrativeQuestDeltaError::Deserialize { detail })?;
        if !parsed.verify_self_digest() {
            return Err(NarrativeQuestDeltaError::DigestMismatch {
                kind: "NarrativeQuestDeltaVerificationReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }
}

impl NarrativeQuestDeltaDiagnosticReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.base_revision);
        push_u64(out, self.target_revision);
        out.extend_from_slice(&self.base_digest_blake3);
        out.extend_from_slice(&self.patch_digest_blake3);
        push_bool(out, self.passed);
        push_bool(out, self.idempotent_noop);
        push_u32(out, self.summary.error_count);
        push_u32(out, self.summary.warning_count);
        push_u32(out, self.summary.info_count);
        push_u32(
            out,
            u32::try_from(self.diagnostics.len()).unwrap_or(u32::MAX),
        );
        for d in &self.diagnostics {
            push_u8(out, d.severity.tag_byte());
            push_u8(out, d.code.tag_byte());
            push_opt_str(out, d.target_key.as_deref());
            push_str(out, &d.message);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(NARRATIVE_QUEST_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        encode_hex32(&self.report_digest_blake3)
    }

    #[must_use]
    pub fn has_code(&self, code: NarrativeQuestDeltaDiagnosticCode) -> bool {
        self.diagnostics.iter().any(|d| d.code == code)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), NarrativeQuestDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeQuestDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| NarrativeQuestDeltaError::Deserialize {
                detail: err.to_string(),
            })?;
        if !parsed.verify_self_digest() {
            return Err(NarrativeQuestDeltaError::DigestMismatch {
                kind: "NarrativeQuestDeltaDiagnosticReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_diagnostic_report(self);
        out.push('\n');
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_diagnostic_report()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| NarrativeQuestDeltaError::Deserialize { detail })?;
        if !parsed.verify_self_digest() {
            return Err(NarrativeQuestDeltaError::DigestMismatch {
                kind: "NarrativeQuestDeltaDiagnosticReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }
}

impl NarrativeQuestConflictReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        out.extend_from_slice(&self.left_patch_digest_blake3);
        out.extend_from_slice(&self.right_patch_digest_blake3);
        push_bool(out, self.is_conflict_free);
        push_u32(out, u32::try_from(self.conflicts.len()).unwrap_or(u32::MAX));
        for item in &self.conflicts {
            push_u8(out, item.kind.tag_byte());
            push_opt_str(out, item.target_key.as_deref());
            push_str(out, &item.detail);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(NARRATIVE_QUEST_CONFLICT_REPORT_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        encode_hex32(&self.report_digest_blake3)
    }

    #[must_use]
    pub fn has_conflict_kind(&self, kind: NarrativeQuestConflictKind) -> bool {
        self.conflicts.iter().any(|c| c.kind == kind)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), NarrativeQuestDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeQuestDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| NarrativeQuestDeltaError::Deserialize {
                detail: err.to_string(),
            })?;
        if !parsed.verify_self_digest() {
            return Err(NarrativeQuestDeltaError::DigestMismatch {
                kind: "NarrativeQuestConflictReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        out.clear();
        let mut w = JsonWriter::new(out);
        w.write_conflict_report(self);
        out.push('\n');
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeQuestDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_conflict_report()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| NarrativeQuestDeltaError::Deserialize { detail })?;
        if !parsed.verify_self_digest() {
            return Err(NarrativeQuestDeltaError::DigestMismatch {
                kind: "NarrativeQuestConflictReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }
}

pub fn plan_narrative_quest_delta(
    base: &NarrativeQuestSetSnapshot,
    target: &NarrativeQuestSetSnapshot,
) -> Result<NarrativeQuestDeltaPatch, NarrativeQuestDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.workspace_id != target.workspace_id {
        return Err(NarrativeQuestDeltaError::WorkspaceIdMismatch {
            base: base.workspace_id.clone(),
            target: target.workspace_id.clone(),
        });
    }
    Ok(build_patch_unchecked(base, target))
}

pub fn plan_narrative_quest_delta_with_rollback(
    base: &NarrativeQuestSetSnapshot,
    target: &NarrativeQuestSetSnapshot,
) -> Result<(NarrativeQuestDeltaPatch, NarrativeQuestDeltaRollbackPlan), NarrativeQuestDeltaError> {
    let forward = plan_narrative_quest_delta(base, target)?;
    let rollback = build_rollback_plan_unchecked(base, target);
    Ok((forward, rollback))
}

pub fn build_narrative_quest_rollback_plan(
    base: &NarrativeQuestSetSnapshot,
    target: &NarrativeQuestSetSnapshot,
) -> Result<NarrativeQuestDeltaRollbackPlan, NarrativeQuestDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.workspace_id != target.workspace_id {
        return Err(NarrativeQuestDeltaError::WorkspaceIdMismatch {
            base: base.workspace_id.clone(),
            target: target.workspace_id.clone(),
        });
    }
    Ok(build_rollback_plan_unchecked(base, target))
}

fn build_patch_unchecked(
    base: &NarrativeQuestSetSnapshot,
    target: &NarrativeQuestSetSnapshot,
) -> NarrativeQuestDeltaPatch {
    let default_locale_delta = if base.default_locale != target.default_locale {
        Some(NarrativeQuestScalarDelta {
            before: base.default_locale.clone(),
            after: target.default_locale.clone(),
        })
    } else {
        None
    };

    let mut all_quest_ids: BTreeSet<&str> = BTreeSet::new();
    for id in base.quests.keys() {
        all_quest_ids.insert(id.as_str());
    }
    for id in target.quests.keys() {
        all_quest_ids.insert(id.as_str());
    }
    let mut quest_deltas = Vec::new();
    for quest_id in all_quest_ids {
        match (base.quests.get(quest_id), target.quests.get(quest_id)) {
            (None, Some(after)) => quest_deltas.push(NarrativeQuestGraphDelta {
                quest_id: quest_id.to_owned(),
                op: NarrativeQuestGraphDeltaOp::Add {
                    after: Box::new(after.clone()),
                },
            }),
            (Some(before), Some(after)) if before != after => {
                quest_deltas.push(NarrativeQuestGraphDelta {
                    quest_id: quest_id.to_owned(),
                    op: NarrativeQuestGraphDeltaOp::Update {
                        before: Box::new(before.clone()),
                        after: Box::new(after.clone()),
                    },
                });
            }
            (Some(before), None) => quest_deltas.push(NarrativeQuestGraphDelta {
                quest_id: quest_id.to_owned(),
                op: NarrativeQuestGraphDeltaOp::Remove {
                    before: Box::new(before.clone()),
                },
            }),
            _ => {}
        }
    }

    let mut all_protected_ids: BTreeSet<&str> = BTreeSet::new();
    for id in &base.protected_mainline_quest_ids {
        all_protected_ids.insert(id.as_str());
    }
    for id in &target.protected_mainline_quest_ids {
        all_protected_ids.insert(id.as_str());
    }
    let mut protected_mainline_quest_deltas = Vec::new();
    for quest_id in all_protected_ids {
        let in_base = base.protected_mainline_quest_ids.contains(quest_id);
        let in_target = target.protected_mainline_quest_ids.contains(quest_id);
        if !in_base && in_target {
            protected_mainline_quest_deltas.push(NarrativeQuestProtectedDelta {
                quest_id: quest_id.to_owned(),
                op: NarrativeQuestProtectedDeltaOp::Add,
            });
        } else if in_base && !in_target {
            protected_mainline_quest_deltas.push(NarrativeQuestProtectedDelta {
                quest_id: quest_id.to_owned(),
                op: NarrativeQuestProtectedDeltaOp::Remove,
            });
        }
    }

    let mut patch = NarrativeQuestDeltaPatch {
        schema_version: NARRATIVE_QUEST_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        target_digest_blake3: target.snapshot_digest_blake3,
        default_locale_delta,
        quest_deltas,
        protected_mainline_quest_deltas,
        stats: NarrativeQuestDeltaStats::default(),
        payload_digest_blake3: [0u8; 32],
        patch_digest_blake3: [0u8; 32],
    };
    patch.stats = patch.recompute_stats();
    let mut scratch = Vec::with_capacity(512);
    patch.payload_digest_blake3 = patch.compute_payload_digest_blake3_into(&mut scratch);
    patch.patch_digest_blake3 = patch.compute_patch_digest_blake3_into(&mut scratch);
    patch
}

fn build_rollback_plan_unchecked(
    base: &NarrativeQuestSetSnapshot,
    target: &NarrativeQuestSetSnapshot,
) -> NarrativeQuestDeltaRollbackPlan {
    let inverse_patch = build_patch_unchecked(target, base);
    let mut plan = NarrativeQuestDeltaRollbackPlan {
        schema_version: NARRATIVE_QUEST_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        from_revision: target.revision,
        to_revision: base.revision,
        expected_current_digest_blake3: target.snapshot_digest_blake3,
        restored_digest_blake3: base.snapshot_digest_blake3,
        inverse_patch,
        rollback_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    plan.rollback_digest_blake3 = plan.compute_digest_blake3_into(&mut scratch);
    plan
}

#[must_use]
pub fn detect_narrative_quest_patch_conflicts(
    left: &NarrativeQuestDeltaPatch,
    right: &NarrativeQuestDeltaPatch,
) -> NarrativeQuestConflictReport {
    let mut conflicts = Vec::new();
    if left.workspace_id != right.workspace_id {
        conflicts.push(NarrativeQuestConflictItem {
            kind: NarrativeQuestConflictKind::WorkspaceMismatch,
            target_key: None,
            detail: format!(
                "workspace mismatch: left='{}', right='{}'",
                left.workspace_id, right.workspace_id
            ),
        });
    }
    if left.base_digest_blake3 != right.base_digest_blake3 {
        conflicts.push(NarrativeQuestConflictItem {
            kind: NarrativeQuestConflictKind::BaseDigestDivergence,
            target_key: None,
            detail: format!(
                "base digest divergence: left={}, right={}",
                encode_hex32(&left.base_digest_blake3),
                encode_hex32(&right.base_digest_blake3)
            ),
        });
    }
    if let (Some(l_loc), Some(r_loc)) = (&left.default_locale_delta, &right.default_locale_delta)
        && l_loc != r_loc
    {
        conflicts.push(NarrativeQuestConflictItem {
            kind: NarrativeQuestConflictKind::DefaultLocaleConflict,
            target_key: Some("default_locale".to_owned()),
            detail: format!(
                "conflicting default_locale updates: left='{}', right='{}'",
                l_loc.after, r_loc.after
            ),
        });
    }

    let left_quests: BTreeMap<&str, &NarrativeQuestGraphDeltaOp> = left
        .quest_deltas
        .iter()
        .map(|d| (d.quest_id.as_str(), &d.op))
        .collect();
    for r in &right.quest_deltas {
        if let Some(l_op) = left_quests.get(r.quest_id.as_str())
            && *l_op != &r.op
        {
            conflicts.push(NarrativeQuestConflictItem {
                kind: NarrativeQuestConflictKind::QuestGraphConflict,
                target_key: Some(r.quest_id.clone()),
                detail: format!(
                    "concurrent conflicting operations ({:?} vs {:?}) on quest '{}'",
                    l_op.kind(),
                    r.op.kind(),
                    r.quest_id
                ),
            });
        }
    }

    let left_prot: BTreeMap<&str, NarrativeQuestProtectedDeltaOp> = left
        .protected_mainline_quest_deltas
        .iter()
        .map(|d| (d.quest_id.as_str(), d.op))
        .collect();
    for r in &right.protected_mainline_quest_deltas {
        if let Some(&l_op) = left_prot.get(r.quest_id.as_str())
            && l_op != r.op
        {
            conflicts.push(NarrativeQuestConflictItem {
                kind: NarrativeQuestConflictKind::ProtectedMainlineQuestConflict,
                target_key: Some(r.quest_id.clone()),
                detail: format!(
                    "concurrent conflicting protected_mainline_quest_ids ops ({} vs {}) on '{}'",
                    l_op.as_str(),
                    r.op.as_str(),
                    r.quest_id
                ),
            });
        }
    }

    let is_conflict_free = conflicts.is_empty();
    let mut report = NarrativeQuestConflictReport {
        schema_version: NARRATIVE_QUEST_DELTA_SCHEMA_VERSION,
        workspace_id: left.workspace_id.clone(),
        left_patch_digest_blake3: left.patch_digest_blake3,
        right_patch_digest_blake3: right.patch_digest_blake3,
        is_conflict_free,
        conflicts,
        report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

#[must_use]
pub fn preflight_narrative_quest_delta(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
) -> NarrativeQuestDeltaDiagnosticReport {
    preflight_narrative_quest_delta_with_options(
        base,
        patch,
        &NarrativeQuestDeltaPreflightOptions::default(),
    )
}

#[must_use]
pub fn preflight_narrative_quest_delta_with_options(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
    options: &NarrativeQuestDeltaPreflightOptions,
) -> NarrativeQuestDeltaDiagnosticReport {
    let (report, _) = evaluate_preflight(base, patch, options);
    report
}

#[must_use]
pub fn diagnose_narrative_quest_delta(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
) -> NarrativeQuestDeltaDiagnosticReport {
    preflight_narrative_quest_delta(base, patch)
}

#[must_use]
pub fn diagnose_narrative_quest_delta_with_options(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
    options: &NarrativeQuestDeltaPreflightOptions,
) -> NarrativeQuestDeltaDiagnosticReport {
    preflight_narrative_quest_delta_with_options(base, patch, options)
}

pub fn verify_narrative_quest_delta(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
) -> Result<NarrativeQuestDeltaVerificationReport, NarrativeQuestDeltaError> {
    verify_narrative_quest_delta_with_options(
        base,
        patch,
        &NarrativeQuestDeltaPreflightOptions::default(),
    )
}

pub fn verify_narrative_quest_delta_with_options(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
    options: &NarrativeQuestDeltaPreflightOptions,
) -> Result<NarrativeQuestDeltaVerificationReport, NarrativeQuestDeltaError> {
    let (diag_report, candidate) = evaluate_preflight(base, patch, options);
    if !diag_report.passed {
        return Err(NarrativeQuestDeltaError::PreflightFailed {
            report: Box::new(diag_report),
        });
    }
    let _resolved = candidate.ok_or_else(|| NarrativeQuestDeltaError::PreflightFailed {
        report: Box::new(diag_report.clone()),
    })?;
    Ok(build_verification_report(
        base,
        patch,
        diag_report.idempotent_noop,
    ))
}

pub fn apply_narrative_quest_delta(
    snapshot: &mut NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
) -> Result<NarrativeQuestDeltaApplyOutcome, NarrativeQuestDeltaError> {
    apply_narrative_quest_delta_with_options(
        snapshot,
        patch,
        &NarrativeQuestDeltaPreflightOptions::default(),
    )
}

pub fn apply_narrative_quest_delta_with_options(
    snapshot: &mut NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
    options: &NarrativeQuestDeltaPreflightOptions,
) -> Result<NarrativeQuestDeltaApplyOutcome, NarrativeQuestDeltaError> {
    let outcome = apply_narrative_quest_delta_cloned_with_options(snapshot, patch, options)?;
    *snapshot = outcome.applied_snapshot.clone();
    Ok(outcome)
}

pub fn apply_narrative_quest_delta_cloned(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
) -> Result<NarrativeQuestDeltaApplyOutcome, NarrativeQuestDeltaError> {
    apply_narrative_quest_delta_cloned_with_options(
        base,
        patch,
        &NarrativeQuestDeltaPreflightOptions::default(),
    )
}

pub fn apply_narrative_quest_delta_cloned_with_options(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
    options: &NarrativeQuestDeltaPreflightOptions,
) -> Result<NarrativeQuestDeltaApplyOutcome, NarrativeQuestDeltaError> {
    let (diag_report, candidate) = evaluate_preflight(base, patch, options);
    if !diag_report.passed {
        return Err(NarrativeQuestDeltaError::PreflightFailed {
            report: Box::new(diag_report),
        });
    }
    let applied_snapshot = candidate.ok_or_else(|| NarrativeQuestDeltaError::PreflightFailed {
        report: Box::new(diag_report.clone()),
    })?;
    let rollback_plan = build_rollback_plan_unchecked(base, &applied_snapshot);
    let verification_report = build_verification_report(base, patch, diag_report.idempotent_noop);
    Ok(NarrativeQuestDeltaApplyOutcome {
        applied_snapshot,
        rollback_plan,
        verification_report,
        idempotent_noop: diag_report.idempotent_noop,
    })
}

pub fn apply_narrative_quest_delta_rollback(
    snapshot: &mut NarrativeQuestSetSnapshot,
    rollback: &NarrativeQuestDeltaRollbackPlan,
) -> Result<NarrativeQuestDeltaVerificationReport, NarrativeQuestDeltaError> {
    let (restored, report) = apply_narrative_quest_delta_rollback_cloned(snapshot, rollback)?;
    *snapshot = restored;
    Ok(report)
}

pub fn apply_narrative_quest_delta_rollback_cloned(
    current: &NarrativeQuestSetSnapshot,
    rollback: &NarrativeQuestDeltaRollbackPlan,
) -> Result<
    (
        NarrativeQuestSetSnapshot,
        NarrativeQuestDeltaVerificationReport,
    ),
    NarrativeQuestDeltaError,
> {
    rollback.validate_integrity()?;
    current.validate_integrity()?;
    if current.workspace_id != rollback.workspace_id {
        return Err(NarrativeQuestDeltaError::WorkspaceIdMismatch {
            base: current.workspace_id.clone(),
            target: rollback.workspace_id.clone(),
        });
    }
    if current.snapshot_digest_blake3 != rollback.expected_current_digest_blake3 {
        return Err(NarrativeQuestDeltaError::DigestMismatch {
            kind: "NarrativeQuestDeltaRollbackPlan.expected_current",
            expected: encode_hex32(&rollback.expected_current_digest_blake3),
            actual: encode_hex32(&current.snapshot_digest_blake3),
        });
    }
    let rollback_options = NarrativeQuestDeltaPreflightOptions::for_rollback();
    let outcome = apply_narrative_quest_delta_cloned_with_options(
        current,
        &rollback.inverse_patch,
        &rollback_options,
    )?;
    if outcome.applied_snapshot.snapshot_digest_blake3 != rollback.restored_digest_blake3 {
        return Err(NarrativeQuestDeltaError::DigestMismatch {
            kind: "NarrativeQuestDeltaRollbackPlan.restored",
            expected: encode_hex32(&rollback.restored_digest_blake3),
            actual: encode_hex32(&outcome.applied_snapshot.snapshot_digest_blake3),
        });
    }
    Ok((outcome.applied_snapshot, outcome.verification_report))
}

fn build_verification_report(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
    idempotent_noop: bool,
) -> NarrativeQuestDeltaVerificationReport {
    let mut report = NarrativeQuestDeltaVerificationReport {
        schema_version: NARRATIVE_QUEST_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: patch.base_revision,
        target_revision: patch.target_revision,
        base_digest_blake3: patch.base_digest_blake3,
        target_digest_blake3: patch.target_digest_blake3,
        payload_digest_blake3: patch.payload_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        idempotent_noop,
        stats: patch.stats,
        report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn push_diag(
    diagnostics: &mut Vec<NarrativeQuestDeltaDiagnostic>,
    severity: NarrativeQuestDeltaDiagnosticSeverity,
    code: NarrativeQuestDeltaDiagnosticCode,
    target_key: Option<&str>,
    message: impl Into<String>,
) {
    diagnostics.push(NarrativeQuestDeltaDiagnostic {
        severity,
        code,
        target_key: target_key.map(ToOwned::to_owned),
        message: message.into(),
    });
}

fn push_validation_err_diag(
    diagnostics: &mut Vec<NarrativeQuestDeltaDiagnostic>,
    target_key: Option<&str>,
    err: &NarrativeQuestDeltaError,
) {
    let code = match err {
        NarrativeQuestDeltaError::InvalidQuestId { .. } => {
            NarrativeQuestDeltaDiagnosticCode::InvalidQuestId
        }
        NarrativeQuestDeltaError::InvalidStageId { .. } => {
            NarrativeQuestDeltaDiagnosticCode::InvalidStageId
        }
        NarrativeQuestDeltaError::InvalidObjectiveId { .. } => {
            NarrativeQuestDeltaDiagnosticCode::InvalidObjectiveId
        }
        NarrativeQuestDeltaError::InvalidTransitionId { .. } => {
            NarrativeQuestDeltaDiagnosticCode::InvalidTransitionId
        }
        NarrativeQuestDeltaError::InvalidFlagId { .. } => {
            NarrativeQuestDeltaDiagnosticCode::InvalidFlagId
        }
        NarrativeQuestDeltaError::InvalidLocKey { .. } => {
            NarrativeQuestDeltaDiagnosticCode::InvalidLocKey
        }
        NarrativeQuestDeltaError::MissingEntryStage { .. } => {
            NarrativeQuestDeltaDiagnosticCode::MissingEntryStage
        }
        NarrativeQuestDeltaError::DanglingStageTransition { .. } => {
            NarrativeQuestDeltaDiagnosticCode::DanglingStageTransition
        }
        NarrativeQuestDeltaError::DanglingProtectedStage { .. } => {
            NarrativeQuestDeltaDiagnosticCode::DanglingProtectedStage
        }
        NarrativeQuestDeltaError::DanglingProtectedQuest { .. } => {
            NarrativeQuestDeltaDiagnosticCode::DanglingProtectedQuest
        }
        NarrativeQuestDeltaError::DanglingPrerequisiteQuest { .. } => {
            NarrativeQuestDeltaDiagnosticCode::DanglingPrerequisiteQuest
        }
        NarrativeQuestDeltaError::UnreachableStage { .. } => {
            NarrativeQuestDeltaDiagnosticCode::UnreachableStage
        }
        NarrativeQuestDeltaError::NonTerminalDeadEnd { .. } => {
            NarrativeQuestDeltaDiagnosticCode::NonTerminalDeadEnd
        }
        NarrativeQuestDeltaError::NoExitStronglyConnectedCycle { .. } => {
            NarrativeQuestDeltaDiagnosticCode::NoExitStronglyConnectedCycle
        }
        NarrativeQuestDeltaError::ContradictoryFlagCondition { .. } => {
            NarrativeQuestDeltaDiagnosticCode::ContradictoryFlagCondition
        }
        NarrativeQuestDeltaError::DuplicateObjectiveId { .. } => {
            NarrativeQuestDeltaDiagnosticCode::DuplicateObjectiveId
        }
        NarrativeQuestDeltaError::DuplicateTransitionId { .. } => {
            NarrativeQuestDeltaDiagnosticCode::DuplicateTransitionId
        }
        NarrativeQuestDeltaError::LimitExceeded { .. } => {
            NarrativeQuestDeltaDiagnosticCode::LimitExceeded
        }
        _ => NarrativeQuestDeltaDiagnosticCode::InvalidQuestField,
    };
    push_diag(
        diagnostics,
        NarrativeQuestDeltaDiagnosticSeverity::Error,
        code,
        target_key,
        err.to_string(),
    );
}

fn finalize_diagnostic_report(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
    idempotent_noop: bool,
    diagnostics: Vec<NarrativeQuestDeltaDiagnostic>,
    candidate: Option<NarrativeQuestSetSnapshot>,
    scratch: &mut Vec<u8>,
) -> (
    NarrativeQuestDeltaDiagnosticReport,
    Option<NarrativeQuestSetSnapshot>,
) {
    let mut summary = NarrativeQuestDeltaDiagnosticSummary::default();
    for d in &diagnostics {
        match d.severity {
            NarrativeQuestDeltaDiagnosticSeverity::Error => summary.error_count += 1,
            NarrativeQuestDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            NarrativeQuestDeltaDiagnosticSeverity::Info => summary.info_count += 1,
        }
    }
    let passed = summary.error_count == 0;
    let mut report = NarrativeQuestDeltaDiagnosticReport {
        schema_version: NARRATIVE_QUEST_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: patch.target_revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        passed,
        idempotent_noop,
        summary,
        diagnostics,
        report_digest_blake3: [0u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(scratch);
    let out_candidate = if passed { candidate } else { None };
    (report, out_candidate)
}

fn check_protected_stages_on_quest_update(
    quest_id: &str,
    before: &QuestGraphRecord,
    after: &QuestGraphRecord,
    options: &NarrativeQuestDeltaPreflightOptions,
    diagnostics: &mut Vec<NarrativeQuestDeltaDiagnostic>,
) {
    let before_protected = before.effective_protected_stages();
    for stage_id in &before_protected {
        let removed_from_stages = !after.stages.contains_key(stage_id);
        let protection_dropped = after.stages.get(stage_id).is_some_and(|after_stage| {
            let was_explicit = before.protected_stage_ids.contains(stage_id);
            let now_explicit = after.protected_stage_ids.contains(stage_id);
            let was_milestone = before
                .stages
                .get(stage_id)
                .is_some_and(|s| s.protected_milestone);
            let was_protected_entry =
                before.protection.is_protected() && before.entry_stage_id == *stage_id;
            let now_protected_entry =
                after.protection.is_protected() && after.entry_stage_id == *stage_id;
            (was_explicit && !now_explicit)
                || (was_milestone && !after_stage.protected_milestone)
                || (was_protected_entry && !now_protected_entry)
        });
        if (removed_from_stages || protection_dropped)
            && !options.is_protected_stage_approved(quest_id, stage_id)
        {
            let reason = if removed_from_stages {
                format!(
                    "protected stage '{stage_id}' cannot be removed from quest '{quest_id}' without explicit approval"
                )
            } else {
                format!(
                    "protected stage '{stage_id}' cannot lose protection in quest '{quest_id}' without explicit approval"
                )
            };
            push_diag(
                diagnostics,
                NarrativeQuestDeltaDiagnosticSeverity::Error,
                NarrativeQuestDeltaDiagnosticCode::ProtectedStageMutationDenied,
                Some(&format!("{quest_id}::{stage_id}")),
                reason,
            );
        }
    }
}

fn check_protected_stages_on_quest_remove(
    quest_id: &str,
    before: &QuestGraphRecord,
    options: &NarrativeQuestDeltaPreflightOptions,
    diagnostics: &mut Vec<NarrativeQuestDeltaDiagnostic>,
) {
    for stage_id in before.effective_protected_stages() {
        if !options.is_protected_stage_approved(quest_id, &stage_id) {
            push_diag(
                diagnostics,
                NarrativeQuestDeltaDiagnosticSeverity::Error,
                NarrativeQuestDeltaDiagnosticCode::ProtectedStageMutationDenied,
                Some(&format!("{quest_id}::{stage_id}")),
                format!(
                    "removing quest '{quest_id}' drops protected stage '{stage_id}' without explicit approval"
                ),
            );
        }
    }
}

fn validate_preflight_envelope(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
    options: &NarrativeQuestDeltaPreflightOptions,
    recomputed_stats: NarrativeQuestDeltaStats,
    diagnostics: &mut Vec<NarrativeQuestDeltaDiagnostic>,
    scratch: &mut Vec<u8>,
) {
    if base.schema_version != NARRATIVE_QUEST_DELTA_SCHEMA_VERSION {
        push_diag(
            diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::UnsupportedSchemaVersion,
            None,
            format!(
                "base snapshot schema_version {} != expected {}",
                base.schema_version, NARRATIVE_QUEST_DELTA_SCHEMA_VERSION
            ),
        );
    }
    if patch.schema_version != NARRATIVE_QUEST_DELTA_SCHEMA_VERSION {
        push_diag(
            diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::UnsupportedSchemaVersion,
            None,
            format!(
                "patch schema_version {} != expected {}",
                patch.schema_version, NARRATIVE_QUEST_DELTA_SCHEMA_VERSION
            ),
        );
    }
    if let Err(err) = validate_narrative_quest_workspace_id(&base.workspace_id) {
        push_diag(
            diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::InvalidWorkspaceId,
            None,
            err.to_string(),
        );
    }
    if let Err(err) = validate_narrative_quest_workspace_id(&patch.workspace_id) {
        push_diag(
            diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::InvalidWorkspaceId,
            None,
            err.to_string(),
        );
    }
    if base.workspace_id != patch.workspace_id {
        push_diag(
            diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::WorkspaceIdMismatch,
            None,
            format!(
                "workspace_id mismatch: base='{}', patch='{}'",
                base.workspace_id, patch.workspace_id
            ),
        );
    }
    if let Err(err) = validate_canonical_locale(&base.default_locale) {
        push_diag(
            diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::InvalidLocale,
            Some("default_locale"),
            err.to_string(),
        );
    }
    let computed_base_digest = base.compute_digest_blake3_into(scratch);
    if computed_base_digest != base.snapshot_digest_blake3 {
        push_diag(
            diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::SnapshotDigestMismatch,
            None,
            format!(
                "base snapshot digest mismatch: recorded={}, computed={}",
                encode_hex32(&base.snapshot_digest_blake3),
                encode_hex32(&computed_base_digest)
            ),
        );
    }
    let computed_payload_digest = patch.compute_payload_digest_blake3_into(scratch);
    if computed_payload_digest != patch.payload_digest_blake3 {
        push_diag(
            diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::PayloadDigestMismatch,
            None,
            format!(
                "patch payload digest mismatch: recorded={}, computed={}",
                encode_hex32(&patch.payload_digest_blake3),
                encode_hex32(&computed_payload_digest)
            ),
        );
    }
    let computed_patch_digest = patch.compute_patch_digest_blake3_into(scratch);
    if computed_patch_digest != patch.patch_digest_blake3 {
        push_diag(
            diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::PatchDigestMismatch,
            None,
            format!(
                "patch envelope digest mismatch: recorded={}, computed={}",
                encode_hex32(&patch.patch_digest_blake3),
                encode_hex32(&computed_patch_digest)
            ),
        );
    }
    if recomputed_stats != patch.stats {
        push_diag(
            diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::StatsMismatch,
            None,
            format!(
                "patch stats mismatch: recorded total_operations={}, recomputed={}",
                patch.stats.total_operations, recomputed_stats.total_operations
            ),
        );
    }
    if !options.allow_noop_patch && recomputed_stats.total_operations == 0 {
        push_diag(
            diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::NoOpPatchDisallowed,
            None,
            "no-op patch rejected by preflight options",
        );
    }
}

fn evaluate_quest_deltas(
    patch: &NarrativeQuestDeltaPatch,
    base_protected_quests: &BTreeSet<String>,
    options: &NarrativeQuestDeltaPreflightOptions,
    candidate_quests: &mut BTreeMap<String, QuestGraphRecord>,
    diagnostics: &mut Vec<NarrativeQuestDeltaDiagnostic>,
) {
    let mut prev_id: Option<&str> = None;
    for delta in &patch.quest_deltas {
        if let Some(prev) = prev_id
            && delta.quest_id.as_str() <= prev
        {
            push_diag(
                diagnostics,
                NarrativeQuestDeltaDiagnosticSeverity::Error,
                NarrativeQuestDeltaDiagnosticCode::UnsortedOrDuplicateDelta,
                Some(&delta.quest_id),
                format!(
                    "quest_deltas not strictly sorted/unique at quest_id '{}'",
                    delta.quest_id
                ),
            );
        }
        prev_id = Some(delta.quest_id.as_str());

        if let Err(err) = validate_narrative_quest_id(&delta.quest_id) {
            push_validation_err_diag(diagnostics, Some(&delta.quest_id), &err);
        }

        match &delta.op {
            NarrativeQuestGraphDeltaOp::Add { after } => {
                if candidate_quests.contains_key(&delta.quest_id) {
                    push_diag(
                        diagnostics,
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaDiagnosticCode::DuplicateTargetOnAdd,
                        Some(&delta.quest_id),
                        format!(
                            "cannot add quest '{}' because it already exists",
                            delta.quest_id
                        ),
                    );
                }
                if after.quest_id != delta.quest_id {
                    push_diag(
                        diagnostics,
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaDiagnosticCode::InvalidQuestField,
                        Some(&delta.quest_id),
                        format!(
                            "quest record id '{}' mismatches Add delta key '{}'",
                            after.quest_id, delta.quest_id
                        ),
                    );
                }
                if let Err(err) = after.validate() {
                    push_validation_err_diag(diagnostics, Some(&delta.quest_id), &err);
                }
                candidate_quests.insert(delta.quest_id.clone(), after.as_ref().clone());
            }
            NarrativeQuestGraphDeltaOp::Update { before, after } => {
                if before == after {
                    push_diag(
                        diagnostics,
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaDiagnosticCode::InvalidQuestField,
                        Some(&delta.quest_id),
                        format!(
                            "update delta for quest '{}' is a no-op (before == after)",
                            delta.quest_id
                        ),
                    );
                }
                if before.quest_id != delta.quest_id || after.quest_id != delta.quest_id {
                    push_diag(
                        diagnostics,
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaDiagnosticCode::InvalidQuestField,
                        Some(&delta.quest_id),
                        format!(
                            "quest_id mismatch inside Update delta for '{}'",
                            delta.quest_id
                        ),
                    );
                }
                match candidate_quests.get(&delta.quest_id) {
                    None => push_diag(
                        diagnostics,
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaDiagnosticCode::MissingTargetForUpdate,
                        Some(&delta.quest_id),
                        format!(
                            "cannot update quest '{}' because it does not exist in base",
                            delta.quest_id
                        ),
                    ),
                    Some(existing) if existing != before.as_ref() => push_diag(
                        diagnostics,
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaDiagnosticCode::BeforeStateMismatch,
                        Some(&delta.quest_id),
                        format!(
                            "quest '{}' before state does not match base snapshot",
                            delta.quest_id
                        ),
                    ),
                    Some(existing) => {
                        let is_locked = existing.protection.is_protected()
                            || base_protected_quests.contains(&delta.quest_id);
                        let is_downgrade = after.protection.strictness_rank()
                            < existing.protection.strictness_rank();
                        if (is_locked || is_downgrade)
                            && !options.is_locked_quest_approved(&delta.quest_id)
                        {
                            push_diag(
                                diagnostics,
                                NarrativeQuestDeltaDiagnosticSeverity::Error,
                                NarrativeQuestDeltaDiagnosticCode::LockedQuestMutationDenied,
                                Some(&delta.quest_id),
                                format!(
                                    "locked or protected mainline quest '{}' cannot be modified or downgraded without explicit approval",
                                    delta.quest_id
                                ),
                            );
                        }
                        check_protected_stages_on_quest_update(
                            &delta.quest_id,
                            existing,
                            after,
                            options,
                            diagnostics,
                        );
                    }
                }
                if let Err(err) = after.validate() {
                    push_validation_err_diag(diagnostics, Some(&delta.quest_id), &err);
                }
                candidate_quests.insert(delta.quest_id.clone(), after.as_ref().clone());
            }
            NarrativeQuestGraphDeltaOp::Remove { before } => {
                if before.quest_id != delta.quest_id {
                    push_diag(
                        diagnostics,
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaDiagnosticCode::InvalidQuestField,
                        Some(&delta.quest_id),
                        format!(
                            "quest_id '{}' mismatches Remove delta key '{}'",
                            before.quest_id, delta.quest_id
                        ),
                    );
                }
                match candidate_quests.get(&delta.quest_id) {
                    None => push_diag(
                        diagnostics,
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaDiagnosticCode::MissingTargetForRemoval,
                        Some(&delta.quest_id),
                        format!(
                            "cannot remove quest '{}' because it does not exist in base",
                            delta.quest_id
                        ),
                    ),
                    Some(existing) if existing != before.as_ref() => push_diag(
                        diagnostics,
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaDiagnosticCode::BeforeStateMismatch,
                        Some(&delta.quest_id),
                        format!(
                            "quest '{}' remove before state does not match base snapshot",
                            delta.quest_id
                        ),
                    ),
                    Some(existing) => {
                        let is_locked = existing.protection.is_protected()
                            || base_protected_quests.contains(&delta.quest_id);
                        if is_locked && !options.is_locked_quest_approved(&delta.quest_id) {
                            push_diag(
                                diagnostics,
                                NarrativeQuestDeltaDiagnosticSeverity::Error,
                                NarrativeQuestDeltaDiagnosticCode::LockedQuestMutationDenied,
                                Some(&delta.quest_id),
                                format!(
                                    "locked or protected mainline quest '{}' cannot be removed without explicit approval",
                                    delta.quest_id
                                ),
                            );
                        }
                        check_protected_stages_on_quest_remove(
                            &delta.quest_id,
                            existing,
                            options,
                            diagnostics,
                        );
                        candidate_quests.remove(&delta.quest_id);
                    }
                }
            }
        }
    }
}

fn evaluate_protected_quest_deltas(
    patch: &NarrativeQuestDeltaPatch,
    options: &NarrativeQuestDeltaPreflightOptions,
    candidate_protected: &mut BTreeSet<String>,
    diagnostics: &mut Vec<NarrativeQuestDeltaDiagnostic>,
) {
    let mut prev_id: Option<&str> = None;
    for delta in &patch.protected_mainline_quest_deltas {
        if let Some(prev) = prev_id
            && delta.quest_id.as_str() <= prev
        {
            push_diag(
                diagnostics,
                NarrativeQuestDeltaDiagnosticSeverity::Error,
                NarrativeQuestDeltaDiagnosticCode::UnsortedOrDuplicateDelta,
                Some(&delta.quest_id),
                format!(
                    "protected_mainline_quest_deltas not strictly sorted/unique at quest_id '{}'",
                    delta.quest_id
                ),
            );
        }
        prev_id = Some(delta.quest_id.as_str());

        if let Err(err) = validate_narrative_quest_id(&delta.quest_id) {
            push_validation_err_diag(diagnostics, Some(&delta.quest_id), &err);
        }
        if !options.allow_protected_mainline_policy_change {
            push_diag(
                diagnostics,
                NarrativeQuestDeltaDiagnosticSeverity::Error,
                NarrativeQuestDeltaDiagnosticCode::ProtectedMainlinePolicyMutationDenied,
                Some(&delta.quest_id),
                format!(
                    "protected_mainline_quest_ids policy change ({}) on '{}' requires explicit approval",
                    delta.op.as_str(),
                    delta.quest_id
                ),
            );
        }
        match delta.op {
            NarrativeQuestProtectedDeltaOp::Add => {
                if !candidate_protected.insert(delta.quest_id.clone()) {
                    push_diag(
                        diagnostics,
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaDiagnosticCode::DuplicateTargetOnAdd,
                        Some(&delta.quest_id),
                        format!(
                            "quest '{}' is already in protected_mainline_quest_ids",
                            delta.quest_id
                        ),
                    );
                }
            }
            NarrativeQuestProtectedDeltaOp::Remove => {
                if !candidate_protected.remove(&delta.quest_id) {
                    push_diag(
                        diagnostics,
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaDiagnosticCode::MissingTargetForRemoval,
                        Some(&delta.quest_id),
                        format!(
                            "quest '{}' is not in protected_mainline_quest_ids",
                            delta.quest_id
                        ),
                    );
                }
            }
        }
    }
}

fn evaluate_preflight(
    base: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
    options: &NarrativeQuestDeltaPreflightOptions,
) -> (
    NarrativeQuestDeltaDiagnosticReport,
    Option<NarrativeQuestSetSnapshot>,
) {
    let mut diagnostics = Vec::new();
    let mut scratch = Vec::with_capacity(512);
    let recomputed_stats = patch.recompute_stats();

    validate_preflight_envelope(
        base,
        patch,
        options,
        recomputed_stats,
        &mut diagnostics,
        &mut scratch,
    );

    if options.allow_idempotent_replay
        && diagnostics.is_empty()
        && base.revision == patch.target_revision
        && base.snapshot_digest_blake3 == patch.target_digest_blake3
    {
        push_diag(
            &mut diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Info,
            NarrativeQuestDeltaDiagnosticCode::AlreadyAppliedIdempotent,
            None,
            format!(
                "patch targeting revision {} is already applied to workspace '{}'",
                patch.target_revision, base.workspace_id
            ),
        );
        return finalize_diagnostic_report(
            base,
            patch,
            true,
            diagnostics,
            Some(base.clone()),
            &mut scratch,
        );
    }

    if base.revision == 0 {
        push_diag(
            &mut diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::InvalidRevision,
            None,
            "base snapshot revision must be >= 1",
        );
    }
    if patch.target_revision == 0 {
        push_diag(
            &mut diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::InvalidRevision,
            None,
            "patch target_revision must be >= 1",
        );
    }
    if base.revision != patch.base_revision {
        push_diag(
            &mut diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::RevisionDrift,
            None,
            format!(
                "base revision drift: snapshot={}, patch.base_revision={}",
                base.revision, patch.base_revision
            ),
        );
    }
    if options.require_strictly_increasing_revision
        && recomputed_stats.total_operations > 0
        && patch.target_revision <= patch.base_revision
    {
        push_diag(
            &mut diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::InvalidRevision,
            None,
            format!(
                "target_revision ({}) must be > base_revision ({}) for non-empty patch",
                patch.target_revision, patch.base_revision
            ),
        );
    }
    if base.snapshot_digest_blake3 != patch.base_digest_blake3 {
        push_diag(
            &mut diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::BaseDigestDrift,
            None,
            format!(
                "baseline drift: base={}, patch.base_digest={}",
                encode_hex32(&base.snapshot_digest_blake3),
                encode_hex32(&patch.base_digest_blake3)
            ),
        );
    }

    let mut candidate_locale = base.default_locale.clone();
    if let Some(delta) = &patch.default_locale_delta {
        if delta.before != base.default_locale {
            push_diag(
                &mut diagnostics,
                NarrativeQuestDeltaDiagnosticSeverity::Error,
                NarrativeQuestDeltaDiagnosticCode::BeforeStateMismatch,
                Some("default_locale"),
                format!(
                    "default_locale before mismatch: base='{}', delta.before='{}'",
                    base.default_locale, delta.before
                ),
            );
        }
        if delta.before == delta.after {
            push_diag(
                &mut diagnostics,
                NarrativeQuestDeltaDiagnosticSeverity::Error,
                NarrativeQuestDeltaDiagnosticCode::InvalidQuestField,
                Some("default_locale"),
                "default_locale_delta must change value (before == after)",
            );
        }
        if let Err(err) = validate_canonical_locale(&delta.after) {
            push_diag(
                &mut diagnostics,
                NarrativeQuestDeltaDiagnosticSeverity::Error,
                NarrativeQuestDeltaDiagnosticCode::InvalidLocale,
                Some("default_locale"),
                err.to_string(),
            );
        } else {
            candidate_locale = delta.after.clone();
        }
    }

    let mut candidate_quests = base.quests.clone();
    let mut candidate_protected = base.protected_mainline_quest_ids.clone();

    evaluate_quest_deltas(
        patch,
        &base.protected_mainline_quest_ids,
        options,
        &mut candidate_quests,
        &mut diagnostics,
    );
    evaluate_protected_quest_deltas(patch, options, &mut candidate_protected, &mut diagnostics);

    if candidate_quests.is_empty() {
        push_diag(
            &mut diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::EmptyQuestSet,
            None,
            "target narrative quest set cannot be empty",
        );
    }
    if candidate_quests.len() > MAX_NARRATIVE_QUESTS_PER_SET {
        push_diag(
            &mut diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::LimitExceeded,
            None,
            format!(
                "target quest count {} exceeds maximum {MAX_NARRATIVE_QUESTS_PER_SET}",
                candidate_quests.len()
            ),
        );
    }
    for (quest_id, quest) in &candidate_quests {
        for prereq in &quest.prerequisite_quest_ids {
            if !candidate_quests.contains_key(prereq) {
                push_diag(
                    &mut diagnostics,
                    NarrativeQuestDeltaDiagnosticSeverity::Error,
                    NarrativeQuestDeltaDiagnosticCode::DanglingPrerequisiteQuest,
                    Some(quest_id),
                    format!("quest '{quest_id}' references missing prerequisite quest '{prereq}'"),
                );
            }
        }
    }
    for protected_id in &candidate_protected {
        if !candidate_quests.contains_key(protected_id) {
            push_diag(
                &mut diagnostics,
                NarrativeQuestDeltaDiagnosticSeverity::Error,
                NarrativeQuestDeltaDiagnosticCode::DanglingProtectedQuest,
                Some(protected_id),
                format!("protected_mainline_quest_ids references missing quest '{protected_id}'"),
            );
        }
    }

    let mut candidate = NarrativeQuestSetSnapshot {
        schema_version: NARRATIVE_QUEST_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        revision: patch.target_revision,
        default_locale: candidate_locale,
        quests: candidate_quests,
        protected_mainline_quest_ids: candidate_protected,
        snapshot_digest_blake3: [0u8; 32],
    };
    let computed_target_digest = candidate.compute_digest_blake3_into(&mut scratch);
    candidate.snapshot_digest_blake3 = computed_target_digest;

    if computed_target_digest != patch.target_digest_blake3 {
        push_diag(
            &mut diagnostics,
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaDiagnosticCode::TargetDigestMismatch,
            None,
            format!(
                "computed target snapshot digest {} != patch.target_digest_blake3 {}",
                encode_hex32(&computed_target_digest),
                encode_hex32(&patch.target_digest_blake3)
            ),
        );
    }

    finalize_diagnostic_report(
        base,
        patch,
        false,
        diagnostics,
        Some(candidate),
        &mut scratch,
    )
}

struct JsonWriter<'a> {
    out: &'a mut String,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
    }

    fn write_str(&mut self, s: &str) {
        self.out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.out, "\\u{:04x}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_bool(&mut self, v: bool) {
        self.out.push_str(if v { "true" } else { "false" });
    }

    fn write_u32(&mut self, v: u32) {
        let _ = write!(self.out, "{v}");
    }

    fn write_u64(&mut self, v: u64) {
        let _ = write!(self.out, "{v}");
    }

    fn write_hex32(&mut self, bytes: &[u8; 32]) {
        self.out.push('"');
        for b in bytes {
            let _ = write!(self.out, "{b:02x}");
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(v) => self.write_str(v),
            None => self.out.push_str("null"),
        }
    }

    fn write_str_set(&mut self, set: &BTreeSet<String>) {
        self.out.push('[');
        for (i, item) in set.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(item);
        }
        self.out.push(']');
    }

    fn write_str_map(&mut self, map: &BTreeMap<String, String>) {
        self.out.push('{');
        for (i, (k, v)) in map.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_str(v);
        }
        self.out.push('}');
    }

    fn write_objective(&mut self, obj: &QuestObjective) {
        self.out.push('{');
        self.out.push_str("\"objective_id\":");
        self.write_str(&obj.objective_id);
        self.out.push_str(",\"label_loc_key\":");
        self.write_str(&obj.label_loc_key);
        self.out.push_str(",\"required_count\":");
        self.write_u32(obj.required_count);
        self.out.push_str(",\"optional\":");
        self.write_bool(obj.optional);
        self.out.push_str(",\"required_flags\":");
        self.write_str_set(&obj.required_flags);
        self.out.push_str(",\"forbidden_flags\":");
        self.write_str_set(&obj.forbidden_flags);
        self.out.push('}');
    }

    fn write_transition(&mut self, trans: &QuestTransition) {
        self.out.push('{');
        self.out.push_str("\"transition_id\":");
        self.write_str(&trans.transition_id);
        self.out.push_str(",\"target_stage_id\":");
        self.write_str(&trans.target_stage_id);
        self.out.push_str(",\"priority\":");
        self.write_u32(trans.priority);
        self.out.push_str(",\"required_flags\":");
        self.write_str_set(&trans.required_flags);
        self.out.push_str(",\"forbidden_flags\":");
        self.write_str_set(&trans.forbidden_flags);
        self.out.push_str(",\"set_flags\":");
        self.write_str_set(&trans.set_flags);
        self.out.push_str(",\"clear_flags\":");
        self.write_str_set(&trans.clear_flags);
        self.out.push_str(",\"reward_tags\":");
        self.write_str_set(&trans.reward_tags);
        self.out.push('}');
    }

    fn write_stage(&mut self, stage: &QuestStage) {
        self.out.push('{');
        self.out.push_str("\"stage_id\":");
        self.write_str(&stage.stage_id);
        self.out.push_str(",\"kind\":");
        self.write_str(stage.kind.as_str());
        self.out.push_str(",\"title_loc_key\":");
        self.write_str(&stage.title_loc_key);
        self.out.push_str(",\"journal_loc_key\":");
        self.write_str(&stage.journal_loc_key);
        self.out.push_str(",\"objectives\":[");
        for (i, obj) in stage.objectives.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_objective(obj);
        }
        self.out.push_str("],\"transitions\":[");
        for (i, trans) in stage.transitions.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_transition(trans);
        }
        self.out.push_str("],\"required_flags\":");
        self.write_str_set(&stage.required_flags);
        self.out.push_str(",\"forbidden_flags\":");
        self.write_str_set(&stage.forbidden_flags);
        self.out.push_str(",\"set_flags\":");
        self.write_str_set(&stage.set_flags);
        self.out.push_str(",\"clear_flags\":");
        self.write_str_set(&stage.clear_flags);
        self.out.push_str(",\"reward_tags\":");
        self.write_str_set(&stage.reward_tags);
        self.out.push_str(",\"protected_milestone\":");
        self.write_bool(stage.protected_milestone);
        self.out.push_str(",\"tags\":");
        self.write_str_set(&stage.tags);
        self.out.push_str(",\"metadata\":");
        self.write_str_map(&stage.metadata);
        self.out.push('}');
    }

    fn write_quest_record(&mut self, quest: &QuestGraphRecord) {
        self.out.push('{');
        self.out.push_str("\"quest_id\":");
        self.write_str(&quest.quest_id);
        self.out.push_str(",\"title_loc_key\":");
        self.write_str(&quest.title_loc_key);
        self.out.push_str(",\"summary_loc_key\":");
        self.write_str(&quest.summary_loc_key);
        self.out.push_str(",\"protection\":");
        self.write_str(quest.protection.as_str());
        self.out.push_str(",\"entry_stage_id\":");
        self.write_str(&quest.entry_stage_id);
        self.out.push_str(",\"protected_stage_ids\":");
        self.write_str_set(&quest.protected_stage_ids);
        self.out.push_str(",\"prerequisite_quest_ids\":");
        self.write_str_set(&quest.prerequisite_quest_ids);
        self.out.push_str(",\"reward_tags\":");
        self.write_str_set(&quest.reward_tags);
        self.out.push_str(",\"tags\":");
        self.write_str_set(&quest.tags);
        self.out.push_str(",\"metadata\":");
        self.write_str_map(&quest.metadata);
        self.out.push_str(",\"stages\":{");
        for (i, (k, stage)) in quest.stages.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_stage(stage);
        }
        self.out.push_str("}}");
    }

    fn write_snapshot(&mut self, snap: &NarrativeQuestSetSnapshot) {
        self.out.push('{');
        self.out.push_str("\"schema_version\":");
        self.write_u32(snap.schema_version);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&snap.workspace_id);
        self.out.push_str(",\"revision\":");
        self.write_u64(snap.revision);
        self.out.push_str(",\"default_locale\":");
        self.write_str(&snap.default_locale);
        self.out.push_str(",\"quests\":{");
        for (i, (k, q)) in snap.quests.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_quest_record(q);
        }
        self.out.push_str("},\"protected_mainline_quest_ids\":");
        self.write_str_set(&snap.protected_mainline_quest_ids);
        self.out.push_str(",\"snapshot_digest_blake3\":");
        self.write_hex32(&snap.snapshot_digest_blake3);
        self.out.push('}');
    }

    fn write_opt_scalar_delta(&mut self, delta: Option<&NarrativeQuestScalarDelta>) {
        match delta {
            None => self.out.push_str("null"),
            Some(d) => {
                self.out.push_str("{\"before\":");
                self.write_str(&d.before);
                self.out.push_str(",\"after\":");
                self.write_str(&d.after);
                self.out.push('}');
            }
        }
    }

    fn write_stats(&mut self, stats: &NarrativeQuestDeltaStats) {
        self.out.push('{');
        self.out.push_str("\"default_locale_changed\":");
        self.write_bool(stats.default_locale_changed);
        self.out.push_str(",\"added_quests\":");
        self.write_u32(stats.added_quests);
        self.out.push_str(",\"updated_quests\":");
        self.write_u32(stats.updated_quests);
        self.out.push_str(",\"removed_quests\":");
        self.write_u32(stats.removed_quests);
        self.out.push_str(",\"protected_quests_added\":");
        self.write_u32(stats.protected_quests_added);
        self.out.push_str(",\"protected_quests_removed\":");
        self.write_u32(stats.protected_quests_removed);
        self.out.push_str(",\"total_operations\":");
        self.write_u32(stats.total_operations);
        self.out.push('}');
    }

    fn write_quest_delta(&mut self, delta: &NarrativeQuestGraphDelta) {
        self.out.push('{');
        self.out.push_str("\"quest_id\":");
        self.write_str(&delta.quest_id);
        self.out.push_str(",\"op\":");
        match &delta.op {
            NarrativeQuestGraphDeltaOp::Add { after } => {
                self.out.push_str("{\"Add\":{\"after\":");
                self.write_quest_record(after);
                self.out.push_str("}}");
            }
            NarrativeQuestGraphDeltaOp::Update { before, after } => {
                self.out.push_str("{\"Update\":{\"before\":");
                self.write_quest_record(before);
                self.out.push_str(",\"after\":");
                self.write_quest_record(after);
                self.out.push_str("}}");
            }
            NarrativeQuestGraphDeltaOp::Remove { before } => {
                self.out.push_str("{\"Remove\":{\"before\":");
                self.write_quest_record(before);
                self.out.push_str("}}");
            }
        }
        self.out.push('}');
    }

    fn write_patch(&mut self, patch: &NarrativeQuestDeltaPatch) {
        self.out.push('{');
        self.out.push_str("\"schema_version\":");
        self.write_u32(patch.schema_version);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&patch.workspace_id);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(patch.base_revision);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(patch.target_revision);
        self.out.push_str(",\"base_digest_blake3\":");
        self.write_hex32(&patch.base_digest_blake3);
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&patch.target_digest_blake3);
        self.out.push_str(",\"default_locale_delta\":");
        self.write_opt_scalar_delta(patch.default_locale_delta.as_ref());
        self.out.push_str(",\"quest_deltas\":[");
        for (i, d) in patch.quest_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_quest_delta(d);
        }
        self.out.push_str("],\"protected_mainline_quest_deltas\":[");
        for (i, d) in patch.protected_mainline_quest_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"quest_id\":");
            self.write_str(&d.quest_id);
            self.out.push_str(",\"op\":");
            self.write_str(d.op.as_str());
            self.out.push('}');
        }
        self.out.push_str("],\"stats\":");
        self.write_stats(&patch.stats);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&patch.payload_digest_blake3);
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&patch.patch_digest_blake3);
        self.out.push('}');
    }

    fn write_rollback_plan(&mut self, plan: &NarrativeQuestDeltaRollbackPlan) {
        self.out.push('{');
        self.out.push_str("\"schema_version\":");
        self.write_u32(plan.schema_version);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&plan.workspace_id);
        self.out.push_str(",\"from_revision\":");
        self.write_u64(plan.from_revision);
        self.out.push_str(",\"to_revision\":");
        self.write_u64(plan.to_revision);
        self.out.push_str(",\"expected_current_digest_blake3\":");
        self.write_hex32(&plan.expected_current_digest_blake3);
        self.out.push_str(",\"restored_digest_blake3\":");
        self.write_hex32(&plan.restored_digest_blake3);
        self.out.push_str(",\"inverse_patch\":");
        self.write_patch(&plan.inverse_patch);
        self.out.push_str(",\"rollback_digest_blake3\":");
        self.write_hex32(&plan.rollback_digest_blake3);
        self.out.push('}');
    }

    fn write_verification_report(&mut self, report: &NarrativeQuestDeltaVerificationReport) {
        self.out.push('{');
        self.out.push_str("\"schema_version\":");
        self.write_u32(report.schema_version);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&report.workspace_id);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(report.base_revision);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(report.target_revision);
        self.out.push_str(",\"base_digest_blake3\":");
        self.write_hex32(&report.base_digest_blake3);
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&report.target_digest_blake3);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&report.payload_digest_blake3);
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&report.patch_digest_blake3);
        self.out.push_str(",\"idempotent_noop\":");
        self.write_bool(report.idempotent_noop);
        self.out.push_str(",\"stats\":");
        self.write_stats(&report.stats);
        self.out.push_str(",\"report_digest_blake3\":");
        self.write_hex32(&report.report_digest_blake3);
        self.out.push('}');
    }

    fn write_diagnostic_report(&mut self, report: &NarrativeQuestDeltaDiagnosticReport) {
        self.out.push('{');
        self.out.push_str("\"schema_version\":");
        self.write_u32(report.schema_version);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&report.workspace_id);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(report.base_revision);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(report.target_revision);
        self.out.push_str(",\"base_digest_blake3\":");
        self.write_hex32(&report.base_digest_blake3);
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&report.patch_digest_blake3);
        self.out.push_str(",\"passed\":");
        self.write_bool(report.passed);
        self.out.push_str(",\"idempotent_noop\":");
        self.write_bool(report.idempotent_noop);
        self.out.push_str(",\"summary\":{\"error_count\":");
        self.write_u32(report.summary.error_count);
        self.out.push_str(",\"warning_count\":");
        self.write_u32(report.summary.warning_count);
        self.out.push_str(",\"info_count\":");
        self.write_u32(report.summary.info_count);
        self.out.push_str("},\"diagnostics\":[");
        for (i, d) in report.diagnostics.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"severity\":");
            self.write_str(d.severity.as_str());
            self.out.push_str(",\"code\":");
            self.write_str(d.code.as_str());
            self.out.push_str(",\"target_key\":");
            self.write_opt_str(d.target_key.as_deref());
            self.out.push_str(",\"message\":");
            self.write_str(&d.message);
            self.out.push('}');
        }
        self.out.push_str("],\"report_digest_blake3\":");
        self.write_hex32(&report.report_digest_blake3);
        self.out.push('}');
    }

    fn write_conflict_report(&mut self, report: &NarrativeQuestConflictReport) {
        self.out.push('{');
        self.out.push_str("\"schema_version\":");
        self.write_u32(report.schema_version);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&report.workspace_id);
        self.out.push_str(",\"left_patch_digest_blake3\":");
        self.write_hex32(&report.left_patch_digest_blake3);
        self.out.push_str(",\"right_patch_digest_blake3\":");
        self.write_hex32(&report.right_patch_digest_blake3);
        self.out.push_str(",\"is_conflict_free\":");
        self.write_bool(report.is_conflict_free);
        self.out.push_str(",\"conflicts\":[");
        for (i, item) in report.conflicts.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"kind\":");
            self.write_str(item.kind.as_str());
            self.out.push_str(",\"target_key\":");
            self.write_opt_str(item.target_key.as_deref());
            self.out.push_str(",\"detail\":");
            self.write_str(&item.detail);
            self.out.push('}');
        }
        self.out.push_str("],\"report_digest_blake3\":");
        self.write_hex32(&report.report_digest_blake3);
        self.out.push('}');
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn finish(&mut self) -> Result<(), String> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("unexpected trailing content at byte {}", self.pos));
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "expected '{}' at byte {}, found '{}'",
                char::from(expected),
                self.pos,
                char::from(b)
            )),
            None => Err(format!(
                "unexpected EOF waiting for '{}'",
                char::from(expected)
            )),
        }
    }

    fn enter_container(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(format!("JSON nesting depth exceeded {MAX_JSON_DEPTH}"));
        }
        Ok(())
    }

    fn leave_container(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_object<F>(&mut self, mut on_field: F) -> Result<(), String>
    where
        F: FnMut(&mut Self, &str) -> Result<(), String>,
    {
        self.enter_container()?;
        self.expect_byte(b'{')?;
        let mut seen = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.leave_container();
            return Ok(());
        }
        loop {
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(format!("duplicate JSON object key '{key}'"));
            }
            self.expect_byte(b':')?;
            on_field(self, &key)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.leave_container();
                    return Ok(());
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }

    fn parse_array<F>(&mut self, mut on_elem: F) -> Result<(), String>
    where
        F: FnMut(&mut Self) -> Result<(), String>,
    {
        self.enter_container()?;
        self.expect_byte(b'[')?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.leave_container();
            return Ok(());
        }
        loop {
            on_elem(self)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.leave_container();
                    return Ok(());
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "unterminated escape in JSON string".to_owned())?;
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
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| format!("invalid unicode escape \\u{code:04x}"))?;
                            out.push(ch);
                        }
                        other => {
                            return Err(format!("invalid escape '\\{}'", char::from(other)));
                        }
                    }
                }
                b if b < 0x20 => {
                    return Err("unescaped control character in JSON string".to_owned());
                }
                _ => {
                    let start = self.pos - 1;
                    while let Some(&next) = self.bytes.get(self.pos) {
                        if next == b'"' || next == b'\\' || next < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                    out.push_str(slice);
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut val = 0u16;
        for _ in 0..4 {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| "truncated \\uXXXX escape".to_owned())?;
            self.pos += 1;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err("invalid hex digit in \\uXXXX escape".to_owned()),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_bool(&mut self) -> Result<bool, String> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(format!("expected boolean at byte {}", self.pos))
        }
    }

    fn parse_null(&mut self) -> Result<(), String> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(())
        } else {
            Err(format!("expected null at byte {}", self.pos))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        self.skip_ws();
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected unsigned integer at byte {}", self.pos));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in integer".to_owned())?;
        if s.len() > 1 && s.starts_with('0') {
            return Err(format!("leading zeros disallowed in JSON number '{s}'"));
        }
        s.parse::<u64>()
            .map_err(|err| format!("invalid u64 '{s}': {err}"))
    }

    fn parse_u32(&mut self) -> Result<u32, String> {
        let v = self.parse_u64()?;
        u32::try_from(v).map_err(|_| format!("u32 overflow for {v}"))
    }

    fn parse_hex32(&mut self) -> Result<[u8; 32], String> {
        let s = self.parse_string()?;
        decode_hex32(&s)
    }

    fn parse_opt_string(&mut self) -> Result<Option<String>, String> {
        if self.peek() == Some(b'n') {
            self.parse_null()?;
            Ok(None)
        } else {
            Ok(Some(self.parse_string()?))
        }
    }

    fn parse_str_set(&mut self) -> Result<BTreeSet<String>, String> {
        let mut set = BTreeSet::new();
        self.parse_array(|p| {
            let v = p.parse_string()?;
            if !set.insert(v.clone()) {
                return Err(format!("duplicate element '{v}' in JSON set"));
            }
            Ok(())
        })?;
        Ok(set)
    }

    fn parse_str_map(&mut self) -> Result<BTreeMap<String, String>, String> {
        let mut map = BTreeMap::new();
        self.parse_object(|p, key| {
            let val = p.parse_string()?;
            map.insert(key.to_owned(), val);
            Ok(())
        })?;
        Ok(map)
    }

    fn parse_objective(&mut self) -> Result<QuestObjective, String> {
        let mut objective_id = None;
        let mut label_loc_key = None;
        let mut required_count = None;
        let mut optional = None;
        let mut required_flags = None;
        let mut forbidden_flags = None;
        self.parse_object(|p, key| match key {
            "objective_id" => {
                objective_id = Some(p.parse_string()?);
                Ok(())
            }
            "label_loc_key" => {
                label_loc_key = Some(p.parse_string()?);
                Ok(())
            }
            "required_count" => {
                required_count = Some(p.parse_u32()?);
                Ok(())
            }
            "optional" => {
                optional = Some(p.parse_bool()?);
                Ok(())
            }
            "required_flags" => {
                required_flags = Some(p.parse_str_set()?);
                Ok(())
            }
            "forbidden_flags" => {
                forbidden_flags = Some(p.parse_str_set()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in QuestObjective")),
        })?;
        Ok(QuestObjective {
            objective_id: objective_id.ok_or("missing objective_id")?,
            label_loc_key: label_loc_key.ok_or("missing label_loc_key")?,
            required_count: required_count.ok_or("missing required_count")?,
            optional: optional.ok_or("missing optional")?,
            required_flags: required_flags.ok_or("missing required_flags")?,
            forbidden_flags: forbidden_flags.ok_or("missing forbidden_flags")?,
        })
    }

    fn parse_transition(&mut self) -> Result<QuestTransition, String> {
        let mut transition_id = None;
        let mut target_stage_id = None;
        let mut priority = None;
        let mut required_flags = None;
        let mut forbidden_flags = None;
        let mut set_flags = None;
        let mut clear_flags = None;
        let mut reward_tags = None;
        self.parse_object(|p, key| match key {
            "transition_id" => {
                transition_id = Some(p.parse_string()?);
                Ok(())
            }
            "target_stage_id" => {
                target_stage_id = Some(p.parse_string()?);
                Ok(())
            }
            "priority" => {
                priority = Some(p.parse_u32()?);
                Ok(())
            }
            "required_flags" => {
                required_flags = Some(p.parse_str_set()?);
                Ok(())
            }
            "forbidden_flags" => {
                forbidden_flags = Some(p.parse_str_set()?);
                Ok(())
            }
            "set_flags" => {
                set_flags = Some(p.parse_str_set()?);
                Ok(())
            }
            "clear_flags" => {
                clear_flags = Some(p.parse_str_set()?);
                Ok(())
            }
            "reward_tags" => {
                reward_tags = Some(p.parse_str_set()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in QuestTransition")),
        })?;
        Ok(QuestTransition {
            transition_id: transition_id.ok_or("missing transition_id")?,
            target_stage_id: target_stage_id.ok_or("missing target_stage_id")?,
            priority: priority.ok_or("missing priority")?,
            required_flags: required_flags.ok_or("missing required_flags")?,
            forbidden_flags: forbidden_flags.ok_or("missing forbidden_flags")?,
            set_flags: set_flags.ok_or("missing set_flags")?,
            clear_flags: clear_flags.ok_or("missing clear_flags")?,
            reward_tags: reward_tags.ok_or("missing reward_tags")?,
        })
    }

    fn parse_stage(&mut self) -> Result<QuestStage, String> {
        let mut stage_id = None;
        let mut kind = None;
        let mut title_loc_key = None;
        let mut journal_loc_key = None;
        let mut objectives = None;
        let mut transitions = None;
        let mut required_flags = None;
        let mut forbidden_flags = None;
        let mut set_flags = None;
        let mut clear_flags = None;
        let mut reward_tags = None;
        let mut protected_milestone = None;
        let mut tags = None;
        let mut metadata = None;
        self.parse_object(|p, key| match key {
            "stage_id" => {
                stage_id = Some(p.parse_string()?);
                Ok(())
            }
            "kind" => {
                let s = p.parse_string()?;
                kind = Some(QuestStageKind::from_str_strict(&s)?);
                Ok(())
            }
            "title_loc_key" => {
                title_loc_key = Some(p.parse_string()?);
                Ok(())
            }
            "journal_loc_key" => {
                journal_loc_key = Some(p.parse_string()?);
                Ok(())
            }
            "objectives" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    list.push(p2.parse_objective()?);
                    Ok(())
                })?;
                objectives = Some(list);
                Ok(())
            }
            "transitions" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    list.push(p2.parse_transition()?);
                    Ok(())
                })?;
                transitions = Some(list);
                Ok(())
            }
            "required_flags" => {
                required_flags = Some(p.parse_str_set()?);
                Ok(())
            }
            "forbidden_flags" => {
                forbidden_flags = Some(p.parse_str_set()?);
                Ok(())
            }
            "set_flags" => {
                set_flags = Some(p.parse_str_set()?);
                Ok(())
            }
            "clear_flags" => {
                clear_flags = Some(p.parse_str_set()?);
                Ok(())
            }
            "reward_tags" => {
                reward_tags = Some(p.parse_str_set()?);
                Ok(())
            }
            "protected_milestone" => {
                protected_milestone = Some(p.parse_bool()?);
                Ok(())
            }
            "tags" => {
                tags = Some(p.parse_str_set()?);
                Ok(())
            }
            "metadata" => {
                metadata = Some(p.parse_str_map()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in QuestStage")),
        })?;
        Ok(QuestStage {
            stage_id: stage_id.ok_or("missing stage_id")?,
            kind: kind.ok_or("missing kind")?,
            title_loc_key: title_loc_key.ok_or("missing title_loc_key")?,
            journal_loc_key: journal_loc_key.ok_or("missing journal_loc_key")?,
            objectives: objectives.ok_or("missing objectives")?,
            transitions: transitions.ok_or("missing transitions")?,
            required_flags: required_flags.ok_or("missing required_flags")?,
            forbidden_flags: forbidden_flags.ok_or("missing forbidden_flags")?,
            set_flags: set_flags.ok_or("missing set_flags")?,
            clear_flags: clear_flags.ok_or("missing clear_flags")?,
            reward_tags: reward_tags.ok_or("missing reward_tags")?,
            protected_milestone: protected_milestone.ok_or("missing protected_milestone")?,
            tags: tags.ok_or("missing tags")?,
            metadata: metadata.ok_or("missing metadata")?,
        })
    }

    fn parse_quest_record(&mut self) -> Result<QuestGraphRecord, String> {
        let mut quest_id = None;
        let mut title_loc_key = None;
        let mut summary_loc_key = None;
        let mut protection = None;
        let mut entry_stage_id = None;
        let mut protected_stage_ids = None;
        let mut prerequisite_quest_ids = None;
        let mut reward_tags = None;
        let mut tags = None;
        let mut metadata = None;
        let mut stages = None;
        self.parse_object(|p, key| match key {
            "quest_id" => {
                quest_id = Some(p.parse_string()?);
                Ok(())
            }
            "title_loc_key" => {
                title_loc_key = Some(p.parse_string()?);
                Ok(())
            }
            "summary_loc_key" => {
                summary_loc_key = Some(p.parse_string()?);
                Ok(())
            }
            "protection" => {
                let s = p.parse_string()?;
                protection = Some(QuestProtectionPolicy::from_str_strict(&s)?);
                Ok(())
            }
            "entry_stage_id" => {
                entry_stage_id = Some(p.parse_string()?);
                Ok(())
            }
            "protected_stage_ids" => {
                protected_stage_ids = Some(p.parse_str_set()?);
                Ok(())
            }
            "prerequisite_quest_ids" => {
                prerequisite_quest_ids = Some(p.parse_str_set()?);
                Ok(())
            }
            "reward_tags" => {
                reward_tags = Some(p.parse_str_set()?);
                Ok(())
            }
            "tags" => {
                tags = Some(p.parse_str_set()?);
                Ok(())
            }
            "metadata" => {
                metadata = Some(p.parse_str_map()?);
                Ok(())
            }
            "stages" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    map.insert(k.to_owned(), p2.parse_stage()?);
                    Ok(())
                })?;
                stages = Some(map);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in QuestGraphRecord")),
        })?;
        Ok(QuestGraphRecord {
            quest_id: quest_id.ok_or("missing quest_id")?,
            title_loc_key: title_loc_key.ok_or("missing title_loc_key")?,
            summary_loc_key: summary_loc_key.ok_or("missing summary_loc_key")?,
            protection: protection.ok_or("missing protection")?,
            entry_stage_id: entry_stage_id.ok_or("missing entry_stage_id")?,
            protected_stage_ids: protected_stage_ids.ok_or("missing protected_stage_ids")?,
            prerequisite_quest_ids: prerequisite_quest_ids
                .ok_or("missing prerequisite_quest_ids")?,
            reward_tags: reward_tags.ok_or("missing reward_tags")?,
            tags: tags.ok_or("missing tags")?,
            metadata: metadata.ok_or("missing metadata")?,
            stages: stages.ok_or("missing stages")?,
        })
    }

    fn parse_snapshot(&mut self) -> Result<NarrativeQuestSetSnapshot, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut revision = None;
        let mut default_locale = None;
        let mut quests = None;
        let mut protected_mainline_quest_ids = None;
        let mut snapshot_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
                Ok(())
            }
            "revision" => {
                revision = Some(p.parse_u64()?);
                Ok(())
            }
            "default_locale" => {
                default_locale = Some(p.parse_string()?);
                Ok(())
            }
            "quests" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    map.insert(k.to_owned(), p2.parse_quest_record()?);
                    Ok(())
                })?;
                quests = Some(map);
                Ok(())
            }
            "protected_mainline_quest_ids" => {
                protected_mainline_quest_ids = Some(p.parse_str_set()?);
                Ok(())
            }
            "snapshot_digest_blake3" => {
                snapshot_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeQuestSetSnapshot"
            )),
        })?;
        Ok(NarrativeQuestSetSnapshot {
            schema_version: schema_version.ok_or("missing schema_version")?,
            workspace_id: workspace_id.ok_or("missing workspace_id")?,
            revision: revision.ok_or("missing revision")?,
            default_locale: default_locale.ok_or("missing default_locale")?,
            quests: quests.ok_or("missing quests")?,
            protected_mainline_quest_ids: protected_mainline_quest_ids
                .ok_or("missing protected_mainline_quest_ids")?,
            snapshot_digest_blake3: snapshot_digest_blake3
                .ok_or("missing snapshot_digest_blake3")?,
        })
    }

    fn parse_opt_scalar_delta(&mut self) -> Result<Option<NarrativeQuestScalarDelta>, String> {
        if self.peek() == Some(b'n') {
            self.parse_null()?;
            return Ok(None);
        }
        let mut before = None;
        let mut after = None;
        self.parse_object(|p, key| match key {
            "before" => {
                before = Some(p.parse_string()?);
                Ok(())
            }
            "after" => {
                after = Some(p.parse_string()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeQuestScalarDelta"
            )),
        })?;
        Ok(Some(NarrativeQuestScalarDelta {
            before: before.ok_or("missing before")?,
            after: after.ok_or("missing after")?,
        }))
    }

    fn parse_quest_delta_op(&mut self) -> Result<NarrativeQuestGraphDeltaOp, String> {
        let mut op = None;
        self.parse_object(|p, key| {
            if op.is_some() {
                return Err("NarrativeQuestGraphDeltaOp must have exactly one variant".to_owned());
            }
            match key {
                "Add" => {
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "after" => {
                            after = Some(p2.parse_quest_record()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Add")),
                    })?;
                    op = Some(NarrativeQuestGraphDeltaOp::Add {
                        after: Box::new(after.ok_or("missing after in Add")?),
                    });
                    Ok(())
                }
                "Update" => {
                    let mut before = None;
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_quest_record()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p2.parse_quest_record()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Update")),
                    })?;
                    op = Some(NarrativeQuestGraphDeltaOp::Update {
                        before: Box::new(before.ok_or("missing before in Update")?),
                        after: Box::new(after.ok_or("missing after in Update")?),
                    });
                    Ok(())
                }
                "Remove" => {
                    let mut before = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_quest_record()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Remove")),
                    })?;
                    op = Some(NarrativeQuestGraphDeltaOp::Remove {
                        before: Box::new(before.ok_or("missing before in Remove")?),
                    });
                    Ok(())
                }
                other => Err(format!(
                    "unknown NarrativeQuestGraphDeltaOp variant '{other}'"
                )),
            }
        })?;
        op.ok_or_else(|| "empty NarrativeQuestGraphDeltaOp object".to_owned())
    }

    fn parse_quest_delta(&mut self) -> Result<NarrativeQuestGraphDelta, String> {
        let mut quest_id = None;
        let mut op = None;
        self.parse_object(|p, key| match key {
            "quest_id" => {
                quest_id = Some(p.parse_string()?);
                Ok(())
            }
            "op" => {
                op = Some(p.parse_quest_delta_op()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeQuestGraphDelta"
            )),
        })?;
        Ok(NarrativeQuestGraphDelta {
            quest_id: quest_id.ok_or("missing quest_id")?,
            op: op.ok_or("missing op")?,
        })
    }

    fn parse_protected_delta(&mut self) -> Result<NarrativeQuestProtectedDelta, String> {
        let mut quest_id = None;
        let mut op = None;
        self.parse_object(|p, key| match key {
            "quest_id" => {
                quest_id = Some(p.parse_string()?);
                Ok(())
            }
            "op" => {
                let s = p.parse_string()?;
                op = Some(NarrativeQuestProtectedDeltaOp::from_str_strict(&s)?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeQuestProtectedDelta"
            )),
        })?;
        Ok(NarrativeQuestProtectedDelta {
            quest_id: quest_id.ok_or("missing quest_id")?,
            op: op.ok_or("missing op")?,
        })
    }

    fn parse_stats(&mut self) -> Result<NarrativeQuestDeltaStats, String> {
        let mut default_locale_changed = None;
        let mut added_quests = None;
        let mut updated_quests = None;
        let mut removed_quests = None;
        let mut protected_quests_added = None;
        let mut protected_quests_removed = None;
        let mut total_operations = None;
        self.parse_object(|p, key| match key {
            "default_locale_changed" => {
                default_locale_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "added_quests" => {
                added_quests = Some(p.parse_u32()?);
                Ok(())
            }
            "updated_quests" => {
                updated_quests = Some(p.parse_u32()?);
                Ok(())
            }
            "removed_quests" => {
                removed_quests = Some(p.parse_u32()?);
                Ok(())
            }
            "protected_quests_added" => {
                protected_quests_added = Some(p.parse_u32()?);
                Ok(())
            }
            "protected_quests_removed" => {
                protected_quests_removed = Some(p.parse_u32()?);
                Ok(())
            }
            "total_operations" => {
                total_operations = Some(p.parse_u32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeQuestDeltaStats"
            )),
        })?;
        Ok(NarrativeQuestDeltaStats {
            default_locale_changed: default_locale_changed
                .ok_or("missing default_locale_changed")?,
            added_quests: added_quests.ok_or("missing added_quests")?,
            updated_quests: updated_quests.ok_or("missing updated_quests")?,
            removed_quests: removed_quests.ok_or("missing removed_quests")?,
            protected_quests_added: protected_quests_added
                .ok_or("missing protected_quests_added")?,
            protected_quests_removed: protected_quests_removed
                .ok_or("missing protected_quests_removed")?,
            total_operations: total_operations.ok_or("missing total_operations")?,
        })
    }

    fn parse_patch(&mut self) -> Result<NarrativeQuestDeltaPatch, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut target_digest_blake3 = None;
        let mut default_locale_delta = None;
        let mut quest_deltas = None;
        let mut protected_mainline_quest_deltas = None;
        let mut stats = None;
        let mut payload_digest_blake3 = None;
        let mut patch_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
                Ok(())
            }
            "base_revision" => {
                base_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "target_revision" => {
                target_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "base_digest_blake3" => {
                base_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "target_digest_blake3" => {
                target_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "default_locale_delta" => {
                default_locale_delta = Some(p.parse_opt_scalar_delta()?);
                Ok(())
            }
            "quest_deltas" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    list.push(p2.parse_quest_delta()?);
                    Ok(())
                })?;
                quest_deltas = Some(list);
                Ok(())
            }
            "protected_mainline_quest_deltas" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    list.push(p2.parse_protected_delta()?);
                    Ok(())
                })?;
                protected_mainline_quest_deltas = Some(list);
                Ok(())
            }
            "stats" => {
                stats = Some(p.parse_stats()?);
                Ok(())
            }
            "payload_digest_blake3" => {
                payload_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "patch_digest_blake3" => {
                patch_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeQuestDeltaPatch"
            )),
        })?;
        Ok(NarrativeQuestDeltaPatch {
            schema_version: schema_version.ok_or("missing schema_version")?,
            workspace_id: workspace_id.ok_or("missing workspace_id")?,
            base_revision: base_revision.ok_or("missing base_revision")?,
            target_revision: target_revision.ok_or("missing target_revision")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing base_digest_blake3")?,
            target_digest_blake3: target_digest_blake3.ok_or("missing target_digest_blake3")?,
            default_locale_delta: default_locale_delta.ok_or("missing default_locale_delta")?,
            quest_deltas: quest_deltas.ok_or("missing quest_deltas")?,
            protected_mainline_quest_deltas: protected_mainline_quest_deltas
                .ok_or("missing protected_mainline_quest_deltas")?,
            stats: stats.ok_or("missing stats")?,
            payload_digest_blake3: payload_digest_blake3.ok_or("missing payload_digest_blake3")?,
            patch_digest_blake3: patch_digest_blake3.ok_or("missing patch_digest_blake3")?,
        })
    }

    fn parse_rollback_plan(&mut self) -> Result<NarrativeQuestDeltaRollbackPlan, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut from_revision = None;
        let mut to_revision = None;
        let mut expected_current_digest_blake3 = None;
        let mut restored_digest_blake3 = None;
        let mut inverse_patch = None;
        let mut rollback_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
                Ok(())
            }
            "from_revision" => {
                from_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "to_revision" => {
                to_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "expected_current_digest_blake3" => {
                expected_current_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "restored_digest_blake3" => {
                restored_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "inverse_patch" => {
                inverse_patch = Some(p.parse_patch()?);
                Ok(())
            }
            "rollback_digest_blake3" => {
                rollback_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeQuestDeltaRollbackPlan"
            )),
        })?;
        Ok(NarrativeQuestDeltaRollbackPlan {
            schema_version: schema_version.ok_or("missing schema_version")?,
            workspace_id: workspace_id.ok_or("missing workspace_id")?,
            from_revision: from_revision.ok_or("missing from_revision")?,
            to_revision: to_revision.ok_or("missing to_revision")?,
            expected_current_digest_blake3: expected_current_digest_blake3
                .ok_or("missing expected_current_digest_blake3")?,
            restored_digest_blake3: restored_digest_blake3
                .ok_or("missing restored_digest_blake3")?,
            inverse_patch: inverse_patch.ok_or("missing inverse_patch")?,
            rollback_digest_blake3: rollback_digest_blake3
                .ok_or("missing rollback_digest_blake3")?,
        })
    }

    fn parse_verification_report(
        &mut self,
    ) -> Result<NarrativeQuestDeltaVerificationReport, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut target_digest_blake3 = None;
        let mut payload_digest_blake3 = None;
        let mut patch_digest_blake3 = None;
        let mut idempotent_noop = None;
        let mut stats = None;
        let mut report_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
                Ok(())
            }
            "base_revision" => {
                base_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "target_revision" => {
                target_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "base_digest_blake3" => {
                base_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "target_digest_blake3" => {
                target_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "payload_digest_blake3" => {
                payload_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "patch_digest_blake3" => {
                patch_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "idempotent_noop" => {
                idempotent_noop = Some(p.parse_bool()?);
                Ok(())
            }
            "stats" => {
                stats = Some(p.parse_stats()?);
                Ok(())
            }
            "report_digest_blake3" => {
                report_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeQuestDeltaVerificationReport"
            )),
        })?;
        Ok(NarrativeQuestDeltaVerificationReport {
            schema_version: schema_version.ok_or("missing schema_version")?,
            workspace_id: workspace_id.ok_or("missing workspace_id")?,
            base_revision: base_revision.ok_or("missing base_revision")?,
            target_revision: target_revision.ok_or("missing target_revision")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing base_digest_blake3")?,
            target_digest_blake3: target_digest_blake3.ok_or("missing target_digest_blake3")?,
            payload_digest_blake3: payload_digest_blake3.ok_or("missing payload_digest_blake3")?,
            patch_digest_blake3: patch_digest_blake3.ok_or("missing patch_digest_blake3")?,
            idempotent_noop: idempotent_noop.ok_or("missing idempotent_noop")?,
            stats: stats.ok_or("missing stats")?,
            report_digest_blake3: report_digest_blake3.ok_or("missing report_digest_blake3")?,
        })
    }

    fn parse_diagnostic_report(&mut self) -> Result<NarrativeQuestDeltaDiagnosticReport, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut patch_digest_blake3 = None;
        let mut passed = None;
        let mut idempotent_noop = None;
        let mut summary = None;
        let mut diagnostics = None;
        let mut report_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
                Ok(())
            }
            "base_revision" => {
                base_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "target_revision" => {
                target_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "base_digest_blake3" => {
                base_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "patch_digest_blake3" => {
                patch_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "passed" => {
                passed = Some(p.parse_bool()?);
                Ok(())
            }
            "idempotent_noop" => {
                idempotent_noop = Some(p.parse_bool()?);
                Ok(())
            }
            "summary" => {
                let mut error_count = None;
                let mut warning_count = None;
                let mut info_count = None;
                p.parse_object(|p2, k| match k {
                    "error_count" => {
                        error_count = Some(p2.parse_u32()?);
                        Ok(())
                    }
                    "warning_count" => {
                        warning_count = Some(p2.parse_u32()?);
                        Ok(())
                    }
                    "info_count" => {
                        info_count = Some(p2.parse_u32()?);
                        Ok(())
                    }
                    other => Err(format!("unknown field '{other}' in summary")),
                })?;
                summary = Some(NarrativeQuestDeltaDiagnosticSummary {
                    error_count: error_count.ok_or("missing error_count")?,
                    warning_count: warning_count.ok_or("missing warning_count")?,
                    info_count: info_count.ok_or("missing info_count")?,
                });
                Ok(())
            }
            "diagnostics" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    let mut severity = None;
                    let mut code = None;
                    let mut target_key = None;
                    let mut message = None;
                    p2.parse_object(|p3, k| match k {
                        "severity" => {
                            let s = p3.parse_string()?;
                            severity =
                                Some(NarrativeQuestDeltaDiagnosticSeverity::from_str_strict(&s)?);
                            Ok(())
                        }
                        "code" => {
                            let s = p3.parse_string()?;
                            code = Some(NarrativeQuestDeltaDiagnosticCode::from_str_strict(&s)?);
                            Ok(())
                        }
                        "target_key" => {
                            target_key = Some(p3.parse_opt_string()?);
                            Ok(())
                        }
                        "message" => {
                            message = Some(p3.parse_string()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in diagnostic")),
                    })?;
                    list.push(NarrativeQuestDeltaDiagnostic {
                        severity: severity.ok_or("missing severity")?,
                        code: code.ok_or("missing code")?,
                        target_key: target_key.ok_or("missing target_key")?,
                        message: message.ok_or("missing message")?,
                    });
                    Ok(())
                })?;
                diagnostics = Some(list);
                Ok(())
            }
            "report_digest_blake3" => {
                report_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeQuestDeltaDiagnosticReport"
            )),
        })?;
        Ok(NarrativeQuestDeltaDiagnosticReport {
            schema_version: schema_version.ok_or("missing schema_version")?,
            workspace_id: workspace_id.ok_or("missing workspace_id")?,
            base_revision: base_revision.ok_or("missing base_revision")?,
            target_revision: target_revision.ok_or("missing target_revision")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing base_digest_blake3")?,
            patch_digest_blake3: patch_digest_blake3.ok_or("missing patch_digest_blake3")?,
            passed: passed.ok_or("missing passed")?,
            idempotent_noop: idempotent_noop.ok_or("missing idempotent_noop")?,
            summary: summary.ok_or("missing summary")?,
            diagnostics: diagnostics.ok_or("missing diagnostics")?,
            report_digest_blake3: report_digest_blake3.ok_or("missing report_digest_blake3")?,
        })
    }

    fn parse_conflict_report(&mut self) -> Result<NarrativeQuestConflictReport, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut left_patch_digest_blake3 = None;
        let mut right_patch_digest_blake3 = None;
        let mut is_conflict_free = None;
        let mut conflicts = None;
        let mut report_digest_blake3 = None;
        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
                Ok(())
            }
            "left_patch_digest_blake3" => {
                left_patch_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "right_patch_digest_blake3" => {
                right_patch_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "is_conflict_free" => {
                is_conflict_free = Some(p.parse_bool()?);
                Ok(())
            }
            "conflicts" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    let mut kind = None;
                    let mut target_key = None;
                    let mut detail = None;
                    p2.parse_object(|p3, k| match k {
                        "kind" => {
                            let s = p3.parse_string()?;
                            kind = Some(NarrativeQuestConflictKind::from_str_strict(&s)?);
                            Ok(())
                        }
                        "target_key" => {
                            target_key = Some(p3.parse_opt_string()?);
                            Ok(())
                        }
                        "detail" => {
                            detail = Some(p3.parse_string()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in conflict item")),
                    })?;
                    list.push(NarrativeQuestConflictItem {
                        kind: kind.ok_or("missing kind")?,
                        target_key: target_key.ok_or("missing target_key")?,
                        detail: detail.ok_or("missing detail")?,
                    });
                    Ok(())
                })?;
                conflicts = Some(list);
                Ok(())
            }
            "report_digest_blake3" => {
                report_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeQuestConflictReport"
            )),
        })?;
        Ok(NarrativeQuestConflictReport {
            schema_version: schema_version.ok_or("missing schema_version")?,
            workspace_id: workspace_id.ok_or("missing workspace_id")?,
            left_patch_digest_blake3: left_patch_digest_blake3
                .ok_or("missing left_patch_digest_blake3")?,
            right_patch_digest_blake3: right_patch_digest_blake3
                .ok_or("missing right_patch_digest_blake3")?,
            is_conflict_free: is_conflict_free.ok_or("missing is_conflict_free")?,
            conflicts: conflicts.ok_or("missing conflicts")?,
            report_digest_blake3: report_digest_blake3.ok_or("missing report_digest_blake3")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_main_quest() -> QuestGraphRecord {
        let start = QuestStage::new(
            "stage.wake",
            QuestStageKind::Start,
            "quest.main.wake.title",
            "quest.main.wake.journal",
        )
        .with_objective(QuestObjective::new(
            "obj.talk_elder",
            "quest.main.obj.talk_elder",
            1,
        ))
        .with_transition(
            QuestTransition::new("tr.to_boss", "stage.boss", 10).with_set_flag("met_elder"),
        )
        .with_protected_milestone(true);

        let boss = QuestStage::new(
            "stage.boss",
            QuestStageKind::Checkpoint,
            "quest.main.boss.title",
            "quest.main.boss.journal",
        )
        .with_objective(QuestObjective::new(
            "obj.defeat_boss",
            "quest.main.obj.defeat_boss",
            1,
        ))
        .with_transition(
            QuestTransition::new("tr.win", "stage.complete", 1)
                .with_required_flag("met_elder")
                .with_reward_tag("reward:crown"),
        )
        .with_transition(QuestTransition::new("tr.fail", "stage.failed", 2))
        .with_protected_milestone(true);

        let complete = QuestStage::new(
            "stage.complete",
            QuestStageKind::Completed,
            "quest.main.complete.title",
            "quest.main.complete.journal",
        )
        .with_reward_tag("reward:xp_1000");

        let failed = QuestStage::new(
            "stage.failed",
            QuestStageKind::Failed,
            "quest.main.failed.title",
            "quest.main.failed.journal",
        );

        QuestGraphRecord::new(
            "quest.main_01",
            "quest.main.title",
            "quest.main.summary",
            "stage.wake",
        )
        .with_protection(QuestProtectionPolicy::MainlineCore)
        .with_protected_stage("stage.wake")
        .with_stage(start)
        .with_stage(boss)
        .with_stage(complete)
        .with_stage(failed)
    }

    fn sample_side_quest() -> QuestGraphRecord {
        let start = QuestStage::new(
            "stage.start",
            QuestStageKind::Start,
            "quest.side.start.title",
            "quest.side.start.journal",
        )
        .with_objective(QuestObjective::new(
            "obj.collect_herbs",
            "quest.side.obj.herbs",
            5,
        ))
        .with_transition(QuestTransition::new("tr.finish", "stage.done", 1));

        let done = QuestStage::new(
            "stage.done",
            QuestStageKind::Completed,
            "quest.side.done.title",
            "quest.side.done.journal",
        );

        QuestGraphRecord::new(
            "quest.side_herbs",
            "quest.side.title",
            "quest.side.summary",
            "stage.start",
        )
        .with_stage(start)
        .with_stage(done)
    }

    fn sample_v1_snapshot() -> NarrativeQuestSetSnapshot {
        NarrativeQuestSetSnapshot::builder("campaign.act1", 1)
            .default_locale("en-US")
            .quest(sample_main_quest())
            .quest(sample_side_quest())
            .protected_mainline_quest("quest.main_01")
            .build()
            .expect("v1 snapshot")
    }

    #[test]
    fn graph_validation_rejects_missing_entry_dangling_unreachable_dead_end_cycle_and_empty_loc() {
        let mut missing_entry = sample_side_quest();
        missing_entry.entry_stage_id = "stage.nonexistent".to_owned();
        assert!(matches!(
            missing_entry.validate(),
            Err(NarrativeQuestDeltaError::MissingEntryStage { .. })
        ));

        let mut dangling = sample_side_quest();
        dangling
            .stages
            .get_mut("stage.start")
            .expect("start")
            .transitions[0]
            .target_stage_id = "stage.ghost".to_owned();
        assert!(matches!(
            dangling.validate(),
            Err(NarrativeQuestDeltaError::DanglingStageTransition { .. })
        ));

        let mut unreachable = sample_side_quest();
        unreachable.stages.insert(
            "stage.orphan".to_owned(),
            QuestStage::new(
                "stage.orphan",
                QuestStageKind::Completed,
                "quest.side.orphan.title",
                "quest.side.orphan.journal",
            ),
        );
        assert!(matches!(
            unreachable.validate(),
            Err(NarrativeQuestDeltaError::UnreachableStage { .. })
        ));

        let mut dead_end = sample_side_quest();
        dead_end
            .stages
            .get_mut("stage.start")
            .expect("start")
            .transitions
            .clear();
        assert!(matches!(
            dead_end.validate(),
            Err(NarrativeQuestDeltaError::NonTerminalDeadEnd { .. })
        ));

        let loop_a = QuestStage::new(
            "stage.a",
            QuestStageKind::Start,
            "quest.loop.a.title",
            "quest.loop.a.journal",
        )
        .with_transition(QuestTransition::new("tr.ab", "stage.b", 1));
        let loop_b = QuestStage::new(
            "stage.b",
            QuestStageKind::Active,
            "quest.loop.b.title",
            "quest.loop.b.journal",
        )
        .with_transition(QuestTransition::new("tr.ba", "stage.a", 1));
        let no_exit_scc = QuestGraphRecord::new(
            "quest.loop",
            "quest.loop.title",
            "quest.loop.summary",
            "stage.a",
        )
        .with_stage(loop_a)
        .with_stage(loop_b);
        assert!(matches!(
            no_exit_scc.validate(),
            Err(NarrativeQuestDeltaError::NoExitStronglyConnectedCycle { .. })
        ));

        let mut empty_loc = sample_side_quest();
        empty_loc.title_loc_key = "   ".to_owned();
        assert!(matches!(
            empty_loc.validate(),
            Err(NarrativeQuestDeltaError::InvalidLocKey { .. })
        ));
    }

    #[test]
    fn plan_apply_rollback_and_dual_digest_tamper_detection() {
        let v1 = sample_v1_snapshot();
        let mut updated_side = sample_side_quest();
        updated_side.reward_tags.insert("reward:gold_50".to_owned());
        let v2 = NarrativeQuestSetSnapshot::builder("campaign.act1", 2)
            .default_locale("zh-CN")
            .quest(sample_main_quest())
            .quest(updated_side)
            .protected_mainline_quest("quest.main_01")
            .build()
            .expect("v2 snapshot");

        let (patch, rollback) =
            plan_narrative_quest_delta_with_rollback(&v1, &v2).expect("plan with rollback");
        assert!(patch.verify_self_digest());
        assert!(rollback.verify_self_digest());
        assert_eq!(patch.stats.updated_quests, 1);
        assert!(patch.stats.default_locale_changed);

        let mut tampered_payload = patch.clone();
        tampered_payload.payload_digest_blake3[0] ^= 0xff;
        let payload_diag = preflight_narrative_quest_delta(&v1, &tampered_payload);
        assert!(!payload_diag.passed);
        assert!(payload_diag.has_code(NarrativeQuestDeltaDiagnosticCode::PayloadDigestMismatch));
        assert!(payload_diag.has_code(NarrativeQuestDeltaDiagnosticCode::PatchDigestMismatch));

        let mut live = v1.clone();
        let outcome = apply_narrative_quest_delta(&mut live, &patch).expect("apply");
        assert_eq!(live, v2);
        assert_eq!(live.snapshot_digest_blake3, v2.snapshot_digest_blake3);

        let rb_report =
            apply_narrative_quest_delta_rollback(&mut live, &outcome.rollback_plan).expect("rb");
        assert!(rb_report.verify_self_digest());
        assert_eq!(live, v1);
        assert_eq!(live.snapshot_digest_blake3, v1.snapshot_digest_blake3);
    }

    #[test]
    fn json_and_ron_roundtrip_reject_unknown_fields_and_duplicate_keys() {
        let v1 = sample_v1_snapshot();
        let mut buf = String::new();
        v1.to_canonical_ron_into(&mut buf).expect("ron");
        assert!(!buf.contains('\r'));
        assert_eq!(
            NarrativeQuestSetSnapshot::from_ron_str(&buf).expect("parse ron"),
            v1
        );

        v1.to_deterministic_json_into(&mut buf);
        assert!(!buf.contains('\r'));
        assert_eq!(
            NarrativeQuestSetSnapshot::from_json_str(&buf).expect("parse json"),
            v1
        );

        let dup_key = buf.replacen("\"revision\":1,", "\"revision\":1,\"revision\":1,", 1);
        assert!(NarrativeQuestSetSnapshot::from_json_str(&dup_key).is_err());

        let unknown_key = buf.replacen("\"revision\":1,", "\"revision\":1,\"rogue\":true,", 1);
        assert!(NarrativeQuestSetSnapshot::from_json_str(&unknown_key).is_err());
    }
}

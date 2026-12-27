use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_i18n_overlay::{normalize_locale_tag, validate_i18n_key};

pub const NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_NARRATIVE_DIALOGUE_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_NARRATIVE_DIALOGUE_WORKSPACE_ID_LEN: usize = 128;
pub const MAX_NARRATIVE_DIALOGUE_GRAPH_ID_LEN: usize = 64;
pub const MAX_NARRATIVE_DIALOGUE_NODE_ID_LEN: usize = 64;
pub const MAX_NARRATIVE_DIALOGUE_CHOICE_ID_LEN: usize = 64;
pub const MAX_NARRATIVE_DIALOGUE_SPEAKER_ID_LEN: usize = 64;
pub const MAX_NARRATIVE_DIALOGUE_FLAG_ID_LEN: usize = 64;
pub const MAX_NARRATIVE_DIALOGUE_NAME_LEN: usize = 128;
pub const MAX_NARRATIVE_DIALOGUE_DESCRIPTION_LEN: usize = 512;
pub const MAX_NARRATIVE_DIALOGUE_GRAPHS_PER_SET: usize = 128;
pub const MAX_NARRATIVE_DIALOGUE_NODES_PER_GRAPH: usize = 512;
pub const MAX_NARRATIVE_DIALOGUE_CHOICES_PER_NODE: usize = 32;
pub const MAX_NARRATIVE_DIALOGUE_FLAGS_PER_ELEMENT: usize = 32;
pub const MAX_NARRATIVE_DIALOGUE_TAGS: usize = 32;
pub const MAX_NARRATIVE_DIALOGUE_TAG_LEN: usize = 64;
pub const MAX_NARRATIVE_DIALOGUE_METADATA_ENTRIES: usize = 32;
pub const MAX_NARRATIVE_DIALOGUE_METADATA_KEY_LEN: usize = 64;
pub const MAX_NARRATIVE_DIALOGUE_METADATA_VALUE_LEN: usize = 256;

pub const NARRATIVE_DIALOGUE_SET_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-dialogue-set-snapshot:v1\0";
pub const NARRATIVE_DIALOGUE_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-dialogue-delta-payload:v1\0";
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-dialogue-delta-patch:v1\0";
pub const NARRATIVE_DIALOGUE_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-dialogue-delta-rollback:v1\0";
pub const NARRATIVE_DIALOGUE_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-dialogue-delta-verification:v1\0";
pub const NARRATIVE_DIALOGUE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:narrative-dialogue-delta-diagnostic:v1\0";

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
pub enum NarrativeDialogueProtectionPolicy {
    Standard,
    Locked,
    MainlineCore,
}

impl NarrativeDialogueProtectionPolicy {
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

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Standard" => Ok(Self::Standard),
            "Locked" => Ok(Self::Locked),
            "MainlineCore" => Ok(Self::MainlineCore),
            other => Err(format!(
                "unknown NarrativeDialogueProtectionPolicy '{other}'"
            )),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Standard => 1,
            Self::Locked => 2,
            Self::MainlineCore => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeDialogueNodeKind {
    Line,
    Choice,
    Branch,
    Jump,
    End,
}

impl NarrativeDialogueNodeKind {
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

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Line" => Ok(Self::Line),
            "Choice" => Ok(Self::Choice),
            "Branch" => Ok(Self::Branch),
            "Jump" => Ok(Self::Jump),
            "End" => Ok(Self::End),
            other => Err(format!("unknown NarrativeDialogueNodeKind '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Line => 1,
            Self::Choice => 2,
            Self::Branch => 3,
            Self::Jump => 4,
            Self::End => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueChoice {
    pub choice_id: String,
    pub label_loc_key: String,
    pub target_node_id: String,
    pub priority: u32,
    pub required_flags: BTreeSet<String>,
    pub forbidden_flags: BTreeSet<String>,
    pub set_flags: BTreeSet<String>,
    pub clear_flags: BTreeSet<String>,
}

impl NarrativeDialogueChoice {
    pub fn new(
        choice_id: impl Into<String>,
        label_loc_key: impl Into<String>,
        target_node_id: impl Into<String>,
        priority: u32,
    ) -> Self {
        Self {
            choice_id: choice_id.into(),
            label_loc_key: label_loc_key.into(),
            target_node_id: target_node_id.into(),
            priority,
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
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

    pub fn validate(&self) -> Result<(), NarrativeDialogueDeltaError> {
        validate_narrative_dialogue_choice_id(&self.choice_id)?;
        validate_narrative_dialogue_loc_key(&self.label_loc_key)?;
        validate_narrative_dialogue_node_id(&self.target_node_id)?;
        validate_flag_sets(
            &self.choice_id,
            &self.required_flags,
            &self.forbidden_flags,
            &self.set_flags,
            &self.clear_flags,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueNode {
    pub node_id: String,
    pub kind: NarrativeDialogueNodeKind,
    pub speaker_id: Option<String>,
    pub text_loc_key: String,
    pub next_node_id: Option<String>,
    pub choices: Vec<NarrativeDialogueChoice>,
    pub required_flags: BTreeSet<String>,
    pub forbidden_flags: BTreeSet<String>,
    pub set_flags: BTreeSet<String>,
    pub clear_flags: BTreeSet<String>,
    pub protected_mainline: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl NarrativeDialogueNode {
    pub fn new(
        node_id: impl Into<String>,
        kind: NarrativeDialogueNodeKind,
        text_loc_key: impl Into<String>,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            kind,
            speaker_id: None,
            text_loc_key: text_loc_key.into(),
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

    #[must_use]
    pub fn with_speaker(mut self, speaker_id: impl Into<String>) -> Self {
        self.speaker_id = Some(speaker_id.into());
        self
    }

    #[must_use]
    pub fn with_next_node(mut self, next_node_id: impl Into<String>) -> Self {
        self.next_node_id = Some(next_node_id.into());
        self
    }

    #[must_use]
    pub fn with_choice(mut self, choice: NarrativeDialogueChoice) -> Self {
        self.choices.push(choice);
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
    pub const fn with_protected_mainline(mut self, protected: bool) -> Self {
        self.protected_mainline = protected;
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

    pub fn validate(&self) -> Result<(), NarrativeDialogueDeltaError> {
        validate_narrative_dialogue_node_id(&self.node_id)?;
        if let Some(speaker) = &self.speaker_id {
            validate_narrative_dialogue_speaker_id(speaker)?;
        }
        validate_narrative_dialogue_loc_key(&self.text_loc_key)?;
        if let Some(next_id) = &self.next_node_id {
            validate_narrative_dialogue_node_id(next_id)?;
            if next_id == &self.node_id {
                return Err(NarrativeDialogueDeltaError::IllegalChoiceCycle {
                    graph_id: String::new(),
                    node_id: self.node_id.clone(),
                    detail: format!("node '{}' cannot self-loop via next_node_id", self.node_id),
                });
            }
        }
        if self.choices.len() > MAX_NARRATIVE_DIALOGUE_CHOICES_PER_NODE {
            return Err(NarrativeDialogueDeltaError::LimitExceeded {
                field: "node.choices",
                actual: self.choices.len(),
                max_allowed: MAX_NARRATIVE_DIALOGUE_CHOICES_PER_NODE,
            });
        }
        let mut seen_choice_ids = BTreeSet::new();
        for choice in &self.choices {
            choice.validate()?;
            if !seen_choice_ids.insert(choice.choice_id.as_str()) {
                return Err(NarrativeDialogueDeltaError::DuplicateChoiceId {
                    node_id: self.node_id.clone(),
                    choice_id: choice.choice_id.clone(),
                });
            }
            if choice.target_node_id == self.node_id {
                return Err(NarrativeDialogueDeltaError::IllegalChoiceCycle {
                    graph_id: String::new(),
                    node_id: self.node_id.clone(),
                    detail: format!(
                        "choice '{}' on node '{}' directly self-loops",
                        choice.choice_id, self.node_id
                    ),
                });
            }
        }
        match self.kind {
            NarrativeDialogueNodeKind::End => {
                if self.next_node_id.is_some() || !self.choices.is_empty() {
                    return Err(NarrativeDialogueDeltaError::InvalidGraphField {
                        field: "node.kind",
                        detail: format!(
                            "End node '{}' must not declare next_node_id or choices",
                            self.node_id
                        ),
                    });
                }
            }
            NarrativeDialogueNodeKind::Line | NarrativeDialogueNodeKind::Jump => {
                if !self.choices.is_empty() {
                    return Err(NarrativeDialogueDeltaError::InvalidGraphField {
                        field: "node.choices",
                        detail: format!(
                            "{} node '{}' must not declare choices",
                            self.kind.as_str(),
                            self.node_id
                        ),
                    });
                }
                if self.next_node_id.is_none() {
                    return Err(NarrativeDialogueDeltaError::NonTerminalDeadEnd {
                        graph_id: String::new(),
                        node_id: self.node_id.clone(),
                    });
                }
            }
            NarrativeDialogueNodeKind::Choice | NarrativeDialogueNodeKind::Branch => {
                if self.choices.is_empty() {
                    return Err(NarrativeDialogueDeltaError::NonTerminalDeadEnd {
                        graph_id: String::new(),
                        node_id: self.node_id.clone(),
                    });
                }
            }
        }
        validate_flag_sets(
            &self.node_id,
            &self.required_flags,
            &self.forbidden_flags,
            &self.set_flags,
            &self.clear_flags,
        )?;
        validate_tags("node.tags", &self.tags)?;
        validate_metadata("node.metadata", &self.metadata)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueGraphRecord {
    pub graph_id: String,
    pub display_name: String,
    pub description: String,
    pub protection: NarrativeDialogueProtectionPolicy,
    pub entry_node_id: String,
    pub protected_node_ids: BTreeSet<String>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub nodes: BTreeMap<String, NarrativeDialogueNode>,
}

impl NarrativeDialogueGraphRecord {
    pub fn new(
        graph_id: impl Into<String>,
        display_name: impl Into<String>,
        entry_node_id: impl Into<String>,
    ) -> Self {
        Self {
            graph_id: graph_id.into(),
            display_name: display_name.into(),
            description: String::new(),
            protection: NarrativeDialogueProtectionPolicy::Standard,
            entry_node_id: entry_node_id.into(),
            protected_node_ids: BTreeSet::new(),
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            nodes: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    #[must_use]
    pub const fn with_protection(mut self, protection: NarrativeDialogueProtectionPolicy) -> Self {
        self.protection = protection;
        self
    }

    #[must_use]
    pub fn with_protected_node(mut self, node_id: impl Into<String>) -> Self {
        self.protected_node_ids.insert(node_id.into());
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
    pub fn with_node(mut self, node: NarrativeDialogueNode) -> Self {
        self.nodes.insert(node.node_id.clone(), node);
        self
    }

    #[must_use]
    pub fn effective_protected_nodes(&self) -> BTreeSet<String> {
        let mut set = self.protected_node_ids.clone();
        if self.protection.is_protected() {
            set.insert(self.entry_node_id.clone());
        }
        for (id, node) in &self.nodes {
            if node.protected_mainline {
                set.insert(id.clone());
            }
        }
        set
    }

    #[must_use]
    pub fn reachable_node_ids(&self) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        if !self.nodes.contains_key(&self.entry_node_id) {
            return visited;
        }
        let mut queue = VecDeque::new();
        visited.insert(self.entry_node_id.clone());
        queue.push_back(self.entry_node_id.as_str());
        while let Some(curr) = queue.pop_front() {
            if let Some(node) = self.nodes.get(curr) {
                if let Some(next_id) = &node.next_node_id
                    && self.nodes.contains_key(next_id)
                    && visited.insert(next_id.clone())
                {
                    queue.push_back(next_id.as_str());
                }
                for choice in &node.choices {
                    if self.nodes.contains_key(&choice.target_node_id)
                        && visited.insert(choice.target_node_id.clone())
                    {
                        queue.push_back(choice.target_node_id.as_str());
                    }
                }
            }
        }
        visited
    }

    pub fn validate(&self) -> Result<(), NarrativeDialogueDeltaError> {
        validate_narrative_dialogue_graph_id(&self.graph_id)?;
        if self.display_name.is_empty()
            || self.display_name.len() > MAX_NARRATIVE_DIALOGUE_NAME_LEN
            || self.display_name.trim() != self.display_name
            || self.display_name.chars().any(char::is_control)
        {
            return Err(NarrativeDialogueDeltaError::InvalidGraphField {
                field: "graph.display_name",
                detail: format!(
                    "display_name for '{}' must be non-empty, trimmed, <= {MAX_NARRATIVE_DIALOGUE_NAME_LEN} bytes, and contain no control characters",
                    self.graph_id
                ),
            });
        }
        if self.description.len() > MAX_NARRATIVE_DIALOGUE_DESCRIPTION_LEN
            || self.description.trim() != self.description
            || self.description.chars().any(char::is_control)
        {
            return Err(NarrativeDialogueDeltaError::InvalidGraphField {
                field: "graph.description",
                detail: format!(
                    "description for '{}' must be trimmed, <= {MAX_NARRATIVE_DIALOGUE_DESCRIPTION_LEN} bytes, and contain no control characters",
                    self.graph_id
                ),
            });
        }
        validate_narrative_dialogue_node_id(&self.entry_node_id)?;
        validate_tags("graph.tags", &self.tags)?;
        validate_metadata("graph.metadata", &self.metadata)?;
        if self.nodes.is_empty() {
            return Err(NarrativeDialogueDeltaError::MissingEntryNode {
                graph_id: self.graph_id.clone(),
                entry_node_id: self.entry_node_id.clone(),
            });
        }
        if self.nodes.len() > MAX_NARRATIVE_DIALOGUE_NODES_PER_GRAPH {
            return Err(NarrativeDialogueDeltaError::LimitExceeded {
                field: "graph.nodes",
                actual: self.nodes.len(),
                max_allowed: MAX_NARRATIVE_DIALOGUE_NODES_PER_GRAPH,
            });
        }
        if !self.nodes.contains_key(&self.entry_node_id) {
            return Err(NarrativeDialogueDeltaError::MissingEntryNode {
                graph_id: self.graph_id.clone(),
                entry_node_id: self.entry_node_id.clone(),
            });
        }
        for protected_id in &self.protected_node_ids {
            validate_narrative_dialogue_node_id(protected_id)?;
            if !self.nodes.contains_key(protected_id) {
                return Err(NarrativeDialogueDeltaError::DanglingTargetNode {
                    graph_id: self.graph_id.clone(),
                    from_node_id: "protected_node_ids".to_owned(),
                    target_node_id: protected_id.clone(),
                });
            }
        }
        for (key, node) in &self.nodes {
            validate_narrative_dialogue_node_id(key)?;
            if key != &node.node_id {
                return Err(NarrativeDialogueDeltaError::InvalidGraphField {
                    field: "graph.nodes",
                    detail: format!(
                        "map key '{key}' does not match node.node_id '{}'",
                        node.node_id
                    ),
                });
            }
            node.validate().map_err(|err| match err {
                NarrativeDialogueDeltaError::IllegalChoiceCycle {
                    node_id, detail, ..
                } => NarrativeDialogueDeltaError::IllegalChoiceCycle {
                    graph_id: self.graph_id.clone(),
                    node_id,
                    detail,
                },
                NarrativeDialogueDeltaError::NonTerminalDeadEnd { node_id, .. } => {
                    NarrativeDialogueDeltaError::NonTerminalDeadEnd {
                        graph_id: self.graph_id.clone(),
                        node_id,
                    }
                }
                other => other,
            })?;
            if let Some(next_id) = &node.next_node_id
                && !self.nodes.contains_key(next_id)
            {
                return Err(NarrativeDialogueDeltaError::DanglingTargetNode {
                    graph_id: self.graph_id.clone(),
                    from_node_id: node.node_id.clone(),
                    target_node_id: next_id.clone(),
                });
            }
            for choice in &node.choices {
                if !self.nodes.contains_key(&choice.target_node_id) {
                    return Err(NarrativeDialogueDeltaError::DanglingTargetNode {
                        graph_id: self.graph_id.clone(),
                        from_node_id: node.node_id.clone(),
                        target_node_id: choice.target_node_id.clone(),
                    });
                }
            }
        }
        let reachable = self.reachable_node_ids();
        for node_id in self.nodes.keys() {
            if !reachable.contains(node_id) {
                return Err(NarrativeDialogueDeltaError::OrphanUnreachableNode {
                    graph_id: self.graph_id.clone(),
                    node_id: node_id.clone(),
                });
            }
        }
        let can_reach_end = compute_nodes_reaching_end(self);
        for node_id in &reachable {
            if !can_reach_end.contains(node_id.as_str()) {
                return Err(NarrativeDialogueDeltaError::IllegalChoiceCycle {
                    graph_id: self.graph_id.clone(),
                    node_id: node_id.clone(),
                    detail: format!(
                        "node '{node_id}' in graph '{}' cannot reach any End node (infinite loop without exit)",
                        self.graph_id
                    ),
                });
            }
        }
        Ok(())
    }
}

fn compute_nodes_reaching_end(graph: &NarrativeDialogueGraphRecord) -> BTreeSet<&str> {
    let mut rev_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut can_reach = BTreeSet::new();

    for (id, node) in &graph.nodes {
        if node.kind == NarrativeDialogueNodeKind::End {
            can_reach.insert(id.as_str());
            queue.push_back(id.as_str());
        }
        if let Some(next_id) = &node.next_node_id
            && graph.nodes.contains_key(next_id)
        {
            rev_adj
                .entry(next_id.as_str())
                .or_default()
                .push(id.as_str());
        }
        for choice in &node.choices {
            if graph.nodes.contains_key(&choice.target_node_id) {
                rev_adj
                    .entry(choice.target_node_id.as_str())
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
pub struct NarrativeDialogueSetSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub revision: u64,
    pub default_locale: String,
    pub default_graph_id: String,
    pub active_graph_id: String,
    pub graphs: BTreeMap<String, NarrativeDialogueGraphRecord>,
    pub protected_mainline_graph_ids: BTreeSet<String>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct NarrativeDialogueSetSnapshotBuilder {
    workspace_id: String,
    revision: u64,
    default_locale: String,
    default_graph_id: Option<String>,
    active_graph_id: Option<String>,
    graphs: BTreeMap<String, NarrativeDialogueGraphRecord>,
    protected_mainline_graph_ids: BTreeSet<String>,
}

impl NarrativeDialogueSetSnapshotBuilder {
    pub fn new(workspace_id: impl Into<String>, revision: u64) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            revision,
            default_locale: "en-US".to_owned(),
            default_graph_id: None,
            active_graph_id: None,
            graphs: BTreeMap::new(),
            protected_mainline_graph_ids: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn default_locale(mut self, locale: impl Into<String>) -> Self {
        self.default_locale = locale.into();
        self
    }

    #[must_use]
    pub fn default_graph_id(mut self, graph_id: impl Into<String>) -> Self {
        self.default_graph_id = Some(graph_id.into());
        self
    }

    #[must_use]
    pub fn active_graph_id(mut self, graph_id: impl Into<String>) -> Self {
        self.active_graph_id = Some(graph_id.into());
        self
    }

    #[must_use]
    pub fn graph(mut self, record: NarrativeDialogueGraphRecord) -> Self {
        self.graphs.insert(record.graph_id.clone(), record);
        self
    }

    #[must_use]
    pub fn protected_mainline_graph(mut self, graph_id: impl Into<String>) -> Self {
        self.protected_mainline_graph_ids.insert(graph_id.into());
        self
    }

    #[must_use]
    pub fn protected_mainline_graphs(
        mut self,
        graph_ids: impl IntoIterator<Item = String>,
    ) -> Self {
        self.protected_mainline_graph_ids.extend(graph_ids);
        self
    }

    pub fn build(self) -> Result<NarrativeDialogueSetSnapshot, NarrativeDialogueDeltaError> {
        validate_narrative_dialogue_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(NarrativeDialogueDeltaError::InvalidRevision {
                revision: self.revision,
                detail: "snapshot revision must be >= 1".to_owned(),
            });
        }
        validate_canonical_locale(&self.default_locale)?;
        if self.graphs.is_empty() {
            return Err(NarrativeDialogueDeltaError::EmptyGraphSet);
        }
        if self.graphs.len() > MAX_NARRATIVE_DIALOGUE_GRAPHS_PER_SET {
            return Err(NarrativeDialogueDeltaError::LimitExceeded {
                field: "graphs",
                actual: self.graphs.len(),
                max_allowed: MAX_NARRATIVE_DIALOGUE_GRAPHS_PER_SET,
            });
        }
        for (key, record) in &self.graphs {
            validate_narrative_dialogue_graph_id(key)?;
            if key != &record.graph_id {
                return Err(NarrativeDialogueDeltaError::InvalidGraphField {
                    field: "graphs",
                    detail: format!(
                        "map key '{key}' does not match record.graph_id '{}'",
                        record.graph_id
                    ),
                });
            }
            record.validate()?;
        }
        for protected_id in &self.protected_mainline_graph_ids {
            validate_narrative_dialogue_graph_id(protected_id)?;
        }

        let fallback_first = self
            .graphs
            .keys()
            .next()
            .cloned()
            .ok_or(NarrativeDialogueDeltaError::EmptyGraphSet)?;
        let default_graph_id = self.default_graph_id.unwrap_or(fallback_first);
        let active_graph_id = self
            .active_graph_id
            .unwrap_or_else(|| default_graph_id.clone());

        validate_narrative_dialogue_graph_id(&default_graph_id)?;
        validate_narrative_dialogue_graph_id(&active_graph_id)?;
        if !self.graphs.contains_key(&default_graph_id) {
            return Err(NarrativeDialogueDeltaError::DanglingGraphReference {
                role: "default_graph_id",
                graph_id: default_graph_id,
            });
        }
        if !self.graphs.contains_key(&active_graph_id) {
            return Err(NarrativeDialogueDeltaError::DanglingGraphReference {
                role: "active_graph_id",
                graph_id: active_graph_id,
            });
        }

        let mut snapshot = NarrativeDialogueSetSnapshot {
            schema_version: NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            revision: self.revision,
            default_locale: self.default_locale,
            default_graph_id,
            active_graph_id,
            graphs: self.graphs,
            protected_mainline_graph_ids: self.protected_mainline_graph_ids,
            snapshot_digest_blake3: [0u8; 32],
        };
        let mut scratch = Vec::with_capacity(512);
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3_into(&mut scratch);
        Ok(snapshot)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueScalarDelta {
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeDialogueDeltaOpKind {
    Add,
    Update,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeDialogueGraphDeltaOp {
    Add {
        after: NarrativeDialogueGraphRecord,
    },
    Update {
        before: NarrativeDialogueGraphRecord,
        after: NarrativeDialogueGraphRecord,
    },
    Remove {
        before: NarrativeDialogueGraphRecord,
    },
}

impl NarrativeDialogueGraphDeltaOp {
    #[must_use]
    pub const fn kind(&self) -> NarrativeDialogueDeltaOpKind {
        match self {
            Self::Add { .. } => NarrativeDialogueDeltaOpKind::Add,
            Self::Update { .. } => NarrativeDialogueDeltaOpKind::Update,
            Self::Remove { .. } => NarrativeDialogueDeltaOpKind::Remove,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueGraphDelta {
    pub graph_id: String,
    pub op: NarrativeDialogueGraphDeltaOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeDialogueProtectedGraphDeltaOp {
    Add,
    Remove,
}

impl NarrativeDialogueProtectedGraphDeltaOp {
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
            other => Err(format!(
                "unknown NarrativeDialogueProtectedGraphDeltaOp '{other}'"
            )),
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
pub struct NarrativeDialogueProtectedGraphDelta {
    pub graph_id: String,
    pub op: NarrativeDialogueProtectedGraphDeltaOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaStats {
    pub default_locale_changed: bool,
    pub default_graph_changed: bool,
    pub active_graph_changed: bool,
    pub added_graphs: u32,
    pub updated_graphs: u32,
    pub removed_graphs: u32,
    pub protected_graphs_added: u32,
    pub protected_graphs_removed: u32,
    pub total_operations: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaPatch {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    pub default_locale_delta: Option<NarrativeDialogueScalarDelta>,
    pub default_graph_delta: Option<NarrativeDialogueScalarDelta>,
    pub active_graph_delta: Option<NarrativeDialogueScalarDelta>,
    pub graph_deltas: Vec<NarrativeDialogueGraphDelta>,
    pub protected_mainline_graph_deltas: Vec<NarrativeDialogueProtectedGraphDelta>,
    pub stats: NarrativeDialogueDeltaStats,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaRollbackPlan {
    pub schema_version: u32,
    pub workspace_id: String,
    pub from_revision: u64,
    pub to_revision: u64,
    #[serde(with = "hex32_serde")]
    pub expected_current_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub restored_digest_blake3: [u8; 32],
    pub inverse_patch: NarrativeDialogueDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaPreflightOptions {
    pub allow_locked_graph_mutation: bool,
    pub allow_protected_mainline_node_removal: bool,
    pub allow_protected_mainline_policy_change: bool,
    pub allow_noop_patch: bool,
    pub require_strictly_increasing_revision: bool,
    pub approved_locked_graph_ids: BTreeSet<String>,
    pub approved_protected_node_ids: BTreeSet<String>,
}

impl Default for NarrativeDialogueDeltaPreflightOptions {
    fn default() -> Self {
        Self {
            allow_locked_graph_mutation: false,
            allow_protected_mainline_node_removal: false,
            allow_protected_mainline_policy_change: false,
            allow_noop_patch: true,
            require_strictly_increasing_revision: true,
            approved_locked_graph_ids: BTreeSet::new(),
            approved_protected_node_ids: BTreeSet::new(),
        }
    }
}

impl NarrativeDialogueDeltaPreflightOptions {
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_locked_graph_mutation: true,
            allow_protected_mainline_node_removal: true,
            allow_protected_mainline_policy_change: true,
            allow_noop_patch: true,
            require_strictly_increasing_revision: false,
            approved_locked_graph_ids: BTreeSet::new(),
            approved_protected_node_ids: BTreeSet::new(),
        }
    }

    fn is_locked_graph_approved(&self, graph_id: &str) -> bool {
        self.allow_locked_graph_mutation || self.approved_locked_graph_ids.contains(graph_id)
    }

    fn is_protected_node_approved(&self, graph_id: &str, node_id: &str) -> bool {
        self.allow_protected_mainline_node_removal
            || self.approved_protected_node_ids.contains(node_id)
            || self
                .approved_protected_node_ids
                .contains(&format!("{graph_id}::{node_id}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeDialogueDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl NarrativeDialogueDeltaDiagnosticSeverity {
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
                "unknown NarrativeDialogueDeltaDiagnosticSeverity '{other}'"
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
pub enum NarrativeDialogueDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidWorkspaceId,
    WorkspaceIdMismatch,
    InvalidLocale,
    InvalidGraphId,
    InvalidNodeId,
    InvalidChoiceId,
    InvalidFlagId,
    InvalidSpeakerId,
    InvalidLocKey,
    InvalidGraphField,
    InvalidRevision,
    RevisionDrift,
    SnapshotDigestMismatch,
    BaseDigestDrift,
    PayloadDigestMismatch,
    PatchDigestMismatch,
    TargetDigestMismatch,
    DanglingDefaultGraph,
    DanglingActiveGraph,
    EmptyGraphSet,
    MissingEntryNode,
    DanglingTargetNode,
    OrphanUnreachableNode,
    NonTerminalDeadEnd,
    IllegalChoiceCycle,
    ContradictoryFlagCondition,
    DuplicateChoiceId,
    LockedGraphMutationDenied,
    ProtectedMainlineNodeRemovalDenied,
    ProtectedMainlinePolicyMutationDenied,
    MissingTargetForRemoval,
    MissingTargetForUpdate,
    DuplicateTargetOnAdd,
    BeforeStateMismatch,
    UnsortedOrDuplicateDelta,
    StatsMismatch,
    NoOpPatchDisallowed,
    LimitExceeded,
}

impl NarrativeDialogueDeltaDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidWorkspaceId => "InvalidWorkspaceId",
            Self::WorkspaceIdMismatch => "WorkspaceIdMismatch",
            Self::InvalidLocale => "InvalidLocale",
            Self::InvalidGraphId => "InvalidGraphId",
            Self::InvalidNodeId => "InvalidNodeId",
            Self::InvalidChoiceId => "InvalidChoiceId",
            Self::InvalidFlagId => "InvalidFlagId",
            Self::InvalidSpeakerId => "InvalidSpeakerId",
            Self::InvalidLocKey => "InvalidLocKey",
            Self::InvalidGraphField => "InvalidGraphField",
            Self::InvalidRevision => "InvalidRevision",
            Self::RevisionDrift => "RevisionDrift",
            Self::SnapshotDigestMismatch => "SnapshotDigestMismatch",
            Self::BaseDigestDrift => "BaseDigestDrift",
            Self::PayloadDigestMismatch => "PayloadDigestMismatch",
            Self::PatchDigestMismatch => "PatchDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::DanglingDefaultGraph => "DanglingDefaultGraph",
            Self::DanglingActiveGraph => "DanglingActiveGraph",
            Self::EmptyGraphSet => "EmptyGraphSet",
            Self::MissingEntryNode => "MissingEntryNode",
            Self::DanglingTargetNode => "DanglingTargetNode",
            Self::OrphanUnreachableNode => "OrphanUnreachableNode",
            Self::NonTerminalDeadEnd => "NonTerminalDeadEnd",
            Self::IllegalChoiceCycle => "IllegalChoiceCycle",
            Self::ContradictoryFlagCondition => "ContradictoryFlagCondition",
            Self::DuplicateChoiceId => "DuplicateChoiceId",
            Self::LockedGraphMutationDenied => "LockedGraphMutationDenied",
            Self::ProtectedMainlineNodeRemovalDenied => "ProtectedMainlineNodeRemovalDenied",
            Self::ProtectedMainlinePolicyMutationDenied => "ProtectedMainlinePolicyMutationDenied",
            Self::MissingTargetForRemoval => "MissingTargetForRemoval",
            Self::MissingTargetForUpdate => "MissingTargetForUpdate",
            Self::DuplicateTargetOnAdd => "DuplicateTargetOnAdd",
            Self::BeforeStateMismatch => "BeforeStateMismatch",
            Self::UnsortedOrDuplicateDelta => "UnsortedOrDuplicateDelta",
            Self::StatsMismatch => "StatsMismatch",
            Self::NoOpPatchDisallowed => "NoOpPatchDisallowed",
            Self::LimitExceeded => "LimitExceeded",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "UnsupportedSchemaVersion" => Ok(Self::UnsupportedSchemaVersion),
            "InvalidWorkspaceId" => Ok(Self::InvalidWorkspaceId),
            "WorkspaceIdMismatch" => Ok(Self::WorkspaceIdMismatch),
            "InvalidLocale" => Ok(Self::InvalidLocale),
            "InvalidGraphId" => Ok(Self::InvalidGraphId),
            "InvalidNodeId" => Ok(Self::InvalidNodeId),
            "InvalidChoiceId" => Ok(Self::InvalidChoiceId),
            "InvalidFlagId" => Ok(Self::InvalidFlagId),
            "InvalidSpeakerId" => Ok(Self::InvalidSpeakerId),
            "InvalidLocKey" => Ok(Self::InvalidLocKey),
            "InvalidGraphField" => Ok(Self::InvalidGraphField),
            "InvalidRevision" => Ok(Self::InvalidRevision),
            "RevisionDrift" => Ok(Self::RevisionDrift),
            "SnapshotDigestMismatch" => Ok(Self::SnapshotDigestMismatch),
            "BaseDigestDrift" => Ok(Self::BaseDigestDrift),
            "PayloadDigestMismatch" => Ok(Self::PayloadDigestMismatch),
            "PatchDigestMismatch" => Ok(Self::PatchDigestMismatch),
            "TargetDigestMismatch" => Ok(Self::TargetDigestMismatch),
            "DanglingDefaultGraph" => Ok(Self::DanglingDefaultGraph),
            "DanglingActiveGraph" => Ok(Self::DanglingActiveGraph),
            "EmptyGraphSet" => Ok(Self::EmptyGraphSet),
            "MissingEntryNode" => Ok(Self::MissingEntryNode),
            "DanglingTargetNode" => Ok(Self::DanglingTargetNode),
            "OrphanUnreachableNode" => Ok(Self::OrphanUnreachableNode),
            "NonTerminalDeadEnd" => Ok(Self::NonTerminalDeadEnd),
            "IllegalChoiceCycle" => Ok(Self::IllegalChoiceCycle),
            "ContradictoryFlagCondition" => Ok(Self::ContradictoryFlagCondition),
            "DuplicateChoiceId" => Ok(Self::DuplicateChoiceId),
            "LockedGraphMutationDenied" => Ok(Self::LockedGraphMutationDenied),
            "ProtectedMainlineNodeRemovalDenied" => Ok(Self::ProtectedMainlineNodeRemovalDenied),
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
            "LimitExceeded" => Ok(Self::LimitExceeded),
            other => Err(format!(
                "unknown NarrativeDialogueDeltaDiagnosticCode '{other}'"
            )),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidWorkspaceId => 2,
            Self::WorkspaceIdMismatch => 3,
            Self::InvalidLocale => 4,
            Self::InvalidGraphId => 5,
            Self::InvalidNodeId => 6,
            Self::InvalidChoiceId => 7,
            Self::InvalidFlagId => 8,
            Self::InvalidSpeakerId => 9,
            Self::InvalidLocKey => 10,
            Self::InvalidGraphField => 11,
            Self::InvalidRevision => 12,
            Self::RevisionDrift => 13,
            Self::SnapshotDigestMismatch => 14,
            Self::BaseDigestDrift => 15,
            Self::PayloadDigestMismatch => 16,
            Self::PatchDigestMismatch => 17,
            Self::TargetDigestMismatch => 18,
            Self::DanglingDefaultGraph => 19,
            Self::DanglingActiveGraph => 20,
            Self::EmptyGraphSet => 21,
            Self::MissingEntryNode => 22,
            Self::DanglingTargetNode => 23,
            Self::OrphanUnreachableNode => 24,
            Self::NonTerminalDeadEnd => 25,
            Self::IllegalChoiceCycle => 26,
            Self::ContradictoryFlagCondition => 27,
            Self::DuplicateChoiceId => 28,
            Self::LockedGraphMutationDenied => 29,
            Self::ProtectedMainlineNodeRemovalDenied => 30,
            Self::ProtectedMainlinePolicyMutationDenied => 31,
            Self::MissingTargetForRemoval => 32,
            Self::MissingTargetForUpdate => 33,
            Self::DuplicateTargetOnAdd => 34,
            Self::BeforeStateMismatch => 35,
            Self::UnsortedOrDuplicateDelta => 36,
            Self::StatsMismatch => 37,
            Self::NoOpPatchDisallowed => 38,
            Self::LimitExceeded => 39,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaDiagnostic {
    pub severity: NarrativeDialogueDeltaDiagnosticSeverity,
    pub code: NarrativeDialogueDeltaDiagnosticCode,
    pub target_key: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaDiagnosticSummary {
    pub error_count: u32,
    pub warning_count: u32,
    pub info_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaDiagnosticReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub passed: bool,
    pub summary: NarrativeDialogueDeltaDiagnosticSummary,
    pub diagnostics: Vec<NarrativeDialogueDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueDeltaVerificationReport {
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
    pub stats: NarrativeDialogueDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaApplyOutcome {
    pub applied_snapshot: NarrativeDialogueSetSnapshot,
    pub rollback_plan: NarrativeDialogueDeltaRollbackPlan,
    pub verification_report: NarrativeDialogueDeltaVerificationReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeDialogueDeltaError {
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
    InvalidGraphId {
        graph_id: String,
        detail: String,
    },
    InvalidNodeId {
        node_id: String,
        detail: String,
    },
    InvalidChoiceId {
        choice_id: String,
        detail: String,
    },
    InvalidFlagId {
        flag_id: String,
        detail: String,
    },
    InvalidSpeakerId {
        speaker_id: String,
        detail: String,
    },
    InvalidLocKey {
        loc_key: String,
        detail: String,
    },
    InvalidGraphField {
        field: &'static str,
        detail: String,
    },
    InvalidRevision {
        revision: u64,
        detail: String,
    },
    EmptyGraphSet,
    DanglingGraphReference {
        role: &'static str,
        graph_id: String,
    },
    MissingEntryNode {
        graph_id: String,
        entry_node_id: String,
    },
    DanglingTargetNode {
        graph_id: String,
        from_node_id: String,
        target_node_id: String,
    },
    OrphanUnreachableNode {
        graph_id: String,
        node_id: String,
    },
    NonTerminalDeadEnd {
        graph_id: String,
        node_id: String,
    },
    IllegalChoiceCycle {
        graph_id: String,
        node_id: String,
        detail: String,
    },
    ContradictoryFlagCondition {
        subject: String,
        flag_id: String,
        detail: String,
    },
    DuplicateChoiceId {
        node_id: String,
        choice_id: String,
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
        report: Box<NarrativeDialogueDeltaDiagnosticReport>,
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

impl fmt::Display for NarrativeDialogueDeltaError {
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
            Self::InvalidGraphId { graph_id, detail } => {
                write!(f, "invalid graph_id '{graph_id}': {detail}")
            }
            Self::InvalidNodeId { node_id, detail } => {
                write!(f, "invalid node_id '{node_id}': {detail}")
            }
            Self::InvalidChoiceId { choice_id, detail } => {
                write!(f, "invalid choice_id '{choice_id}': {detail}")
            }
            Self::InvalidFlagId { flag_id, detail } => {
                write!(f, "invalid flag_id '{flag_id}': {detail}")
            }
            Self::InvalidSpeakerId { speaker_id, detail } => {
                write!(f, "invalid speaker_id '{speaker_id}': {detail}")
            }
            Self::InvalidLocKey { loc_key, detail } => {
                write!(f, "invalid localization key '{loc_key}': {detail}")
            }
            Self::InvalidGraphField { field, detail } => {
                write!(f, "invalid field '{field}': {detail}")
            }
            Self::InvalidRevision { revision, detail } => {
                write!(f, "invalid revision {revision}: {detail}")
            }
            Self::EmptyGraphSet => {
                write!(f, "narrative dialogue set must contain at least one graph")
            }
            Self::DanglingGraphReference { role, graph_id } => {
                write!(
                    f,
                    "dangling {role} reference to missing dialogue graph '{graph_id}'"
                )
            }
            Self::MissingEntryNode {
                graph_id,
                entry_node_id,
            } => write!(
                f,
                "dialogue graph '{graph_id}' missing entry node '{entry_node_id}'"
            ),
            Self::DanglingTargetNode {
                graph_id,
                from_node_id,
                target_node_id,
            } => write!(
                f,
                "dangling target node '{target_node_id}' referenced from '{from_node_id}' in graph '{graph_id}'"
            ),
            Self::OrphanUnreachableNode { graph_id, node_id } => write!(
                f,
                "orphan unreachable node '{node_id}' in dialogue graph '{graph_id}'"
            ),
            Self::NonTerminalDeadEnd { graph_id, node_id } => write!(
                f,
                "non-terminal dead-end node '{node_id}' in dialogue graph '{graph_id}'"
            ),
            Self::IllegalChoiceCycle {
                graph_id,
                node_id,
                detail,
            } => write!(
                f,
                "illegal dialogue cycle at '{node_id}' in graph '{graph_id}': {detail}"
            ),
            Self::ContradictoryFlagCondition {
                subject,
                flag_id,
                detail,
            } => write!(f, "contradictory flag '{flag_id}' on '{subject}': {detail}"),
            Self::DuplicateChoiceId { node_id, choice_id } => write!(
                f,
                "duplicate choice_id '{choice_id}' inside node '{node_id}'"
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
                "narrative dialogue delta preflight failed with {} error(s) for workspace '{}'",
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

impl std::error::Error for NarrativeDialogueDeltaError {}

impl From<NarrativeDialogueDeltaError> for AssetError {
    fn from(value: NarrativeDialogueDeltaError) -> Self {
        AssetError::Serialize {
            message: value.to_string(),
        }
    }
}

pub fn validate_narrative_dialogue_workspace_id(
    workspace_id: &str,
) -> Result<(), NarrativeDialogueDeltaError> {
    if workspace_id.is_empty() || workspace_id.len() > MAX_NARRATIVE_DIALOGUE_WORKSPACE_ID_LEN {
        return Err(NarrativeDialogueDeltaError::InvalidWorkspaceId {
            workspace_id: workspace_id.to_owned(),
            detail: format!("length must be in 1..={MAX_NARRATIVE_DIALOGUE_WORKSPACE_ID_LEN}"),
        });
    }
    if workspace_id.starts_with('.') || workspace_id.ends_with('.') || workspace_id.contains("..") {
        return Err(NarrativeDialogueDeltaError::InvalidWorkspaceId {
            workspace_id: workspace_id.to_owned(),
            detail: "must not start/end with '.' or contain '..'".to_owned(),
        });
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(NarrativeDialogueDeltaError::InvalidWorkspaceId {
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

pub fn validate_narrative_dialogue_graph_id(
    graph_id: &str,
) -> Result<(), NarrativeDialogueDeltaError> {
    validate_lower_dotted_id(graph_id, MAX_NARRATIVE_DIALOGUE_GRAPH_ID_LEN).map_err(|detail| {
        NarrativeDialogueDeltaError::InvalidGraphId {
            graph_id: graph_id.to_owned(),
            detail,
        }
    })
}

pub fn validate_narrative_dialogue_node_id(
    node_id: &str,
) -> Result<(), NarrativeDialogueDeltaError> {
    validate_lower_dotted_id(node_id, MAX_NARRATIVE_DIALOGUE_NODE_ID_LEN).map_err(|detail| {
        NarrativeDialogueDeltaError::InvalidNodeId {
            node_id: node_id.to_owned(),
            detail,
        }
    })
}

pub fn validate_narrative_dialogue_choice_id(
    choice_id: &str,
) -> Result<(), NarrativeDialogueDeltaError> {
    validate_lower_dotted_id(choice_id, MAX_NARRATIVE_DIALOGUE_CHOICE_ID_LEN).map_err(|detail| {
        NarrativeDialogueDeltaError::InvalidChoiceId {
            choice_id: choice_id.to_owned(),
            detail,
        }
    })
}

pub fn validate_narrative_dialogue_flag_id(
    flag_id: &str,
) -> Result<(), NarrativeDialogueDeltaError> {
    validate_lower_dotted_id(flag_id, MAX_NARRATIVE_DIALOGUE_FLAG_ID_LEN).map_err(|detail| {
        NarrativeDialogueDeltaError::InvalidFlagId {
            flag_id: flag_id.to_owned(),
            detail,
        }
    })
}

pub fn validate_narrative_dialogue_speaker_id(
    speaker_id: &str,
) -> Result<(), NarrativeDialogueDeltaError> {
    validate_lower_dotted_id(speaker_id, MAX_NARRATIVE_DIALOGUE_SPEAKER_ID_LEN).map_err(|detail| {
        NarrativeDialogueDeltaError::InvalidSpeakerId {
            speaker_id: speaker_id.to_owned(),
            detail,
        }
    })
}

pub fn validate_narrative_dialogue_loc_key(
    loc_key: &str,
) -> Result<(), NarrativeDialogueDeltaError> {
    let trimmed = loc_key.trim();
    validate_i18n_key(trimmed).map_err(|err| NarrativeDialogueDeltaError::InvalidLocKey {
        loc_key: loc_key.to_owned(),
        detail: err.to_string(),
    })?;
    if trimmed != loc_key {
        return Err(NarrativeDialogueDeltaError::InvalidLocKey {
            loc_key: loc_key.to_owned(),
            detail: format!("expected trimmed canonical loc_key '{trimmed}'"),
        });
    }
    Ok(())
}

fn validate_canonical_locale(raw: &str) -> Result<(), NarrativeDialogueDeltaError> {
    let normalized =
        normalize_locale_tag(raw).map_err(|err| NarrativeDialogueDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            detail: err.to_string(),
        })?;
    if normalized != raw {
        return Err(NarrativeDialogueDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            detail: format!("expected canonical locale '{normalized}'"),
        });
    }
    Ok(())
}

fn validate_flag_sets(
    subject: &str,
    required: &BTreeSet<String>,
    forbidden: &BTreeSet<String>,
    set_flags: &BTreeSet<String>,
    clear_flags: &BTreeSet<String>,
) -> Result<(), NarrativeDialogueDeltaError> {
    for (field, set) in [
        ("required_flags", required),
        ("forbidden_flags", forbidden),
        ("set_flags", set_flags),
        ("clear_flags", clear_flags),
    ] {
        if set.len() > MAX_NARRATIVE_DIALOGUE_FLAGS_PER_ELEMENT {
            return Err(NarrativeDialogueDeltaError::LimitExceeded {
                field,
                actual: set.len(),
                max_allowed: MAX_NARRATIVE_DIALOGUE_FLAGS_PER_ELEMENT,
            });
        }
        for flag in set {
            validate_narrative_dialogue_flag_id(flag)?;
        }
    }
    for flag in required {
        if forbidden.contains(flag) {
            return Err(NarrativeDialogueDeltaError::ContradictoryFlagCondition {
                subject: subject.to_owned(),
                flag_id: flag.clone(),
                detail: "flag appears in both required_flags and forbidden_flags".to_owned(),
            });
        }
    }
    for flag in set_flags {
        if clear_flags.contains(flag) {
            return Err(NarrativeDialogueDeltaError::ContradictoryFlagCondition {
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
) -> Result<(), NarrativeDialogueDeltaError> {
    if tags.len() > MAX_NARRATIVE_DIALOGUE_TAGS {
        return Err(NarrativeDialogueDeltaError::LimitExceeded {
            field,
            actual: tags.len(),
            max_allowed: MAX_NARRATIVE_DIALOGUE_TAGS,
        });
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_NARRATIVE_DIALOGUE_TAG_LEN
            || tag.trim() != tag
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(NarrativeDialogueDeltaError::InvalidGraphField {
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
) -> Result<(), NarrativeDialogueDeltaError> {
    if metadata.len() > MAX_NARRATIVE_DIALOGUE_METADATA_ENTRIES {
        return Err(NarrativeDialogueDeltaError::LimitExceeded {
            field,
            actual: metadata.len(),
            max_allowed: MAX_NARRATIVE_DIALOGUE_METADATA_ENTRIES,
        });
    }
    for (k, v) in metadata {
        if k.is_empty()
            || k.len() > MAX_NARRATIVE_DIALOGUE_METADATA_KEY_LEN
            || k.trim() != k
            || k.chars().any(char::is_control)
        {
            return Err(NarrativeDialogueDeltaError::InvalidGraphField {
                field,
                detail: format!("invalid metadata key '{k}'"),
            });
        }
        if v.len() > MAX_NARRATIVE_DIALOGUE_METADATA_VALUE_LEN
            || v.trim() != v
            || v.chars().any(char::is_control)
        {
            return Err(NarrativeDialogueDeltaError::InvalidGraphField {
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

fn encode_choice(out: &mut Vec<u8>, choice: &NarrativeDialogueChoice) {
    push_str(out, &choice.choice_id);
    push_str(out, &choice.label_loc_key);
    push_str(out, &choice.target_node_id);
    push_u32(out, choice.priority);
    push_str_set(out, &choice.required_flags);
    push_str_set(out, &choice.forbidden_flags);
    push_str_set(out, &choice.set_flags);
    push_str_set(out, &choice.clear_flags);
}

fn encode_node(out: &mut Vec<u8>, node: &NarrativeDialogueNode) {
    push_str(out, &node.node_id);
    push_u8(out, node.kind.tag_byte());
    push_opt_str(out, node.speaker_id.as_deref());
    push_str(out, &node.text_loc_key);
    push_opt_str(out, node.next_node_id.as_deref());
    push_u32(out, u32::try_from(node.choices.len()).unwrap_or(u32::MAX));
    for choice in &node.choices {
        encode_choice(out, choice);
    }
    push_str_set(out, &node.required_flags);
    push_str_set(out, &node.forbidden_flags);
    push_str_set(out, &node.set_flags);
    push_str_set(out, &node.clear_flags);
    push_bool(out, node.protected_mainline);
    push_str_set(out, &node.tags);
    push_str_map(out, &node.metadata);
}

fn encode_graph_record(out: &mut Vec<u8>, record: &NarrativeDialogueGraphRecord) {
    push_str(out, &record.graph_id);
    push_str(out, &record.display_name);
    push_str(out, &record.description);
    push_u8(out, record.protection.tag_byte());
    push_str(out, &record.entry_node_id);
    push_str_set(out, &record.protected_node_ids);
    push_str_set(out, &record.tags);
    push_str_map(out, &record.metadata);
    push_u32(out, u32::try_from(record.nodes.len()).unwrap_or(u32::MAX));
    for (id, node) in &record.nodes {
        push_str(out, id);
        encode_node(out, node);
    }
}

fn encode_stats(out: &mut Vec<u8>, stats: &NarrativeDialogueDeltaStats) {
    push_bool(out, stats.default_locale_changed);
    push_bool(out, stats.default_graph_changed);
    push_bool(out, stats.active_graph_changed);
    push_u32(out, stats.added_graphs);
    push_u32(out, stats.updated_graphs);
    push_u32(out, stats.removed_graphs);
    push_u32(out, stats.protected_graphs_added);
    push_u32(out, stats.protected_graphs_removed);
    push_u32(out, stats.total_operations);
}

fn encode_opt_scalar_delta(out: &mut Vec<u8>, delta: Option<&NarrativeDialogueScalarDelta>) {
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
) -> Result<(), NarrativeDialogueDeltaError> {
    out.clear();
    let rendered = ron::ser::to_string_pretty(value, canonical_ron_config()).map_err(|err| {
        NarrativeDialogueDeltaError::Serialize {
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

fn check_payload_size(raw: &str) -> Result<(), NarrativeDialogueDeltaError> {
    if raw.len() > MAX_NARRATIVE_DIALOGUE_DELTA_BYTES {
        return Err(NarrativeDialogueDeltaError::PayloadTooLarge {
            max_bytes: MAX_NARRATIVE_DIALOGUE_DELTA_BYTES,
            actual_bytes: raw.len(),
        });
    }
    Ok(())
}

impl NarrativeDialogueSetSnapshot {
    #[must_use]
    pub fn builder(
        workspace_id: impl Into<String>,
        revision: u64,
    ) -> NarrativeDialogueSetSnapshotBuilder {
        NarrativeDialogueSetSnapshotBuilder::new(workspace_id, revision)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.revision);
        push_str(out, &self.default_locale);
        push_str(out, &self.default_graph_id);
        push_str(out, &self.active_graph_id);
        push_u32(out, u32::try_from(self.graphs.len()).unwrap_or(u32::MAX));
        for (id, record) in &self.graphs {
            push_str(out, id);
            encode_graph_record(out, record);
        }
        push_str_set(out, &self.protected_mainline_graph_ids);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(NARRATIVE_DIALOGUE_SET_SNAPSHOT_DIGEST_DOMAIN, scratch)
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

    #[must_use]
    pub fn active_graph(&self) -> Option<&NarrativeDialogueGraphRecord> {
        self.graphs.get(&self.active_graph_id)
    }

    #[must_use]
    pub fn default_graph(&self) -> Option<&NarrativeDialogueGraphRecord> {
        self.graphs.get(&self.default_graph_id)
    }

    pub fn validate_integrity(&self) -> Result<(), NarrativeDialogueDeltaError> {
        if self.schema_version != NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION {
            return Err(NarrativeDialogueDeltaError::UnsupportedSchemaVersion {
                kind: "NarrativeDialogueSetSnapshot",
                expected: NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_narrative_dialogue_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(NarrativeDialogueDeltaError::InvalidRevision {
                revision: self.revision,
                detail: "snapshot revision must be >= 1".to_owned(),
            });
        }
        validate_canonical_locale(&self.default_locale)?;
        if self.graphs.is_empty() {
            return Err(NarrativeDialogueDeltaError::EmptyGraphSet);
        }
        if self.graphs.len() > MAX_NARRATIVE_DIALOGUE_GRAPHS_PER_SET {
            return Err(NarrativeDialogueDeltaError::LimitExceeded {
                field: "graphs",
                actual: self.graphs.len(),
                max_allowed: MAX_NARRATIVE_DIALOGUE_GRAPHS_PER_SET,
            });
        }
        validate_narrative_dialogue_graph_id(&self.default_graph_id)?;
        validate_narrative_dialogue_graph_id(&self.active_graph_id)?;
        for (key, record) in &self.graphs {
            validate_narrative_dialogue_graph_id(key)?;
            if key != &record.graph_id {
                return Err(NarrativeDialogueDeltaError::InvalidGraphField {
                    field: "graphs",
                    detail: format!(
                        "map key '{key}' does not match record.graph_id '{}'",
                        record.graph_id
                    ),
                });
            }
            record.validate()?;
        }
        if !self.graphs.contains_key(&self.default_graph_id) {
            return Err(NarrativeDialogueDeltaError::DanglingGraphReference {
                role: "default_graph_id",
                graph_id: self.default_graph_id.clone(),
            });
        }
        if !self.graphs.contains_key(&self.active_graph_id) {
            return Err(NarrativeDialogueDeltaError::DanglingGraphReference {
                role: "active_graph_id",
                graph_id: self.active_graph_id.clone(),
            });
        }
        for protected_id in &self.protected_mainline_graph_ids {
            validate_narrative_dialogue_graph_id(protected_id)?;
        }
        let mut scratch = Vec::with_capacity(512);
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.snapshot_digest_blake3 {
            return Err(NarrativeDialogueDeltaError::DigestMismatch {
                kind: "NarrativeDialogueSetSnapshot",
                expected: encode_hex32(&self.snapshot_digest_blake3),
                actual: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), NarrativeDialogueDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeDialogueDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| NarrativeDialogueDeltaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_snapshot()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| NarrativeDialogueDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl NarrativeDialogueDeltaPatch {
    pub fn encode_payload_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        encode_opt_scalar_delta(out, self.default_locale_delta.as_ref());
        encode_opt_scalar_delta(out, self.default_graph_delta.as_ref());
        encode_opt_scalar_delta(out, self.active_graph_delta.as_ref());
        push_u32(
            out,
            u32::try_from(self.graph_deltas.len()).unwrap_or(u32::MAX),
        );
        for delta in &self.graph_deltas {
            push_str(out, &delta.graph_id);
            match &delta.op {
                NarrativeDialogueGraphDeltaOp::Add { after } => {
                    push_u8(out, 1);
                    encode_graph_record(out, after);
                }
                NarrativeDialogueGraphDeltaOp::Update { before, after } => {
                    push_u8(out, 2);
                    encode_graph_record(out, before);
                    encode_graph_record(out, after);
                }
                NarrativeDialogueGraphDeltaOp::Remove { before } => {
                    push_u8(out, 3);
                    encode_graph_record(out, before);
                }
            }
        }
        push_u32(
            out,
            u32::try_from(self.protected_mainline_graph_deltas.len()).unwrap_or(u32::MAX),
        );
        for delta in &self.protected_mainline_graph_deltas {
            push_str(out, &delta.graph_id);
            push_u8(out, delta.op.tag_byte());
        }
    }

    pub fn compute_payload_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_payload_canonical_bytes_into(scratch);
        blake3_domain_digest(NARRATIVE_DIALOGUE_DELTA_PAYLOAD_DIGEST_DOMAIN, scratch)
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
        blake3_domain_digest(NARRATIVE_DIALOGUE_DELTA_PATCH_DIGEST_DOMAIN, scratch)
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
    pub fn recompute_stats(&self) -> NarrativeDialogueDeltaStats {
        let default_locale_changed = self.default_locale_delta.is_some();
        let default_graph_changed = self.default_graph_delta.is_some();
        let active_graph_changed = self.active_graph_delta.is_some();
        let mut added_graphs = 0u32;
        let mut updated_graphs = 0u32;
        let mut removed_graphs = 0u32;
        for delta in &self.graph_deltas {
            match delta.op {
                NarrativeDialogueGraphDeltaOp::Add { .. } => added_graphs += 1,
                NarrativeDialogueGraphDeltaOp::Update { .. } => updated_graphs += 1,
                NarrativeDialogueGraphDeltaOp::Remove { .. } => removed_graphs += 1,
            }
        }
        let mut protected_graphs_added = 0u32;
        let mut protected_graphs_removed = 0u32;
        for delta in &self.protected_mainline_graph_deltas {
            match delta.op {
                NarrativeDialogueProtectedGraphDeltaOp::Add => protected_graphs_added += 1,
                NarrativeDialogueProtectedGraphDeltaOp::Remove => protected_graphs_removed += 1,
            }
        }
        let total_operations = u32::from(default_locale_changed)
            + u32::from(default_graph_changed)
            + u32::from(active_graph_changed)
            + added_graphs
            + updated_graphs
            + removed_graphs
            + protected_graphs_added
            + protected_graphs_removed;
        NarrativeDialogueDeltaStats {
            default_locale_changed,
            default_graph_changed,
            active_graph_changed,
            added_graphs,
            updated_graphs,
            removed_graphs,
            protected_graphs_added,
            protected_graphs_removed,
            total_operations,
        }
    }

    pub fn validate_integrity(&self) -> Result<(), NarrativeDialogueDeltaError> {
        if self.schema_version != NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION {
            return Err(NarrativeDialogueDeltaError::UnsupportedSchemaVersion {
                kind: "NarrativeDialogueDeltaPatch",
                expected: NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_narrative_dialogue_workspace_id(&self.workspace_id)?;
        let mut scratch = Vec::with_capacity(512);
        let actual_payload = self.compute_payload_digest_blake3_into(&mut scratch);
        if actual_payload != self.payload_digest_blake3 {
            return Err(NarrativeDialogueDeltaError::DigestMismatch {
                kind: "NarrativeDialogueDeltaPatch.payload",
                expected: encode_hex32(&self.payload_digest_blake3),
                actual: encode_hex32(&actual_payload),
            });
        }
        let actual_patch = self.compute_patch_digest_blake3_into(&mut scratch);
        if actual_patch != self.patch_digest_blake3 {
            return Err(NarrativeDialogueDeltaError::DigestMismatch {
                kind: "NarrativeDialogueDeltaPatch.envelope",
                expected: encode_hex32(&self.patch_digest_blake3),
                actual: encode_hex32(&actual_patch),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), NarrativeDialogueDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeDialogueDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| NarrativeDialogueDeltaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_patch()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| NarrativeDialogueDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl NarrativeDialogueDeltaRollbackPlan {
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
        blake3_domain_digest(NARRATIVE_DIALOGUE_DELTA_ROLLBACK_DIGEST_DOMAIN, scratch)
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

    pub fn validate_integrity(&self) -> Result<(), NarrativeDialogueDeltaError> {
        if self.schema_version != NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION {
            return Err(NarrativeDialogueDeltaError::UnsupportedSchemaVersion {
                kind: "NarrativeDialogueDeltaRollbackPlan",
                expected: NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        validate_narrative_dialogue_workspace_id(&self.workspace_id)?;
        self.inverse_patch.validate_integrity()?;
        let mut scratch = Vec::with_capacity(256);
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.rollback_digest_blake3 {
            return Err(NarrativeDialogueDeltaError::DigestMismatch {
                kind: "NarrativeDialogueDeltaRollbackPlan",
                expected: encode_hex32(&self.rollback_digest_blake3),
                actual: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), NarrativeDialogueDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeDialogueDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| NarrativeDialogueDeltaError::Deserialize {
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

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_rollback_plan()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| NarrativeDialogueDeltaError::Deserialize { detail })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

impl NarrativeDialogueDeltaVerificationReport {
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
        encode_stats(out, &self.stats);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(NARRATIVE_DIALOGUE_DELTA_VERIFICATION_DIGEST_DOMAIN, scratch)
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

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), NarrativeDialogueDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeDialogueDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| NarrativeDialogueDeltaError::Deserialize {
                detail: err.to_string(),
            })?;
        if !parsed.verify_self_digest() {
            return Err(NarrativeDialogueDeltaError::DigestMismatch {
                kind: "NarrativeDialogueDeltaVerificationReport",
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

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_verification_report()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| NarrativeDialogueDeltaError::Deserialize { detail })?;
        if !parsed.verify_self_digest() {
            return Err(NarrativeDialogueDeltaError::DigestMismatch {
                kind: "NarrativeDialogueDeltaVerificationReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }
}

impl NarrativeDialogueDeltaDiagnosticReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        push_u32(out, self.schema_version);
        push_str(out, &self.workspace_id);
        push_u64(out, self.base_revision);
        push_u64(out, self.target_revision);
        out.extend_from_slice(&self.base_digest_blake3);
        out.extend_from_slice(&self.patch_digest_blake3);
        push_bool(out, self.passed);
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
        blake3_domain_digest(NARRATIVE_DIALOGUE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN, scratch)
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
    pub fn has_code(&self, code: NarrativeDialogueDeltaDiagnosticCode) -> bool {
        self.diagnostics.iter().any(|d| d.code == code)
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), NarrativeDialogueDeltaError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, NarrativeDialogueDeltaError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaError> {
        check_payload_size(raw)?;
        let parsed: Self =
            ron::from_str(raw).map_err(|err| NarrativeDialogueDeltaError::Deserialize {
                detail: err.to_string(),
            })?;
        if !parsed.verify_self_digest() {
            return Err(NarrativeDialogueDeltaError::DigestMismatch {
                kind: "NarrativeDialogueDeltaDiagnosticReport",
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

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let parsed = parser
            .parse_diagnostic_report()
            .and_then(|v| {
                parser.finish()?;
                Ok(v)
            })
            .map_err(|detail| NarrativeDialogueDeltaError::Deserialize { detail })?;
        if !parsed.verify_self_digest() {
            return Err(NarrativeDialogueDeltaError::DigestMismatch {
                kind: "NarrativeDialogueDeltaDiagnosticReport",
                expected: encode_hex32(&parsed.report_digest_blake3),
                actual: encode_hex32(&parsed.compute_digest_blake3_into(&mut Vec::new())),
            });
        }
        Ok(parsed)
    }
}

pub fn plan_narrative_dialogue_delta(
    base: &NarrativeDialogueSetSnapshot,
    target: &NarrativeDialogueSetSnapshot,
) -> Result<NarrativeDialogueDeltaPatch, NarrativeDialogueDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.workspace_id != target.workspace_id {
        return Err(NarrativeDialogueDeltaError::WorkspaceIdMismatch {
            base: base.workspace_id.clone(),
            target: target.workspace_id.clone(),
        });
    }
    Ok(build_patch_unchecked(base, target))
}

pub fn plan_narrative_dialogue_delta_with_rollback(
    base: &NarrativeDialogueSetSnapshot,
    target: &NarrativeDialogueSetSnapshot,
) -> Result<
    (
        NarrativeDialogueDeltaPatch,
        NarrativeDialogueDeltaRollbackPlan,
    ),
    NarrativeDialogueDeltaError,
> {
    let forward = plan_narrative_dialogue_delta(base, target)?;
    let rollback = build_rollback_plan_unchecked(base, target);
    Ok((forward, rollback))
}

pub fn build_narrative_dialogue_rollback_plan(
    base: &NarrativeDialogueSetSnapshot,
    target: &NarrativeDialogueSetSnapshot,
) -> Result<NarrativeDialogueDeltaRollbackPlan, NarrativeDialogueDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.workspace_id != target.workspace_id {
        return Err(NarrativeDialogueDeltaError::WorkspaceIdMismatch {
            base: base.workspace_id.clone(),
            target: target.workspace_id.clone(),
        });
    }
    Ok(build_rollback_plan_unchecked(base, target))
}

fn build_patch_unchecked(
    base: &NarrativeDialogueSetSnapshot,
    target: &NarrativeDialogueSetSnapshot,
) -> NarrativeDialogueDeltaPatch {
    let default_locale_delta = if base.default_locale != target.default_locale {
        Some(NarrativeDialogueScalarDelta {
            before: base.default_locale.clone(),
            after: target.default_locale.clone(),
        })
    } else {
        None
    };

    let default_graph_delta = if base.default_graph_id != target.default_graph_id {
        Some(NarrativeDialogueScalarDelta {
            before: base.default_graph_id.clone(),
            after: target.default_graph_id.clone(),
        })
    } else {
        None
    };

    let active_graph_delta = if base.active_graph_id != target.active_graph_id {
        Some(NarrativeDialogueScalarDelta {
            before: base.active_graph_id.clone(),
            after: target.active_graph_id.clone(),
        })
    } else {
        None
    };

    let mut all_graph_ids: BTreeSet<&str> = BTreeSet::new();
    for id in base.graphs.keys() {
        all_graph_ids.insert(id.as_str());
    }
    for id in target.graphs.keys() {
        all_graph_ids.insert(id.as_str());
    }

    let mut graph_deltas = Vec::new();
    for graph_id in all_graph_ids {
        match (base.graphs.get(graph_id), target.graphs.get(graph_id)) {
            (None, Some(after)) => graph_deltas.push(NarrativeDialogueGraphDelta {
                graph_id: graph_id.to_owned(),
                op: NarrativeDialogueGraphDeltaOp::Add {
                    after: after.clone(),
                },
            }),
            (Some(before), Some(after)) if before != after => {
                graph_deltas.push(NarrativeDialogueGraphDelta {
                    graph_id: graph_id.to_owned(),
                    op: NarrativeDialogueGraphDeltaOp::Update {
                        before: before.clone(),
                        after: after.clone(),
                    },
                });
            }
            (Some(before), None) => graph_deltas.push(NarrativeDialogueGraphDelta {
                graph_id: graph_id.to_owned(),
                op: NarrativeDialogueGraphDeltaOp::Remove {
                    before: before.clone(),
                },
            }),
            _ => {}
        }
    }

    let mut all_protected_ids: BTreeSet<&str> = BTreeSet::new();
    for id in &base.protected_mainline_graph_ids {
        all_protected_ids.insert(id.as_str());
    }
    for id in &target.protected_mainline_graph_ids {
        all_protected_ids.insert(id.as_str());
    }

    let mut protected_mainline_graph_deltas = Vec::new();
    for graph_id in all_protected_ids {
        let in_base = base.protected_mainline_graph_ids.contains(graph_id);
        let in_target = target.protected_mainline_graph_ids.contains(graph_id);
        if !in_base && in_target {
            protected_mainline_graph_deltas.push(NarrativeDialogueProtectedGraphDelta {
                graph_id: graph_id.to_owned(),
                op: NarrativeDialogueProtectedGraphDeltaOp::Add,
            });
        } else if in_base && !in_target {
            protected_mainline_graph_deltas.push(NarrativeDialogueProtectedGraphDelta {
                graph_id: graph_id.to_owned(),
                op: NarrativeDialogueProtectedGraphDeltaOp::Remove,
            });
        }
    }

    let mut patch = NarrativeDialogueDeltaPatch {
        schema_version: NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        target_digest_blake3: target.snapshot_digest_blake3,
        default_locale_delta,
        default_graph_delta,
        active_graph_delta,
        graph_deltas,
        protected_mainline_graph_deltas,
        stats: NarrativeDialogueDeltaStats::default(),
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
    base: &NarrativeDialogueSetSnapshot,
    target: &NarrativeDialogueSetSnapshot,
) -> NarrativeDialogueDeltaRollbackPlan {
    let inverse_patch = build_patch_unchecked(target, base);
    let mut plan = NarrativeDialogueDeltaRollbackPlan {
        schema_version: NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION,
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
pub fn preflight_narrative_dialogue_delta(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
) -> NarrativeDialogueDeltaDiagnosticReport {
    preflight_narrative_dialogue_delta_with_options(
        base,
        patch,
        &NarrativeDialogueDeltaPreflightOptions::default(),
    )
}

#[must_use]
pub fn preflight_narrative_dialogue_delta_with_options(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
    options: &NarrativeDialogueDeltaPreflightOptions,
) -> NarrativeDialogueDeltaDiagnosticReport {
    let (report, _) = evaluate_preflight(base, patch, options);
    report
}

#[must_use]
pub fn diagnose_narrative_dialogue_delta(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
) -> NarrativeDialogueDeltaDiagnosticReport {
    preflight_narrative_dialogue_delta(base, patch)
}

#[must_use]
pub fn diagnose_narrative_dialogue_delta_with_options(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
    options: &NarrativeDialogueDeltaPreflightOptions,
) -> NarrativeDialogueDeltaDiagnosticReport {
    preflight_narrative_dialogue_delta_with_options(base, patch, options)
}

pub fn verify_narrative_dialogue_delta(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
) -> Result<NarrativeDialogueDeltaVerificationReport, NarrativeDialogueDeltaError> {
    verify_narrative_dialogue_delta_with_options(
        base,
        patch,
        &NarrativeDialogueDeltaPreflightOptions::default(),
    )
}

pub fn verify_narrative_dialogue_delta_with_options(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
    options: &NarrativeDialogueDeltaPreflightOptions,
) -> Result<NarrativeDialogueDeltaVerificationReport, NarrativeDialogueDeltaError> {
    let (diag_report, candidate) = evaluate_preflight(base, patch, options);
    if !diag_report.passed {
        return Err(NarrativeDialogueDeltaError::PreflightFailed {
            report: Box::new(diag_report),
        });
    }
    let _candidate = candidate.ok_or_else(|| NarrativeDialogueDeltaError::PreflightFailed {
        report: Box::new(diag_report.clone()),
    })?;
    Ok(build_verification_report(base, patch))
}

pub fn apply_narrative_dialogue_delta(
    snapshot: &mut NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
) -> Result<NarrativeDialogueDeltaApplyOutcome, NarrativeDialogueDeltaError> {
    apply_narrative_dialogue_delta_with_options(
        snapshot,
        patch,
        &NarrativeDialogueDeltaPreflightOptions::default(),
    )
}

pub fn apply_narrative_dialogue_delta_with_options(
    snapshot: &mut NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
    options: &NarrativeDialogueDeltaPreflightOptions,
) -> Result<NarrativeDialogueDeltaApplyOutcome, NarrativeDialogueDeltaError> {
    let outcome = apply_narrative_dialogue_delta_cloned_with_options(snapshot, patch, options)?;
    *snapshot = outcome.applied_snapshot.clone();
    Ok(outcome)
}

pub fn apply_narrative_dialogue_delta_cloned(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
) -> Result<NarrativeDialogueDeltaApplyOutcome, NarrativeDialogueDeltaError> {
    apply_narrative_dialogue_delta_cloned_with_options(
        base,
        patch,
        &NarrativeDialogueDeltaPreflightOptions::default(),
    )
}

pub fn apply_narrative_dialogue_delta_cloned_with_options(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
    options: &NarrativeDialogueDeltaPreflightOptions,
) -> Result<NarrativeDialogueDeltaApplyOutcome, NarrativeDialogueDeltaError> {
    let (diag_report, candidate) = evaluate_preflight(base, patch, options);
    if !diag_report.passed {
        return Err(NarrativeDialogueDeltaError::PreflightFailed {
            report: Box::new(diag_report),
        });
    }
    let applied_snapshot =
        candidate.ok_or_else(|| NarrativeDialogueDeltaError::PreflightFailed {
            report: Box::new(diag_report),
        })?;
    let rollback_plan = build_rollback_plan_unchecked(base, &applied_snapshot);
    let verification_report = build_verification_report(base, patch);
    Ok(NarrativeDialogueDeltaApplyOutcome {
        applied_snapshot,
        rollback_plan,
        verification_report,
    })
}

pub fn apply_narrative_dialogue_delta_rollback(
    snapshot: &mut NarrativeDialogueSetSnapshot,
    rollback: &NarrativeDialogueDeltaRollbackPlan,
) -> Result<NarrativeDialogueDeltaVerificationReport, NarrativeDialogueDeltaError> {
    let (restored, report) = apply_narrative_dialogue_delta_rollback_cloned(snapshot, rollback)?;
    *snapshot = restored;
    Ok(report)
}

pub fn apply_narrative_dialogue_delta_rollback_cloned(
    current: &NarrativeDialogueSetSnapshot,
    rollback: &NarrativeDialogueDeltaRollbackPlan,
) -> Result<
    (
        NarrativeDialogueSetSnapshot,
        NarrativeDialogueDeltaVerificationReport,
    ),
    NarrativeDialogueDeltaError,
> {
    rollback.validate_integrity()?;
    current.validate_integrity()?;
    if current.workspace_id != rollback.workspace_id {
        return Err(NarrativeDialogueDeltaError::WorkspaceIdMismatch {
            base: current.workspace_id.clone(),
            target: rollback.workspace_id.clone(),
        });
    }
    if current.snapshot_digest_blake3 != rollback.expected_current_digest_blake3 {
        return Err(NarrativeDialogueDeltaError::DigestMismatch {
            kind: "NarrativeDialogueDeltaRollbackPlan.expected_current",
            expected: encode_hex32(&rollback.expected_current_digest_blake3),
            actual: encode_hex32(&current.snapshot_digest_blake3),
        });
    }
    let rollback_options = NarrativeDialogueDeltaPreflightOptions::for_rollback();
    let outcome = apply_narrative_dialogue_delta_cloned_with_options(
        current,
        &rollback.inverse_patch,
        &rollback_options,
    )?;
    if outcome.applied_snapshot.snapshot_digest_blake3 != rollback.restored_digest_blake3 {
        return Err(NarrativeDialogueDeltaError::DigestMismatch {
            kind: "NarrativeDialogueDeltaRollbackPlan.restored",
            expected: encode_hex32(&rollback.restored_digest_blake3),
            actual: encode_hex32(&outcome.applied_snapshot.snapshot_digest_blake3),
        });
    }
    Ok((outcome.applied_snapshot, outcome.verification_report))
}

fn build_verification_report(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
) -> NarrativeDialogueDeltaVerificationReport {
    let mut report = NarrativeDialogueDeltaVerificationReport {
        schema_version: NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: patch.target_revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        target_digest_blake3: patch.target_digest_blake3,
        payload_digest_blake3: patch.payload_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        stats: patch.stats,
        report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn push_diag(
    diagnostics: &mut Vec<NarrativeDialogueDeltaDiagnostic>,
    severity: NarrativeDialogueDeltaDiagnosticSeverity,
    code: NarrativeDialogueDeltaDiagnosticCode,
    target_key: Option<&str>,
    message: impl Into<String>,
) {
    diagnostics.push(NarrativeDialogueDeltaDiagnostic {
        severity,
        code,
        target_key: target_key.map(ToOwned::to_owned),
        message: message.into(),
    });
}

fn push_validation_err_diag(
    diagnostics: &mut Vec<NarrativeDialogueDeltaDiagnostic>,
    target_key: Option<&str>,
    err: &NarrativeDialogueDeltaError,
) {
    let code = match err {
        NarrativeDialogueDeltaError::InvalidGraphId { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::InvalidGraphId
        }
        NarrativeDialogueDeltaError::InvalidNodeId { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::InvalidNodeId
        }
        NarrativeDialogueDeltaError::InvalidChoiceId { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::InvalidChoiceId
        }
        NarrativeDialogueDeltaError::InvalidFlagId { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::InvalidFlagId
        }
        NarrativeDialogueDeltaError::InvalidSpeakerId { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::InvalidSpeakerId
        }
        NarrativeDialogueDeltaError::InvalidLocKey { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::InvalidLocKey
        }
        NarrativeDialogueDeltaError::MissingEntryNode { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::MissingEntryNode
        }
        NarrativeDialogueDeltaError::DanglingTargetNode { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::DanglingTargetNode
        }
        NarrativeDialogueDeltaError::OrphanUnreachableNode { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::OrphanUnreachableNode
        }
        NarrativeDialogueDeltaError::NonTerminalDeadEnd { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::NonTerminalDeadEnd
        }
        NarrativeDialogueDeltaError::IllegalChoiceCycle { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::IllegalChoiceCycle
        }
        NarrativeDialogueDeltaError::ContradictoryFlagCondition { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::ContradictoryFlagCondition
        }
        NarrativeDialogueDeltaError::DuplicateChoiceId { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::DuplicateChoiceId
        }
        NarrativeDialogueDeltaError::LimitExceeded { .. } => {
            NarrativeDialogueDeltaDiagnosticCode::LimitExceeded
        }
        _ => NarrativeDialogueDeltaDiagnosticCode::InvalidGraphField,
    };
    push_diag(
        diagnostics,
        NarrativeDialogueDeltaDiagnosticSeverity::Error,
        code,
        target_key,
        err.to_string(),
    );
}

fn check_protected_nodes_on_graph_update(
    graph_id: &str,
    before: &NarrativeDialogueGraphRecord,
    after: &NarrativeDialogueGraphRecord,
    options: &NarrativeDialogueDeltaPreflightOptions,
    diagnostics: &mut Vec<NarrativeDialogueDeltaDiagnostic>,
) {
    let before_protected = before.effective_protected_nodes();
    for node_id in &before_protected {
        let removed_from_nodes = !after.nodes.contains_key(node_id);
        let protection_dropped = after.nodes.get(node_id).is_some_and(|after_node| {
            let was_explicit = before.protected_node_ids.contains(node_id);
            let now_explicit = after.protected_node_ids.contains(node_id);
            let was_flag = before
                .nodes
                .get(node_id)
                .is_some_and(|n| n.protected_mainline);
            (was_explicit && !now_explicit) || (was_flag && !after_node.protected_mainline)
        });
        if (removed_from_nodes || protection_dropped)
            && !options.is_protected_node_approved(graph_id, node_id)
        {
            let reason = if removed_from_nodes {
                format!(
                    "protected mainline node '{node_id}' cannot be removed from graph '{graph_id}' without explicit approval"
                )
            } else {
                format!(
                    "protected mainline node '{node_id}' cannot lose protection in graph '{graph_id}' without explicit approval"
                )
            };
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::ProtectedMainlineNodeRemovalDenied,
                Some(&format!("{graph_id}::{node_id}")),
                reason,
            );
        }
    }
}

fn check_protected_nodes_on_graph_remove(
    graph_id: &str,
    before: &NarrativeDialogueGraphRecord,
    options: &NarrativeDialogueDeltaPreflightOptions,
    diagnostics: &mut Vec<NarrativeDialogueDeltaDiagnostic>,
) {
    for node_id in before.effective_protected_nodes() {
        if !options.is_protected_node_approved(graph_id, &node_id) {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::ProtectedMainlineNodeRemovalDenied,
                Some(&format!("{graph_id}::{node_id}")),
                format!(
                    "removing graph '{graph_id}' drops protected mainline node '{node_id}' without explicit approval"
                ),
            );
        }
    }
}

fn check_header_and_digests(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
    options: &NarrativeDialogueDeltaPreflightOptions,
    diagnostics: &mut Vec<NarrativeDialogueDeltaDiagnostic>,
    scratch: &mut Vec<u8>,
) {
    if base.schema_version != NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::UnsupportedSchemaVersion,
            None,
            format!(
                "base snapshot schema_version {} != expected {}",
                base.schema_version, NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION
            ),
        );
    }
    if patch.schema_version != NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::UnsupportedSchemaVersion,
            None,
            format!(
                "patch schema_version {} != expected {}",
                patch.schema_version, NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION
            ),
        );
    }
    if let Err(err) = validate_narrative_dialogue_workspace_id(&base.workspace_id) {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::InvalidWorkspaceId,
            None,
            err.to_string(),
        );
    }
    if let Err(err) = validate_narrative_dialogue_workspace_id(&patch.workspace_id) {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::InvalidWorkspaceId,
            None,
            err.to_string(),
        );
    }
    if base.workspace_id != patch.workspace_id {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::WorkspaceIdMismatch,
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
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::InvalidLocale,
            Some("default_locale"),
            err.to_string(),
        );
    }
    if base.revision == 0 {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::InvalidRevision,
            None,
            "base snapshot revision must be >= 1",
        );
    }
    if patch.target_revision == 0 {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::InvalidRevision,
            None,
            "patch target_revision must be >= 1",
        );
    }
    if base.revision != patch.base_revision {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::RevisionDrift,
            None,
            format!(
                "base revision drift: snapshot={}, patch.base_revision={}",
                base.revision, patch.base_revision
            ),
        );
    }
    let recomputed_stats = patch.recompute_stats();
    if options.require_strictly_increasing_revision
        && recomputed_stats.total_operations > 0
        && patch.target_revision <= patch.base_revision
    {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::InvalidRevision,
            None,
            format!(
                "target_revision ({}) must be > base_revision ({}) for non-empty patch",
                patch.target_revision, patch.base_revision
            ),
        );
    }
    let computed_base_digest = base.compute_digest_blake3_into(scratch);
    if computed_base_digest != base.snapshot_digest_blake3 {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::SnapshotDigestMismatch,
            None,
            format!(
                "base snapshot digest mismatch: recorded={}, computed={}",
                encode_hex32(&base.snapshot_digest_blake3),
                encode_hex32(&computed_base_digest)
            ),
        );
    }
    if base.snapshot_digest_blake3 != patch.base_digest_blake3 {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::BaseDigestDrift,
            None,
            format!(
                "baseline drift: base={}, patch.base_digest={}",
                encode_hex32(&base.snapshot_digest_blake3),
                encode_hex32(&patch.base_digest_blake3)
            ),
        );
    }
    let computed_payload_digest = patch.compute_payload_digest_blake3_into(scratch);
    if computed_payload_digest != patch.payload_digest_blake3 {
        push_diag(
            diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::PayloadDigestMismatch,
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
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::PatchDigestMismatch,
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
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::StatsMismatch,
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
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::NoOpPatchDisallowed,
            None,
            "no-op patch rejected by preflight options",
        );
    }
}

fn apply_scalar_deltas_for_preflight(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
    diagnostics: &mut Vec<NarrativeDialogueDeltaDiagnostic>,
) -> (String, String, String) {
    let mut candidate_locale = base.default_locale.clone();
    let mut candidate_default = base.default_graph_id.clone();
    let mut candidate_active = base.active_graph_id.clone();

    if let Some(delta) = &patch.default_locale_delta {
        if delta.before != base.default_locale {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::BeforeStateMismatch,
                Some("default_locale"),
                format!(
                    "default_locale before mismatch: base='{}', delta.before='{}'",
                    base.default_locale, delta.before
                ),
            );
        }
        if delta.before == delta.after {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::InvalidGraphField,
                Some("default_locale"),
                "default_locale_delta must change value (before == after)",
            );
        }
        if let Err(err) = validate_canonical_locale(&delta.after) {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::InvalidLocale,
                Some("default_locale"),
                err.to_string(),
            );
        } else {
            candidate_locale = delta.after.clone();
        }
    }

    if let Some(delta) = &patch.default_graph_delta {
        if delta.before != base.default_graph_id {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::BeforeStateMismatch,
                Some("default_graph_id"),
                format!(
                    "default_graph_id before mismatch: base='{}', delta.before='{}'",
                    base.default_graph_id, delta.before
                ),
            );
        }
        if delta.before == delta.after {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::InvalidGraphField,
                Some("default_graph_id"),
                "default_graph_delta must change value (before == after)",
            );
        }
        if let Err(err) = validate_narrative_dialogue_graph_id(&delta.after) {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::InvalidGraphId,
                Some("default_graph_id"),
                err.to_string(),
            );
        } else {
            candidate_default = delta.after.clone();
        }
    }

    if let Some(delta) = &patch.active_graph_delta {
        if delta.before != base.active_graph_id {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::BeforeStateMismatch,
                Some("active_graph_id"),
                format!(
                    "active_graph_id before mismatch: base='{}', delta.before='{}'",
                    base.active_graph_id, delta.before
                ),
            );
        }
        if delta.before == delta.after {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::InvalidGraphField,
                Some("active_graph_id"),
                "active_graph_delta must change value (before == after)",
            );
        }
        if let Err(err) = validate_narrative_dialogue_graph_id(&delta.after) {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::InvalidGraphId,
                Some("active_graph_id"),
                err.to_string(),
            );
        } else {
            candidate_active = delta.after.clone();
        }
    }

    (candidate_locale, candidate_default, candidate_active)
}

fn apply_graph_deltas_for_preflight(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
    options: &NarrativeDialogueDeltaPreflightOptions,
    candidate_graphs: &mut BTreeMap<String, NarrativeDialogueGraphRecord>,
    diagnostics: &mut Vec<NarrativeDialogueDeltaDiagnostic>,
) {
    let mut prev_graph_id: Option<&str> = None;
    for delta in &patch.graph_deltas {
        if let Some(prev) = prev_graph_id
            && delta.graph_id.as_str() <= prev
        {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::UnsortedOrDuplicateDelta,
                Some(&delta.graph_id),
                format!(
                    "graph_deltas not strictly sorted/unique at graph_id '{}'",
                    delta.graph_id
                ),
            );
        }
        prev_graph_id = Some(delta.graph_id.as_str());

        if let Err(err) = validate_narrative_dialogue_graph_id(&delta.graph_id) {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::InvalidGraphId,
                Some(&delta.graph_id),
                err.to_string(),
            );
        }

        match &delta.op {
            NarrativeDialogueGraphDeltaOp::Add { after } => {
                if candidate_graphs.contains_key(&delta.graph_id) {
                    push_diag(
                        diagnostics,
                        NarrativeDialogueDeltaDiagnosticSeverity::Error,
                        NarrativeDialogueDeltaDiagnosticCode::DuplicateTargetOnAdd,
                        Some(&delta.graph_id),
                        format!(
                            "cannot add dialogue graph '{}' because it already exists",
                            delta.graph_id
                        ),
                    );
                }
                if after.graph_id != delta.graph_id {
                    push_diag(
                        diagnostics,
                        NarrativeDialogueDeltaDiagnosticSeverity::Error,
                        NarrativeDialogueDeltaDiagnosticCode::InvalidGraphField,
                        Some(&delta.graph_id),
                        format!(
                            "graph record id '{}' mismatches delta key '{}'",
                            after.graph_id, delta.graph_id
                        ),
                    );
                }
                if let Err(err) = after.validate() {
                    push_validation_err_diag(diagnostics, Some(&delta.graph_id), &err);
                }
                candidate_graphs.insert(delta.graph_id.clone(), after.clone());
            }
            NarrativeDialogueGraphDeltaOp::Update { before, after } => {
                if before == after {
                    push_diag(
                        diagnostics,
                        NarrativeDialogueDeltaDiagnosticSeverity::Error,
                        NarrativeDialogueDeltaDiagnosticCode::InvalidGraphField,
                        Some(&delta.graph_id),
                        format!(
                            "update delta for graph '{}' is a no-op (before == after)",
                            delta.graph_id
                        ),
                    );
                }
                if before.graph_id != delta.graph_id || after.graph_id != delta.graph_id {
                    push_diag(
                        diagnostics,
                        NarrativeDialogueDeltaDiagnosticSeverity::Error,
                        NarrativeDialogueDeltaDiagnosticCode::InvalidGraphField,
                        Some(&delta.graph_id),
                        format!(
                            "graph record id mismatch inside Update delta for '{}'",
                            delta.graph_id
                        ),
                    );
                }
                match candidate_graphs.get(&delta.graph_id) {
                    None => {
                        push_diag(
                            diagnostics,
                            NarrativeDialogueDeltaDiagnosticSeverity::Error,
                            NarrativeDialogueDeltaDiagnosticCode::MissingTargetForUpdate,
                            Some(&delta.graph_id),
                            format!(
                                "cannot update dialogue graph '{}' because it does not exist in base",
                                delta.graph_id
                            ),
                        );
                    }
                    Some(existing) if existing != before => {
                        push_diag(
                            diagnostics,
                            NarrativeDialogueDeltaDiagnosticSeverity::Error,
                            NarrativeDialogueDeltaDiagnosticCode::BeforeStateMismatch,
                            Some(&delta.graph_id),
                            format!(
                                "dialogue graph '{}' before state does not match base snapshot",
                                delta.graph_id
                            ),
                        );
                    }
                    Some(existing) => {
                        let is_locked = existing.protection.is_protected()
                            || base.protected_mainline_graph_ids.contains(&delta.graph_id);
                        if is_locked && !options.is_locked_graph_approved(&delta.graph_id) {
                            push_diag(
                                diagnostics,
                                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                                NarrativeDialogueDeltaDiagnosticCode::LockedGraphMutationDenied,
                                Some(&delta.graph_id),
                                format!(
                                    "protected dialogue graph '{}' ({}) cannot be modified without explicit approval",
                                    delta.graph_id,
                                    existing.protection.as_str()
                                ),
                            );
                        }
                        check_protected_nodes_on_graph_update(
                            &delta.graph_id,
                            existing,
                            after,
                            options,
                            diagnostics,
                        );
                    }
                }
                if let Err(err) = after.validate() {
                    push_validation_err_diag(diagnostics, Some(&delta.graph_id), &err);
                }
                candidate_graphs.insert(delta.graph_id.clone(), after.clone());
            }
            NarrativeDialogueGraphDeltaOp::Remove { before } => {
                if before.graph_id != delta.graph_id {
                    push_diag(
                        diagnostics,
                        NarrativeDialogueDeltaDiagnosticSeverity::Error,
                        NarrativeDialogueDeltaDiagnosticCode::InvalidGraphField,
                        Some(&delta.graph_id),
                        format!(
                            "graph record id '{}' mismatches Remove delta key '{}'",
                            before.graph_id, delta.graph_id
                        ),
                    );
                }
                match candidate_graphs.get(&delta.graph_id) {
                    None => {
                        push_diag(
                            diagnostics,
                            NarrativeDialogueDeltaDiagnosticSeverity::Error,
                            NarrativeDialogueDeltaDiagnosticCode::MissingTargetForRemoval,
                            Some(&delta.graph_id),
                            format!(
                                "cannot remove dialogue graph '{}' because it does not exist in base",
                                delta.graph_id
                            ),
                        );
                    }
                    Some(existing) if existing != before => {
                        push_diag(
                            diagnostics,
                            NarrativeDialogueDeltaDiagnosticSeverity::Error,
                            NarrativeDialogueDeltaDiagnosticCode::BeforeStateMismatch,
                            Some(&delta.graph_id),
                            format!(
                                "dialogue graph '{}' remove before state does not match base snapshot",
                                delta.graph_id
                            ),
                        );
                    }
                    Some(existing) => {
                        let is_locked = existing.protection.is_protected()
                            || base.protected_mainline_graph_ids.contains(&delta.graph_id);
                        if is_locked && !options.is_locked_graph_approved(&delta.graph_id) {
                            push_diag(
                                diagnostics,
                                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                                NarrativeDialogueDeltaDiagnosticCode::LockedGraphMutationDenied,
                                Some(&delta.graph_id),
                                format!(
                                    "protected dialogue graph '{}' ({}) cannot be removed without explicit approval",
                                    delta.graph_id,
                                    existing.protection.as_str()
                                ),
                            );
                        }
                        check_protected_nodes_on_graph_remove(
                            &delta.graph_id,
                            existing,
                            options,
                            diagnostics,
                        );
                        candidate_graphs.remove(&delta.graph_id);
                    }
                }
            }
        }
    }
}

fn apply_protected_graph_deltas_for_preflight(
    patch: &NarrativeDialogueDeltaPatch,
    options: &NarrativeDialogueDeltaPreflightOptions,
    candidate_protected_graphs: &mut BTreeSet<String>,
    diagnostics: &mut Vec<NarrativeDialogueDeltaDiagnostic>,
) {
    let mut prev_id: Option<&str> = None;
    for delta in &patch.protected_mainline_graph_deltas {
        if let Some(prev) = prev_id
            && delta.graph_id.as_str() <= prev
        {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::UnsortedOrDuplicateDelta,
                Some(&delta.graph_id),
                format!(
                    "protected_mainline_graph_deltas not strictly sorted/unique at graph_id '{}'",
                    delta.graph_id
                ),
            );
        }
        prev_id = Some(delta.graph_id.as_str());

        if let Err(err) = validate_narrative_dialogue_graph_id(&delta.graph_id) {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::InvalidGraphId,
                Some(&delta.graph_id),
                err.to_string(),
            );
        }

        if !options.allow_protected_mainline_policy_change {
            push_diag(
                diagnostics,
                NarrativeDialogueDeltaDiagnosticSeverity::Error,
                NarrativeDialogueDeltaDiagnosticCode::ProtectedMainlinePolicyMutationDenied,
                Some(&delta.graph_id),
                format!(
                    "protected_mainline_graph_ids policy change ({}) on '{}' denied by preflight options",
                    delta.op.as_str(),
                    delta.graph_id
                ),
            );
        }

        match delta.op {
            NarrativeDialogueProtectedGraphDeltaOp::Add => {
                if !candidate_protected_graphs.insert(delta.graph_id.clone()) {
                    push_diag(
                        diagnostics,
                        NarrativeDialogueDeltaDiagnosticSeverity::Error,
                        NarrativeDialogueDeltaDiagnosticCode::DuplicateTargetOnAdd,
                        Some(&delta.graph_id),
                        format!(
                            "graph '{}' is already in protected_mainline_graph_ids",
                            delta.graph_id
                        ),
                    );
                }
            }
            NarrativeDialogueProtectedGraphDeltaOp::Remove => {
                if !candidate_protected_graphs.remove(&delta.graph_id) {
                    push_diag(
                        diagnostics,
                        NarrativeDialogueDeltaDiagnosticSeverity::Error,
                        NarrativeDialogueDeltaDiagnosticCode::MissingTargetForRemoval,
                        Some(&delta.graph_id),
                        format!(
                            "cannot remove graph '{}' because it is not in protected_mainline_graph_ids",
                            delta.graph_id
                        ),
                    );
                }
            }
        }
    }
}

fn evaluate_preflight(
    base: &NarrativeDialogueSetSnapshot,
    patch: &NarrativeDialogueDeltaPatch,
    options: &NarrativeDialogueDeltaPreflightOptions,
) -> (
    NarrativeDialogueDeltaDiagnosticReport,
    Option<NarrativeDialogueSetSnapshot>,
) {
    let mut diagnostics = Vec::new();
    let mut scratch = Vec::with_capacity(512);

    check_header_and_digests(base, patch, options, &mut diagnostics, &mut scratch);

    let (candidate_locale, candidate_default, candidate_active) =
        apply_scalar_deltas_for_preflight(base, patch, &mut diagnostics);

    let mut candidate_graphs = base.graphs.clone();
    apply_graph_deltas_for_preflight(
        base,
        patch,
        options,
        &mut candidate_graphs,
        &mut diagnostics,
    );

    let mut candidate_protected_graphs = base.protected_mainline_graph_ids.clone();
    apply_protected_graph_deltas_for_preflight(
        patch,
        options,
        &mut candidate_protected_graphs,
        &mut diagnostics,
    );

    if candidate_graphs.is_empty() {
        push_diag(
            &mut diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::EmptyGraphSet,
            None,
            "target narrative dialogue set must contain at least one graph",
        );
    }
    if candidate_graphs.len() > MAX_NARRATIVE_DIALOGUE_GRAPHS_PER_SET {
        push_diag(
            &mut diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::LimitExceeded,
            None,
            format!(
                "target graph count {} exceeds maximum {MAX_NARRATIVE_DIALOGUE_GRAPHS_PER_SET}",
                candidate_graphs.len()
            ),
        );
    }
    if !candidate_graphs.contains_key(&candidate_default) {
        push_diag(
            &mut diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::DanglingDefaultGraph,
            Some(&candidate_default),
            format!("default_graph_id '{candidate_default}' does not exist in target graphs"),
        );
    }
    if !candidate_graphs.contains_key(&candidate_active) {
        push_diag(
            &mut diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::DanglingActiveGraph,
            Some(&candidate_active),
            format!("active_graph_id '{candidate_active}' does not exist in target graphs"),
        );
    }

    let mut candidate_snapshot = NarrativeDialogueSetSnapshot {
        schema_version: NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        revision: patch.target_revision,
        default_locale: candidate_locale,
        default_graph_id: candidate_default,
        active_graph_id: candidate_active,
        graphs: candidate_graphs,
        protected_mainline_graph_ids: candidate_protected_graphs,
        snapshot_digest_blake3: [0u8; 32],
    };
    candidate_snapshot.snapshot_digest_blake3 =
        candidate_snapshot.compute_digest_blake3_into(&mut scratch);

    let has_pre_target_errors = diagnostics
        .iter()
        .any(|d| d.severity == NarrativeDialogueDeltaDiagnosticSeverity::Error);
    if !has_pre_target_errors
        && candidate_snapshot.snapshot_digest_blake3 != patch.target_digest_blake3
    {
        push_diag(
            &mut diagnostics,
            NarrativeDialogueDeltaDiagnosticSeverity::Error,
            NarrativeDialogueDeltaDiagnosticCode::TargetDigestMismatch,
            None,
            format!(
                "computed target snapshot digest {} != patch.target_digest {}",
                encode_hex32(&candidate_snapshot.snapshot_digest_blake3),
                encode_hex32(&patch.target_digest_blake3)
            ),
        );
    }

    let mut summary = NarrativeDialogueDeltaDiagnosticSummary::default();
    for d in &diagnostics {
        match d.severity {
            NarrativeDialogueDeltaDiagnosticSeverity::Error => summary.error_count += 1,
            NarrativeDialogueDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            NarrativeDialogueDeltaDiagnosticSeverity::Info => summary.info_count += 1,
        }
    }
    let passed = summary.error_count == 0;
    let mut report = NarrativeDialogueDeltaDiagnosticReport {
        schema_version: NARRATIVE_DIALOGUE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: patch.target_revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        passed,
        summary,
        diagnostics,
        report_digest_blake3: [0u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    let out_candidate = if passed {
        Some(candidate_snapshot)
    } else {
        None
    };
    (report, out_candidate)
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

    fn write_opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(v) => self.write_str(v),
            None => self.out.push_str("null"),
        }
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

    fn write_str_set(&mut self, items: &BTreeSet<String>) {
        self.out.push('[');
        for (i, item) in items.iter().enumerate() {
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

    fn write_choice(&mut self, choice: &NarrativeDialogueChoice) {
        self.out.push_str("{\"choice_id\":");
        self.write_str(&choice.choice_id);
        self.out.push_str(",\"clear_flags\":");
        self.write_str_set(&choice.clear_flags);
        self.out.push_str(",\"forbidden_flags\":");
        self.write_str_set(&choice.forbidden_flags);
        self.out.push_str(",\"label_loc_key\":");
        self.write_str(&choice.label_loc_key);
        self.out.push_str(",\"priority\":");
        self.write_u32(choice.priority);
        self.out.push_str(",\"required_flags\":");
        self.write_str_set(&choice.required_flags);
        self.out.push_str(",\"set_flags\":");
        self.write_str_set(&choice.set_flags);
        self.out.push_str(",\"target_node_id\":");
        self.write_str(&choice.target_node_id);
        self.out.push('}');
    }

    fn write_node(&mut self, node: &NarrativeDialogueNode) {
        self.out.push_str("{\"choices\":[");
        for (i, choice) in node.choices.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_choice(choice);
        }
        self.out.push_str("],\"clear_flags\":");
        self.write_str_set(&node.clear_flags);
        self.out.push_str(",\"forbidden_flags\":");
        self.write_str_set(&node.forbidden_flags);
        self.out.push_str(",\"kind\":");
        self.write_str(node.kind.as_str());
        self.out.push_str(",\"metadata\":");
        self.write_str_map(&node.metadata);
        self.out.push_str(",\"next_node_id\":");
        self.write_opt_str(node.next_node_id.as_deref());
        self.out.push_str(",\"node_id\":");
        self.write_str(&node.node_id);
        self.out.push_str(",\"protected_mainline\":");
        self.write_bool(node.protected_mainline);
        self.out.push_str(",\"required_flags\":");
        self.write_str_set(&node.required_flags);
        self.out.push_str(",\"set_flags\":");
        self.write_str_set(&node.set_flags);
        self.out.push_str(",\"speaker_id\":");
        self.write_opt_str(node.speaker_id.as_deref());
        self.out.push_str(",\"tags\":");
        self.write_str_set(&node.tags);
        self.out.push_str(",\"text_loc_key\":");
        self.write_str(&node.text_loc_key);
        self.out.push('}');
    }

    fn write_graph_record(&mut self, record: &NarrativeDialogueGraphRecord) {
        self.out.push_str("{\"description\":");
        self.write_str(&record.description);
        self.out.push_str(",\"display_name\":");
        self.write_str(&record.display_name);
        self.out.push_str(",\"entry_node_id\":");
        self.write_str(&record.entry_node_id);
        self.out.push_str(",\"graph_id\":");
        self.write_str(&record.graph_id);
        self.out.push_str(",\"metadata\":");
        self.write_str_map(&record.metadata);
        self.out.push_str(",\"nodes\":{");
        for (i, (id, node)) in record.nodes.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(id);
            self.out.push(':');
            self.write_node(node);
        }
        self.out.push_str("},\"protected_node_ids\":");
        self.write_str_set(&record.protected_node_ids);
        self.out.push_str(",\"protection\":");
        self.write_str(record.protection.as_str());
        self.out.push_str(",\"tags\":");
        self.write_str_set(&record.tags);
        self.out.push('}');
    }

    fn write_snapshot(&mut self, snap: &NarrativeDialogueSetSnapshot) {
        self.out.push_str("{\"active_graph_id\":");
        self.write_str(&snap.active_graph_id);
        self.out.push_str(",\"default_graph_id\":");
        self.write_str(&snap.default_graph_id);
        self.out.push_str(",\"default_locale\":");
        self.write_str(&snap.default_locale);
        self.out.push_str(",\"graphs\":{");
        for (i, (id, rec)) in snap.graphs.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_str(id);
            self.out.push(':');
            self.write_graph_record(rec);
        }
        self.out.push_str("},\"protected_mainline_graph_ids\":");
        self.write_str_set(&snap.protected_mainline_graph_ids);
        self.out.push_str(",\"revision\":");
        self.write_u64(snap.revision);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(snap.schema_version);
        self.out.push_str(",\"snapshot_digest_blake3\":");
        self.write_hex32(&snap.snapshot_digest_blake3);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&snap.workspace_id);
        self.out.push('}');
    }

    fn write_scalar_delta(&mut self, delta: Option<&NarrativeDialogueScalarDelta>) {
        match delta {
            Some(d) => {
                self.out.push_str("{\"after\":");
                self.write_str(&d.after);
                self.out.push_str(",\"before\":");
                self.write_str(&d.before);
                self.out.push('}');
            }
            None => self.out.push_str("null"),
        }
    }

    fn write_stats(&mut self, stats: &NarrativeDialogueDeltaStats) {
        self.out.push_str("{\"active_graph_changed\":");
        self.write_bool(stats.active_graph_changed);
        self.out.push_str(",\"added_graphs\":");
        self.write_u32(stats.added_graphs);
        self.out.push_str(",\"default_graph_changed\":");
        self.write_bool(stats.default_graph_changed);
        self.out.push_str(",\"default_locale_changed\":");
        self.write_bool(stats.default_locale_changed);
        self.out.push_str(",\"protected_graphs_added\":");
        self.write_u32(stats.protected_graphs_added);
        self.out.push_str(",\"protected_graphs_removed\":");
        self.write_u32(stats.protected_graphs_removed);
        self.out.push_str(",\"removed_graphs\":");
        self.write_u32(stats.removed_graphs);
        self.out.push_str(",\"total_operations\":");
        self.write_u32(stats.total_operations);
        self.out.push_str(",\"updated_graphs\":");
        self.write_u32(stats.updated_graphs);
        self.out.push('}');
    }

    fn write_graph_delta(&mut self, delta: &NarrativeDialogueGraphDelta) {
        self.out.push_str("{\"graph_id\":");
        self.write_str(&delta.graph_id);
        self.out.push_str(",\"op\":");
        match &delta.op {
            NarrativeDialogueGraphDeltaOp::Add { after } => {
                self.out.push_str("{\"Add\":{\"after\":");
                self.write_graph_record(after);
                self.out.push_str("}}");
            }
            NarrativeDialogueGraphDeltaOp::Update { before, after } => {
                self.out.push_str("{\"Update\":{\"after\":");
                self.write_graph_record(after);
                self.out.push_str(",\"before\":");
                self.write_graph_record(before);
                self.out.push_str("}}");
            }
            NarrativeDialogueGraphDeltaOp::Remove { before } => {
                self.out.push_str("{\"Remove\":{\"before\":");
                self.write_graph_record(before);
                self.out.push_str("}}");
            }
        }
        self.out.push('}');
    }

    fn write_protected_graph_delta(&mut self, delta: &NarrativeDialogueProtectedGraphDelta) {
        self.out.push_str("{\"graph_id\":");
        self.write_str(&delta.graph_id);
        self.out.push_str(",\"op\":");
        self.write_str(delta.op.as_str());
        self.out.push('}');
    }

    fn write_patch(&mut self, patch: &NarrativeDialogueDeltaPatch) {
        self.out.push_str("{\"active_graph_delta\":");
        self.write_scalar_delta(patch.active_graph_delta.as_ref());
        self.out.push_str(",\"base_digest_blake3\":");
        self.write_hex32(&patch.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(patch.base_revision);
        self.out.push_str(",\"default_graph_delta\":");
        self.write_scalar_delta(patch.default_graph_delta.as_ref());
        self.out.push_str(",\"default_locale_delta\":");
        self.write_scalar_delta(patch.default_locale_delta.as_ref());
        self.out.push_str(",\"graph_deltas\":[");
        for (i, d) in patch.graph_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_graph_delta(d);
        }
        self.out.push_str("],\"patch_digest_blake3\":");
        self.write_hex32(&patch.patch_digest_blake3);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&patch.payload_digest_blake3);
        self.out.push_str(",\"protected_mainline_graph_deltas\":[");
        for (i, d) in patch.protected_mainline_graph_deltas.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_protected_graph_delta(d);
        }
        self.out.push_str("],\"schema_version\":");
        self.write_u32(patch.schema_version);
        self.out.push_str(",\"stats\":");
        self.write_stats(&patch.stats);
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&patch.target_digest_blake3);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(patch.target_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&patch.workspace_id);
        self.out.push('}');
    }

    fn write_rollback_plan(&mut self, plan: &NarrativeDialogueDeltaRollbackPlan) {
        self.out.push_str("{\"expected_current_digest_blake3\":");
        self.write_hex32(&plan.expected_current_digest_blake3);
        self.out.push_str(",\"from_revision\":");
        self.write_u64(plan.from_revision);
        self.out.push_str(",\"inverse_patch\":");
        self.write_patch(&plan.inverse_patch);
        self.out.push_str(",\"restored_digest_blake3\":");
        self.write_hex32(&plan.restored_digest_blake3);
        self.out.push_str(",\"rollback_digest_blake3\":");
        self.write_hex32(&plan.rollback_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(plan.schema_version);
        self.out.push_str(",\"to_revision\":");
        self.write_u64(plan.to_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&plan.workspace_id);
        self.out.push('}');
    }

    fn write_verification_report(&mut self, report: &NarrativeDialogueDeltaVerificationReport) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&report.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(report.base_revision);
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&report.patch_digest_blake3);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&report.payload_digest_blake3);
        self.out.push_str(",\"report_digest_blake3\":");
        self.write_hex32(&report.report_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(report.schema_version);
        self.out.push_str(",\"stats\":");
        self.write_stats(&report.stats);
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&report.target_digest_blake3);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(report.target_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&report.workspace_id);
        self.out.push('}');
    }

    fn write_diagnostic_report(&mut self, report: &NarrativeDialogueDeltaDiagnosticReport) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&report.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(report.base_revision);
        self.out.push_str(",\"diagnostics\":[");
        for (i, d) in report.diagnostics.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"code\":");
            self.write_str(d.code.as_str());
            self.out.push_str(",\"message\":");
            self.write_str(&d.message);
            self.out.push_str(",\"severity\":");
            self.write_str(d.severity.as_str());
            self.out.push_str(",\"target_key\":");
            self.write_opt_str(d.target_key.as_deref());
            self.out.push('}');
        }
        self.out.push_str("],\"passed\":");
        self.write_bool(report.passed);
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&report.patch_digest_blake3);
        self.out.push_str(",\"report_digest_blake3\":");
        self.write_hex32(&report.report_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u32(report.schema_version);
        self.out.push_str(",\"summary\":{\"error_count\":");
        self.write_u32(report.summary.error_count);
        self.out.push_str(",\"info_count\":");
        self.write_u32(report.summary.info_count);
        self.out.push_str(",\"warning_count\":");
        self.write_u32(report.summary.warning_count);
        self.out.push_str("},\"target_revision\":");
        self.write_u64(report.target_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&report.workspace_id);
        self.out.push('}');
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn finish(&mut self) -> Result<(), String> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing bytes at offset {}", self.pos));
        }
        Ok(())
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(&b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(&b) => Err(format!(
                "expected '{}' at offset {}, found '{}'",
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
            return Err(format!("JSON nesting exceeds limit {MAX_JSON_DEPTH}"));
        }
        Ok(())
    }

    fn exit_container(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_null(&mut self) -> bool {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            true
        } else {
            false
        }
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
            Err(format!("expected boolean at offset {}", self.pos))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected unsigned integer at offset {}", self.pos));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in integer".to_owned())?;
        slice
            .parse::<u64>()
            .map_err(|err| format!("invalid u64 '{slice}': {err}"))
    }

    fn parse_u32(&mut self) -> Result<u32, String> {
        let v = self.parse_u64()?;
        u32::try_from(v).map_err(|_| format!("u32 overflow: {v}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape sequence".to_owned());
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
                            if self.pos + 4 > self.bytes.len() {
                                return Err("short \\u escape".to_owned());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "invalid UTF-8 in \\u escape".to_owned())?;
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| format!("invalid \\u escape '{hex}'"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| format!("invalid Unicode scalar U+{code:04X}"))?;
                            out.push(ch);
                        }
                        other => return Err(format!("invalid escape '\\{}'", char::from(other))),
                    }
                }
                c if c < 0x20 => {
                    return Err(format!("unescaped control byte 0x{c:02x} in JSON string"));
                }
                _ => {
                    let start = self.pos - 1;
                    let ch = std::str::from_utf8(&self.bytes[start..])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .ok_or_else(|| "invalid UTF-8 in JSON string".to_owned())?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_opt_string(&mut self) -> Result<Option<String>, String> {
        if self.parse_null() {
            Ok(None)
        } else {
            Ok(Some(self.parse_string()?))
        }
    }

    fn parse_hex32(&mut self) -> Result<[u8; 32], String> {
        let s = self.parse_string()?;
        decode_hex32(&s)
    }

    fn parse_object<F>(&mut self, mut on_field: F) -> Result<(), String>
    where
        F: FnMut(&mut Self, &str) -> Result<(), String>,
    {
        self.expect_byte(b'{')?;
        self.enter_container()?;
        let mut seen = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.exit_container();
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
                    self.exit_container();
                    return Ok(());
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array<T, F>(&mut self, mut on_item: F) -> Result<Vec<T>, String>
    where
        F: FnMut(&mut Self) -> Result<T, String>,
    {
        self.expect_byte(b'[')?;
        self.enter_container()?;
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.exit_container();
            return Ok(out);
        }
        loop {
            out.push(on_item(self)?);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.exit_container();
                    return Ok(out);
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_string_set(&mut self) -> Result<BTreeSet<String>, String> {
        let items = self.parse_array(Self::parse_string)?;
        let mut set = BTreeSet::new();
        for item in items {
            if !set.insert(item.clone()) {
                return Err(format!("duplicate set item '{item}'"));
            }
        }
        Ok(set)
    }

    fn parse_string_map(&mut self) -> Result<BTreeMap<String, String>, String> {
        let mut map = BTreeMap::new();
        self.parse_object(|p, k| {
            let v = p.parse_string()?;
            map.insert(k.to_owned(), v);
            Ok(())
        })?;
        Ok(map)
    }

    fn parse_choice(&mut self) -> Result<NarrativeDialogueChoice, String> {
        let mut choice_id = None;
        let mut label_loc_key = None;
        let mut target_node_id = None;
        let mut priority = None;
        let mut required_flags = None;
        let mut forbidden_flags = None;
        let mut set_flags = None;
        let mut clear_flags = None;
        self.parse_object(|p, key| match key {
            "choice_id" => {
                choice_id = Some(p.parse_string()?);
                Ok(())
            }
            "label_loc_key" => {
                label_loc_key = Some(p.parse_string()?);
                Ok(())
            }
            "target_node_id" => {
                target_node_id = Some(p.parse_string()?);
                Ok(())
            }
            "priority" => {
                priority = Some(p.parse_u32()?);
                Ok(())
            }
            "required_flags" => {
                required_flags = Some(p.parse_string_set()?);
                Ok(())
            }
            "forbidden_flags" => {
                forbidden_flags = Some(p.parse_string_set()?);
                Ok(())
            }
            "set_flags" => {
                set_flags = Some(p.parse_string_set()?);
                Ok(())
            }
            "clear_flags" => {
                clear_flags = Some(p.parse_string_set()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeDialogueChoice"
            )),
        })?;
        Ok(NarrativeDialogueChoice {
            choice_id: choice_id.ok_or("missing field 'choice_id'")?,
            label_loc_key: label_loc_key.ok_or("missing field 'label_loc_key'")?,
            target_node_id: target_node_id.ok_or("missing field 'target_node_id'")?,
            priority: priority.ok_or("missing field 'priority'")?,
            required_flags: required_flags.ok_or("missing field 'required_flags'")?,
            forbidden_flags: forbidden_flags.ok_or("missing field 'forbidden_flags'")?,
            set_flags: set_flags.ok_or("missing field 'set_flags'")?,
            clear_flags: clear_flags.ok_or("missing field 'clear_flags'")?,
        })
    }

    fn parse_node(&mut self) -> Result<NarrativeDialogueNode, String> {
        let mut node_id = None;
        let mut kind = None;
        let mut speaker_id = None;
        let mut text_loc_key = None;
        let mut next_node_id = None;
        let mut choices = None;
        let mut required_flags = None;
        let mut forbidden_flags = None;
        let mut set_flags = None;
        let mut clear_flags = None;
        let mut protected_mainline = None;
        let mut tags = None;
        let mut metadata = None;
        self.parse_object(|p, key| match key {
            "node_id" => {
                node_id = Some(p.parse_string()?);
                Ok(())
            }
            "kind" => {
                let s = p.parse_string()?;
                kind = Some(NarrativeDialogueNodeKind::from_str_strict(&s)?);
                Ok(())
            }
            "speaker_id" => {
                speaker_id = Some(p.parse_opt_string()?);
                Ok(())
            }
            "text_loc_key" => {
                text_loc_key = Some(p.parse_string()?);
                Ok(())
            }
            "next_node_id" => {
                next_node_id = Some(p.parse_opt_string()?);
                Ok(())
            }
            "choices" => {
                choices = Some(p.parse_array(Self::parse_choice)?);
                Ok(())
            }
            "required_flags" => {
                required_flags = Some(p.parse_string_set()?);
                Ok(())
            }
            "forbidden_flags" => {
                forbidden_flags = Some(p.parse_string_set()?);
                Ok(())
            }
            "set_flags" => {
                set_flags = Some(p.parse_string_set()?);
                Ok(())
            }
            "clear_flags" => {
                clear_flags = Some(p.parse_string_set()?);
                Ok(())
            }
            "protected_mainline" => {
                protected_mainline = Some(p.parse_bool()?);
                Ok(())
            }
            "tags" => {
                tags = Some(p.parse_string_set()?);
                Ok(())
            }
            "metadata" => {
                metadata = Some(p.parse_string_map()?);
                Ok(())
            }
            other => Err(format!("unknown field '{other}' in NarrativeDialogueNode")),
        })?;
        Ok(NarrativeDialogueNode {
            node_id: node_id.ok_or("missing field 'node_id'")?,
            kind: kind.ok_or("missing field 'kind'")?,
            speaker_id: speaker_id.ok_or("missing field 'speaker_id'")?,
            text_loc_key: text_loc_key.ok_or("missing field 'text_loc_key'")?,
            next_node_id: next_node_id.ok_or("missing field 'next_node_id'")?,
            choices: choices.ok_or("missing field 'choices'")?,
            required_flags: required_flags.ok_or("missing field 'required_flags'")?,
            forbidden_flags: forbidden_flags.ok_or("missing field 'forbidden_flags'")?,
            set_flags: set_flags.ok_or("missing field 'set_flags'")?,
            clear_flags: clear_flags.ok_or("missing field 'clear_flags'")?,
            protected_mainline: protected_mainline.ok_or("missing field 'protected_mainline'")?,
            tags: tags.ok_or("missing field 'tags'")?,
            metadata: metadata.ok_or("missing field 'metadata'")?,
        })
    }

    fn parse_graph_record(&mut self) -> Result<NarrativeDialogueGraphRecord, String> {
        let mut graph_id = None;
        let mut display_name = None;
        let mut description = None;
        let mut protection = None;
        let mut entry_node_id = None;
        let mut protected_node_ids = None;
        let mut tags = None;
        let mut metadata = None;
        let mut nodes = None;
        self.parse_object(|p, key| match key {
            "graph_id" => {
                graph_id = Some(p.parse_string()?);
                Ok(())
            }
            "display_name" => {
                display_name = Some(p.parse_string()?);
                Ok(())
            }
            "description" => {
                description = Some(p.parse_string()?);
                Ok(())
            }
            "protection" => {
                let s = p.parse_string()?;
                protection = Some(NarrativeDialogueProtectionPolicy::from_str_strict(&s)?);
                Ok(())
            }
            "entry_node_id" => {
                entry_node_id = Some(p.parse_string()?);
                Ok(())
            }
            "protected_node_ids" => {
                protected_node_ids = Some(p.parse_string_set()?);
                Ok(())
            }
            "tags" => {
                tags = Some(p.parse_string_set()?);
                Ok(())
            }
            "metadata" => {
                metadata = Some(p.parse_string_map()?);
                Ok(())
            }
            "nodes" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    let node = p2.parse_node()?;
                    map.insert(k.to_owned(), node);
                    Ok(())
                })?;
                nodes = Some(map);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeDialogueGraphRecord"
            )),
        })?;
        Ok(NarrativeDialogueGraphRecord {
            graph_id: graph_id.ok_or("missing field 'graph_id'")?,
            display_name: display_name.ok_or("missing field 'display_name'")?,
            description: description.ok_or("missing field 'description'")?,
            protection: protection.ok_or("missing field 'protection'")?,
            entry_node_id: entry_node_id.ok_or("missing field 'entry_node_id'")?,
            protected_node_ids: protected_node_ids.ok_or("missing field 'protected_node_ids'")?,
            tags: tags.ok_or("missing field 'tags'")?,
            metadata: metadata.ok_or("missing field 'metadata'")?,
            nodes: nodes.ok_or("missing field 'nodes'")?,
        })
    }

    fn parse_snapshot(&mut self) -> Result<NarrativeDialogueSetSnapshot, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut revision = None;
        let mut default_locale = None;
        let mut default_graph_id = None;
        let mut active_graph_id = None;
        let mut graphs = None;
        let mut protected_mainline_graph_ids = None;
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
            "default_graph_id" => {
                default_graph_id = Some(p.parse_string()?);
                Ok(())
            }
            "active_graph_id" => {
                active_graph_id = Some(p.parse_string()?);
                Ok(())
            }
            "graphs" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    let rec = p2.parse_graph_record()?;
                    map.insert(k.to_owned(), rec);
                    Ok(())
                })?;
                graphs = Some(map);
                Ok(())
            }
            "protected_mainline_graph_ids" => {
                protected_mainline_graph_ids = Some(p.parse_string_set()?);
                Ok(())
            }
            "snapshot_digest_blake3" => {
                snapshot_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeDialogueSetSnapshot"
            )),
        })?;
        Ok(NarrativeDialogueSetSnapshot {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
            revision: revision.ok_or("missing field 'revision'")?,
            default_locale: default_locale.ok_or("missing field 'default_locale'")?,
            default_graph_id: default_graph_id.ok_or("missing field 'default_graph_id'")?,
            active_graph_id: active_graph_id.ok_or("missing field 'active_graph_id'")?,
            graphs: graphs.ok_or("missing field 'graphs'")?,
            protected_mainline_graph_ids: protected_mainline_graph_ids
                .ok_or("missing field 'protected_mainline_graph_ids'")?,
            snapshot_digest_blake3: snapshot_digest_blake3
                .ok_or("missing field 'snapshot_digest_blake3'")?,
        })
    }

    fn parse_opt_scalar_delta(&mut self) -> Result<Option<NarrativeDialogueScalarDelta>, String> {
        if self.parse_null() {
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
                "unknown field '{other}' in NarrativeDialogueScalarDelta"
            )),
        })?;
        Ok(Some(NarrativeDialogueScalarDelta {
            before: before.ok_or("missing field 'before'")?,
            after: after.ok_or("missing field 'after'")?,
        }))
    }

    fn parse_stats(&mut self) -> Result<NarrativeDialogueDeltaStats, String> {
        let mut default_locale_changed = None;
        let mut default_graph_changed = None;
        let mut active_graph_changed = None;
        let mut added_graphs = None;
        let mut updated_graphs = None;
        let mut removed_graphs = None;
        let mut protected_graphs_added = None;
        let mut protected_graphs_removed = None;
        let mut total_operations = None;
        self.parse_object(|p, key| match key {
            "default_locale_changed" => {
                default_locale_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "default_graph_changed" => {
                default_graph_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "active_graph_changed" => {
                active_graph_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "added_graphs" => {
                added_graphs = Some(p.parse_u32()?);
                Ok(())
            }
            "updated_graphs" => {
                updated_graphs = Some(p.parse_u32()?);
                Ok(())
            }
            "removed_graphs" => {
                removed_graphs = Some(p.parse_u32()?);
                Ok(())
            }
            "protected_graphs_added" => {
                protected_graphs_added = Some(p.parse_u32()?);
                Ok(())
            }
            "protected_graphs_removed" => {
                protected_graphs_removed = Some(p.parse_u32()?);
                Ok(())
            }
            "total_operations" => {
                total_operations = Some(p.parse_u32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeDialogueDeltaStats"
            )),
        })?;
        Ok(NarrativeDialogueDeltaStats {
            default_locale_changed: default_locale_changed
                .ok_or("missing field 'default_locale_changed'")?,
            default_graph_changed: default_graph_changed
                .ok_or("missing field 'default_graph_changed'")?,
            active_graph_changed: active_graph_changed
                .ok_or("missing field 'active_graph_changed'")?,
            added_graphs: added_graphs.ok_or("missing field 'added_graphs'")?,
            updated_graphs: updated_graphs.ok_or("missing field 'updated_graphs'")?,
            removed_graphs: removed_graphs.ok_or("missing field 'removed_graphs'")?,
            protected_graphs_added: protected_graphs_added
                .ok_or("missing field 'protected_graphs_added'")?,
            protected_graphs_removed: protected_graphs_removed
                .ok_or("missing field 'protected_graphs_removed'")?,
            total_operations: total_operations.ok_or("missing field 'total_operations'")?,
        })
    }

    fn parse_graph_delta_op(&mut self) -> Result<NarrativeDialogueGraphDeltaOp, String> {
        let mut result = None;
        self.parse_object(|p, variant| {
            if result.is_some() {
                return Err("multiple enum variants in NarrativeDialogueGraphDeltaOp".to_owned());
            }
            match variant {
                "Add" => {
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "after" => {
                            after = Some(p2.parse_graph_record()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Add")),
                    })?;
                    result = Some(NarrativeDialogueGraphDeltaOp::Add {
                        after: after.ok_or("missing field 'after' in Add")?,
                    });
                    Ok(())
                }
                "Update" => {
                    let mut before = None;
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_graph_record()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p2.parse_graph_record()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Update")),
                    })?;
                    result = Some(NarrativeDialogueGraphDeltaOp::Update {
                        before: before.ok_or("missing field 'before' in Update")?,
                        after: after.ok_or("missing field 'after' in Update")?,
                    });
                    Ok(())
                }
                "Remove" => {
                    let mut before = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_graph_record()?);
                            Ok(())
                        }
                        other => Err(format!("unknown field '{other}' in Remove")),
                    })?;
                    result = Some(NarrativeDialogueGraphDeltaOp::Remove {
                        before: before.ok_or("missing field 'before' in Remove")?,
                    });
                    Ok(())
                }
                other => Err(format!(
                    "unknown NarrativeDialogueGraphDeltaOp variant '{other}'"
                )),
            }
        })?;
        result.ok_or_else(|| "empty NarrativeDialogueGraphDeltaOp object".to_owned())
    }

    fn parse_graph_delta(&mut self) -> Result<NarrativeDialogueGraphDelta, String> {
        let mut graph_id = None;
        let mut op = None;
        self.parse_object(|p, field| match field {
            "graph_id" => {
                graph_id = Some(p.parse_string()?);
                Ok(())
            }
            "op" => {
                op = Some(p.parse_graph_delta_op()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeDialogueGraphDelta"
            )),
        })?;
        Ok(NarrativeDialogueGraphDelta {
            graph_id: graph_id.ok_or("missing field 'graph_id'")?,
            op: op.ok_or("missing field 'op'")?,
        })
    }

    fn parse_protected_graph_delta(
        &mut self,
    ) -> Result<NarrativeDialogueProtectedGraphDelta, String> {
        let mut graph_id = None;
        let mut op = None;
        self.parse_object(|p, field| match field {
            "graph_id" => {
                graph_id = Some(p.parse_string()?);
                Ok(())
            }
            "op" => {
                let s = p.parse_string()?;
                op = Some(NarrativeDialogueProtectedGraphDeltaOp::from_str_strict(&s)?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeDialogueProtectedGraphDelta"
            )),
        })?;
        Ok(NarrativeDialogueProtectedGraphDelta {
            graph_id: graph_id.ok_or("missing field 'graph_id'")?,
            op: op.ok_or("missing field 'op'")?,
        })
    }

    fn parse_patch(&mut self) -> Result<NarrativeDialogueDeltaPatch, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut target_digest_blake3 = None;
        let mut default_locale_delta = None;
        let mut default_graph_delta = None;
        let mut active_graph_delta = None;
        let mut graph_deltas = None;
        let mut protected_mainline_graph_deltas = None;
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
            "default_graph_delta" => {
                default_graph_delta = Some(p.parse_opt_scalar_delta()?);
                Ok(())
            }
            "active_graph_delta" => {
                active_graph_delta = Some(p.parse_opt_scalar_delta()?);
                Ok(())
            }
            "graph_deltas" => {
                graph_deltas = Some(p.parse_array(Self::parse_graph_delta)?);
                Ok(())
            }
            "protected_mainline_graph_deltas" => {
                protected_mainline_graph_deltas =
                    Some(p.parse_array(Self::parse_protected_graph_delta)?);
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
                "unknown field '{other}' in NarrativeDialogueDeltaPatch"
            )),
        })?;
        Ok(NarrativeDialogueDeltaPatch {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
            base_revision: base_revision.ok_or("missing field 'base_revision'")?,
            target_revision: target_revision.ok_or("missing field 'target_revision'")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing field 'base_digest_blake3'")?,
            target_digest_blake3: target_digest_blake3
                .ok_or("missing field 'target_digest_blake3'")?,
            default_locale_delta: default_locale_delta
                .ok_or("missing field 'default_locale_delta'")?,
            default_graph_delta: default_graph_delta
                .ok_or("missing field 'default_graph_delta'")?,
            active_graph_delta: active_graph_delta.ok_or("missing field 'active_graph_delta'")?,
            graph_deltas: graph_deltas.ok_or("missing field 'graph_deltas'")?,
            protected_mainline_graph_deltas: protected_mainline_graph_deltas
                .ok_or("missing field 'protected_mainline_graph_deltas'")?,
            stats: stats.ok_or("missing field 'stats'")?,
            payload_digest_blake3: payload_digest_blake3
                .ok_or("missing field 'payload_digest_blake3'")?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or("missing field 'patch_digest_blake3'")?,
        })
    }

    fn parse_rollback_plan(&mut self) -> Result<NarrativeDialogueDeltaRollbackPlan, String> {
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
                "unknown field '{other}' in NarrativeDialogueDeltaRollbackPlan"
            )),
        })?;
        Ok(NarrativeDialogueDeltaRollbackPlan {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
            from_revision: from_revision.ok_or("missing field 'from_revision'")?,
            to_revision: to_revision.ok_or("missing field 'to_revision'")?,
            expected_current_digest_blake3: expected_current_digest_blake3
                .ok_or("missing field 'expected_current_digest_blake3'")?,
            restored_digest_blake3: restored_digest_blake3
                .ok_or("missing field 'restored_digest_blake3'")?,
            inverse_patch: inverse_patch.ok_or("missing field 'inverse_patch'")?,
            rollback_digest_blake3: rollback_digest_blake3
                .ok_or("missing field 'rollback_digest_blake3'")?,
        })
    }

    fn parse_verification_report(
        &mut self,
    ) -> Result<NarrativeDialogueDeltaVerificationReport, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut target_digest_blake3 = None;
        let mut payload_digest_blake3 = None;
        let mut patch_digest_blake3 = None;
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
            "stats" => {
                stats = Some(p.parse_stats()?);
                Ok(())
            }
            "report_digest_blake3" => {
                report_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeDialogueDeltaVerificationReport"
            )),
        })?;
        Ok(NarrativeDialogueDeltaVerificationReport {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
            base_revision: base_revision.ok_or("missing field 'base_revision'")?,
            target_revision: target_revision.ok_or("missing field 'target_revision'")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing field 'base_digest_blake3'")?,
            target_digest_blake3: target_digest_blake3
                .ok_or("missing field 'target_digest_blake3'")?,
            payload_digest_blake3: payload_digest_blake3
                .ok_or("missing field 'payload_digest_blake3'")?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or("missing field 'patch_digest_blake3'")?,
            stats: stats.ok_or("missing field 'stats'")?,
            report_digest_blake3: report_digest_blake3
                .ok_or("missing field 'report_digest_blake3'")?,
        })
    }

    fn parse_diagnostic(&mut self) -> Result<NarrativeDialogueDeltaDiagnostic, String> {
        let mut severity = None;
        let mut code = None;
        let mut target_key = None;
        let mut message = None;
        self.parse_object(|p, key| match key {
            "severity" => {
                let s = p.parse_string()?;
                severity = Some(NarrativeDialogueDeltaDiagnosticSeverity::from_str_strict(
                    &s,
                )?);
                Ok(())
            }
            "code" => {
                let s = p.parse_string()?;
                code = Some(NarrativeDialogueDeltaDiagnosticCode::from_str_strict(&s)?);
                Ok(())
            }
            "target_key" => {
                target_key = Some(p.parse_opt_string()?);
                Ok(())
            }
            "message" => {
                message = Some(p.parse_string()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeDialogueDeltaDiagnostic"
            )),
        })?;
        Ok(NarrativeDialogueDeltaDiagnostic {
            severity: severity.ok_or("missing field 'severity'")?,
            code: code.ok_or("missing field 'code'")?,
            target_key: target_key.ok_or("missing field 'target_key'")?,
            message: message.ok_or("missing field 'message'")?,
        })
    }

    fn parse_diagnostic_summary(
        &mut self,
    ) -> Result<NarrativeDialogueDeltaDiagnosticSummary, String> {
        let mut error_count = None;
        let mut warning_count = None;
        let mut info_count = None;
        self.parse_object(|p, key| match key {
            "error_count" => {
                error_count = Some(p.parse_u32()?);
                Ok(())
            }
            "warning_count" => {
                warning_count = Some(p.parse_u32()?);
                Ok(())
            }
            "info_count" => {
                info_count = Some(p.parse_u32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeDialogueDeltaDiagnosticSummary"
            )),
        })?;
        Ok(NarrativeDialogueDeltaDiagnosticSummary {
            error_count: error_count.ok_or("missing field 'error_count'")?,
            warning_count: warning_count.ok_or("missing field 'warning_count'")?,
            info_count: info_count.ok_or("missing field 'info_count'")?,
        })
    }

    fn parse_diagnostic_report(
        &mut self,
    ) -> Result<NarrativeDialogueDeltaDiagnosticReport, String> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut patch_digest_blake3 = None;
        let mut passed = None;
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
            "summary" => {
                summary = Some(p.parse_diagnostic_summary()?);
                Ok(())
            }
            "diagnostics" => {
                diagnostics = Some(p.parse_array(Self::parse_diagnostic)?);
                Ok(())
            }
            "report_digest_blake3" => {
                report_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(format!(
                "unknown field '{other}' in NarrativeDialogueDeltaDiagnosticReport"
            )),
        })?;
        Ok(NarrativeDialogueDeltaDiagnosticReport {
            schema_version: schema_version.ok_or("missing field 'schema_version'")?,
            workspace_id: workspace_id.ok_or("missing field 'workspace_id'")?,
            base_revision: base_revision.ok_or("missing field 'base_revision'")?,
            target_revision: target_revision.ok_or("missing field 'target_revision'")?,
            base_digest_blake3: base_digest_blake3.ok_or("missing field 'base_digest_blake3'")?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or("missing field 'patch_digest_blake3'")?,
            passed: passed.ok_or("missing field 'passed'")?,
            summary: summary.ok_or("missing field 'summary'")?,
            diagnostics: diagnostics.ok_or("missing field 'diagnostics'")?,
            report_digest_blake3: report_digest_blake3
                .ok_or("missing field 'report_digest_blake3'")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mainline_intro_graph() -> NarrativeDialogueGraphRecord {
        NarrativeDialogueGraphRecord::new("mainline.intro", "Prologue Intro", "entry")
            .with_description("Protected prologue opening conversation")
            .with_protection(NarrativeDialogueProtectionPolicy::MainlineCore)
            .with_protected_node("entry")
            .with_tag("mainline")
            .with_node(
                NarrativeDialogueNode::new(
                    "entry",
                    NarrativeDialogueNodeKind::Line,
                    "dialogue.intro.welcome",
                )
                .with_speaker("npc.guide")
                .with_next_node("ask_ready")
                .with_protected_mainline(true)
                .with_set_flag("story.intro_seen"),
            )
            .with_node(
                NarrativeDialogueNode::new(
                    "ask_ready",
                    NarrativeDialogueNodeKind::Choice,
                    "dialogue.intro.ask_ready",
                )
                .with_speaker("npc.guide")
                .with_choice(
                    NarrativeDialogueChoice::new("yes", "dialogue.intro.choice_yes", "finish", 10)
                        .with_set_flag("story.accepted"),
                )
                .with_choice(NarrativeDialogueChoice::new(
                    "later",
                    "dialogue.intro.choice_later",
                    "finish",
                    20,
                )),
            )
            .with_node(
                NarrativeDialogueNode::new(
                    "finish",
                    NarrativeDialogueNodeKind::End,
                    "dialogue.intro.bye",
                )
                .with_speaker("npc.guide"),
            )
    }

    fn side_quest_graph_v1() -> NarrativeDialogueGraphRecord {
        NarrativeDialogueGraphRecord::new("side.merchant", "Village Merchant", "greet")
            .with_description("Optional village shopkeeper dialogue")
            .with_protection(NarrativeDialogueProtectionPolicy::Standard)
            .with_tag("side")
            .with_metadata("region", "village")
            .with_node(
                NarrativeDialogueNode::new(
                    "greet",
                    NarrativeDialogueNodeKind::Choice,
                    "dialogue.merchant.greet",
                )
                .with_speaker("npc.merchant")
                .with_choice(
                    NarrativeDialogueChoice::new("buy", "dialogue.merchant.buy", "shop_info", 10)
                        .with_required_flag("story.intro_seen"),
                )
                .with_choice(NarrativeDialogueChoice::new(
                    "leave",
                    "dialogue.merchant.leave",
                    "farewell",
                    20,
                )),
            )
            .with_node(
                NarrativeDialogueNode::new(
                    "shop_info",
                    NarrativeDialogueNodeKind::Jump,
                    "dialogue.merchant.stock",
                )
                .with_speaker("npc.merchant")
                .with_next_node("greet"),
            )
            .with_node(
                NarrativeDialogueNode::new(
                    "farewell",
                    NarrativeDialogueNodeKind::End,
                    "dialogue.merchant.bye",
                )
                .with_speaker("npc.merchant"),
            )
    }

    fn side_quest_graph_v2() -> NarrativeDialogueGraphRecord {
        NarrativeDialogueGraphRecord::new("side.merchant", "Village Merchant v2", "greet")
            .with_description("Expanded shopkeeper dialogue with rumor option")
            .with_protection(NarrativeDialogueProtectionPolicy::Standard)
            .with_tag("side")
            .with_tag("rumor")
            .with_metadata("region", "village")
            .with_node(
                NarrativeDialogueNode::new(
                    "greet",
                    NarrativeDialogueNodeKind::Choice,
                    "dialogue.merchant.greet_v2",
                )
                .with_speaker("npc.merchant")
                .with_choice(
                    NarrativeDialogueChoice::new("buy", "dialogue.merchant.buy", "shop_info", 10)
                        .with_required_flag("story.intro_seen"),
                )
                .with_choice(
                    NarrativeDialogueChoice::new(
                        "rumor",
                        "dialogue.merchant.rumor",
                        "rumor_line",
                        15,
                    )
                    .with_set_flag("quest.rumor_heard"),
                )
                .with_choice(NarrativeDialogueChoice::new(
                    "leave",
                    "dialogue.merchant.leave",
                    "farewell",
                    20,
                )),
            )
            .with_node(
                NarrativeDialogueNode::new(
                    "shop_info",
                    NarrativeDialogueNodeKind::Jump,
                    "dialogue.merchant.stock",
                )
                .with_speaker("npc.merchant")
                .with_next_node("greet"),
            )
            .with_node(
                NarrativeDialogueNode::new(
                    "rumor_line",
                    NarrativeDialogueNodeKind::Line,
                    "dialogue.merchant.rumor_body",
                )
                .with_speaker("npc.merchant")
                .with_next_node("farewell"),
            )
            .with_node(
                NarrativeDialogueNode::new(
                    "farewell",
                    NarrativeDialogueNodeKind::End,
                    "dialogue.merchant.bye",
                )
                .with_speaker("npc.merchant"),
            )
    }

    fn temp_event_graph() -> NarrativeDialogueGraphRecord {
        NarrativeDialogueGraphRecord::new("event.festival", "Harvest Festival", "start").with_node(
            NarrativeDialogueNode::new(
                "start",
                NarrativeDialogueNodeKind::End,
                "dialogue.festival.hello",
            )
            .with_speaker("npc.host"),
        )
    }

    fn dlc_quest_graph() -> NarrativeDialogueGraphRecord {
        NarrativeDialogueGraphRecord::new("dlc.citadel", "Citadel Gate", "gate_entry").with_node(
            NarrativeDialogueNode::new(
                "gate_entry",
                NarrativeDialogueNodeKind::End,
                "dialogue.citadel.entry",
            )
            .with_speaker("npc.warden"),
        )
    }

    fn base_snapshot() -> NarrativeDialogueSetSnapshot {
        NarrativeDialogueSetSnapshot::builder("game.narrative_dialogues", 1)
            .default_locale("zh-CN")
            .default_graph_id("mainline.intro")
            .active_graph_id("side.merchant")
            .graph(mainline_intro_graph())
            .graph(side_quest_graph_v1())
            .graph(temp_event_graph())
            .protected_mainline_graph("mainline.intro")
            .build()
            .expect("base snapshot should build")
    }

    fn target_snapshot() -> NarrativeDialogueSetSnapshot {
        NarrativeDialogueSetSnapshot::builder("game.narrative_dialogues", 2)
            .default_locale("en-US")
            .default_graph_id("mainline.intro")
            .active_graph_id("dlc.citadel")
            .graph(mainline_intro_graph())
            .graph(side_quest_graph_v2())
            .graph(dlc_quest_graph())
            .protected_mainline_graph("mainline.intro")
            .build()
            .expect("target snapshot should build")
    }

    #[test]
    fn unit_plan_preflight_apply_and_rollback_roundtrip() {
        let base = base_snapshot();
        let target = target_snapshot();

        let (patch, planned_rb) =
            plan_narrative_dialogue_delta_with_rollback(&base, &target).expect("plan");
        assert!(patch.verify_self_digest());
        assert!(planned_rb.verify_self_digest());
        assert!(patch.stats.default_locale_changed);
        assert!(!patch.stats.default_graph_changed);
        assert!(patch.stats.active_graph_changed);
        assert_eq!(patch.stats.added_graphs, 1);
        assert_eq!(patch.stats.updated_graphs, 1);
        assert_eq!(patch.stats.removed_graphs, 1);
        assert_eq!(patch.stats.total_operations, 5);

        let standalone_rb =
            build_narrative_dialogue_rollback_plan(&base, &target).expect("rollback plan");
        assert_eq!(planned_rb, standalone_rb);

        let diag = preflight_narrative_dialogue_delta(&base, &patch);
        assert!(diag.passed, "diagnostics: {:?}", diag.diagnostics);
        assert!(diag.verify_self_digest());
        assert_eq!(diag, diagnose_narrative_dialogue_delta(&base, &patch));

        let receipt = verify_narrative_dialogue_delta(&base, &patch).expect("verify");
        assert!(receipt.verify_self_digest());
        assert_eq!(receipt.payload_digest_blake3, patch.payload_digest_blake3);
        assert_eq!(receipt.patch_digest_blake3, patch.patch_digest_blake3);

        let mut working = base.clone();
        let outcome = apply_narrative_dialogue_delta(&mut working, &patch).expect("apply");
        assert_eq!(working, target);
        assert_eq!(outcome.applied_snapshot, target);
        assert_eq!(outcome.rollback_plan, planned_rb);
        assert_eq!(outcome.verification_report, receipt);

        let rb_receipt =
            apply_narrative_dialogue_delta_rollback(&mut working, &outcome.rollback_plan)
                .expect("rollback");
        assert!(rb_receipt.verify_self_digest());
        assert_eq!(working, base);
        assert_eq!(working.snapshot_digest_blake3, base.snapshot_digest_blake3);
    }

    #[test]
    fn unit_protected_mainline_graph_and_node_guards_zero_side_effect() {
        let base = base_snapshot();

        let mut mutated_intro = mainline_intro_graph();
        mutated_intro.entry_node_id = "ask_ready".to_owned();
        mutated_intro.protected_node_ids.remove("entry");
        mutated_intro.nodes.remove("entry");

        let target = NarrativeDialogueSetSnapshot::builder("game.narrative_dialogues", 2)
            .default_locale("zh-CN")
            .default_graph_id("mainline.intro")
            .active_graph_id("side.merchant")
            .graph(mutated_intro)
            .graph(side_quest_graph_v1())
            .graph(temp_event_graph())
            .protected_mainline_graph("mainline.intro")
            .build()
            .expect("target builds");
        let patch = plan_narrative_dialogue_delta(&base, &target).expect("plan");

        let report = preflight_narrative_dialogue_delta(&base, &patch);
        assert!(!report.passed);
        assert!(report.has_code(NarrativeDialogueDeltaDiagnosticCode::LockedGraphMutationDenied));
        assert!(
            report
                .has_code(NarrativeDialogueDeltaDiagnosticCode::ProtectedMainlineNodeRemovalDenied)
        );

        let mut live = base.clone();
        let err = apply_narrative_dialogue_delta(&mut live, &patch).expect_err("must reject");
        assert!(matches!(
            err,
            NarrativeDialogueDeltaError::PreflightFailed { .. }
        ));
        assert_eq!(live, base);

        let mut opts = NarrativeDialogueDeltaPreflightOptions::default();
        opts.approved_locked_graph_ids
            .insert("mainline.intro".to_owned());
        opts.approved_protected_node_ids
            .insert("mainline.intro::entry".to_owned());
        let outcome =
            apply_narrative_dialogue_delta_with_options(&mut live, &patch, &opts).expect("apply");
        assert_eq!(live, target);
        apply_narrative_dialogue_delta_rollback(&mut live, &outcome.rollback_plan)
            .expect("rollback");
        assert_eq!(live, base);
    }

    #[test]
    fn unit_graph_validation_rejects_dangling_orphan_dead_end_and_cycles() {
        let dangling = NarrativeDialogueGraphRecord::new("g.dangling", "Dangling", "a").with_node(
            NarrativeDialogueNode::new("a", NarrativeDialogueNodeKind::Line, "loc.a")
                .with_next_node("missing"),
        );
        assert!(matches!(
            dangling.validate(),
            Err(NarrativeDialogueDeltaError::DanglingTargetNode { .. })
        ));

        let orphan = NarrativeDialogueGraphRecord::new("g.orphan", "Orphan", "a")
            .with_node(NarrativeDialogueNode::new(
                "a",
                NarrativeDialogueNodeKind::End,
                "loc.a",
            ))
            .with_node(NarrativeDialogueNode::new(
                "b",
                NarrativeDialogueNodeKind::End,
                "loc.b",
            ));
        assert!(matches!(
            orphan.validate(),
            Err(NarrativeDialogueDeltaError::OrphanUnreachableNode { .. })
        ));

        let dead_end = NarrativeDialogueGraphRecord::new("g.dead", "Dead End", "a").with_node(
            NarrativeDialogueNode::new("a", NarrativeDialogueNodeKind::Choice, "loc.a"),
        );
        assert!(matches!(
            dead_end.validate(),
            Err(NarrativeDialogueDeltaError::NonTerminalDeadEnd { .. })
        ));

        let self_loop = NarrativeDialogueGraphRecord::new("g.loop", "Self Loop", "a")
            .with_node(
                NarrativeDialogueNode::new("a", NarrativeDialogueNodeKind::Choice, "loc.a")
                    .with_choice(NarrativeDialogueChoice::new("c1", "loc.c1", "a", 1))
                    .with_choice(NarrativeDialogueChoice::new("c2", "loc.c2", "end", 2)),
            )
            .with_node(NarrativeDialogueNode::new(
                "end",
                NarrativeDialogueNodeKind::End,
                "loc.end",
            ));
        assert!(matches!(
            self_loop.validate(),
            Err(NarrativeDialogueDeltaError::IllegalChoiceCycle { .. })
        ));

        let no_exit_cycle = NarrativeDialogueGraphRecord::new("g.inf", "No Exit", "a")
            .with_node(
                NarrativeDialogueNode::new("a", NarrativeDialogueNodeKind::Line, "loc.a")
                    .with_next_node("b"),
            )
            .with_node(
                NarrativeDialogueNode::new("b", NarrativeDialogueNodeKind::Line, "loc.b")
                    .with_next_node("a"),
            );
        assert!(matches!(
            no_exit_cycle.validate(),
            Err(NarrativeDialogueDeltaError::IllegalChoiceCycle { .. })
        ));

        let contradictory = NarrativeDialogueGraphRecord::new("g.flag", "Flag Conflict", "a")
            .with_node(
                NarrativeDialogueNode::new("a", NarrativeDialogueNodeKind::End, "loc.a")
                    .with_required_flag("flag.x")
                    .with_forbidden_flag("flag.x"),
            );
        assert!(matches!(
            contradictory.validate(),
            Err(NarrativeDialogueDeltaError::ContradictoryFlagCondition { .. })
        ));
    }

    #[test]
    fn unit_dual_layer_digest_tamper_and_baseline_drift_rejected() {
        let base = base_snapshot();
        let target = target_snapshot();
        let patch = plan_narrative_dialogue_delta(&base, &target).expect("plan");

        let mut payload_tampered = patch.clone();
        payload_tampered
            .active_graph_delta
            .as_mut()
            .expect("active delta")
            .after = "mainline.intro".to_owned();
        assert!(!payload_tampered.verify_self_digest());
        let diag = preflight_narrative_dialogue_delta(&base, &payload_tampered);
        assert!(!diag.passed);
        assert!(diag.has_code(NarrativeDialogueDeltaDiagnosticCode::PayloadDigestMismatch));

        let mut envelope_tampered = patch.clone();
        envelope_tampered.target_revision = 99;
        assert!(!envelope_tampered.verify_self_digest());
        let diag2 = preflight_narrative_dialogue_delta(&base, &envelope_tampered);
        assert!(!diag2.passed);
        assert!(!diag2.has_code(NarrativeDialogueDeltaDiagnosticCode::PayloadDigestMismatch));
        assert!(diag2.has_code(NarrativeDialogueDeltaDiagnosticCode::PatchDigestMismatch));

        let drift_diag = preflight_narrative_dialogue_delta(&target, &patch);
        assert!(!drift_diag.passed);
        assert!(drift_diag.has_code(NarrativeDialogueDeltaDiagnosticCode::RevisionDrift));
        assert!(drift_diag.has_code(NarrativeDialogueDeltaDiagnosticCode::BaseDigestDrift));
    }

    #[test]
    fn unit_canonical_ron_and_json_roundtrip_with_buffer_reuse() {
        let base = base_snapshot();
        let target = target_snapshot();
        let (patch, rb) =
            plan_narrative_dialogue_delta_with_rollback(&base, &target).expect("plan");
        let diag = preflight_narrative_dialogue_delta(&base, &patch);
        let receipt = verify_narrative_dialogue_delta(&base, &patch).expect("verify");

        let mut ron_buf = String::from("stale");
        let mut json_buf = String::from("stale");

        base.to_canonical_ron_into(&mut ron_buf).expect("snap ron");
        assert!(!ron_buf.contains('\r'));
        assert_eq!(
            NarrativeDialogueSetSnapshot::from_ron_str(&ron_buf).expect("parse"),
            base
        );

        base.to_deterministic_json_into(&mut json_buf);
        assert!(!json_buf.contains('\r'));
        assert_eq!(
            NarrativeDialogueSetSnapshot::from_json_str(&json_buf).expect("parse"),
            base
        );

        patch
            .to_canonical_ron_into(&mut ron_buf)
            .expect("patch ron");
        assert_eq!(
            NarrativeDialogueDeltaPatch::from_ron_str(&ron_buf).expect("parse"),
            patch
        );

        patch.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            NarrativeDialogueDeltaPatch::from_json_str(&json_buf).expect("parse"),
            patch
        );

        rb.to_canonical_ron_into(&mut ron_buf).expect("rb ron");
        assert_eq!(
            NarrativeDialogueDeltaRollbackPlan::from_ron_str(&ron_buf).expect("parse"),
            rb
        );

        rb.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            NarrativeDialogueDeltaRollbackPlan::from_json_str(&json_buf).expect("parse"),
            rb
        );

        receipt
            .to_canonical_ron_into(&mut ron_buf)
            .expect("receipt ron");
        assert_eq!(
            NarrativeDialogueDeltaVerificationReport::from_ron_str(&ron_buf).expect("parse"),
            receipt
        );

        receipt.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            NarrativeDialogueDeltaVerificationReport::from_json_str(&json_buf).expect("parse"),
            receipt
        );

        diag.to_canonical_ron_into(&mut ron_buf).expect("diag ron");
        assert_eq!(
            NarrativeDialogueDeltaDiagnosticReport::from_ron_str(&ron_buf).expect("parse"),
            diag
        );

        diag.to_deterministic_json_into(&mut json_buf);
        assert_eq!(
            NarrativeDialogueDeltaDiagnosticReport::from_json_str(&json_buf).expect("parse"),
            diag
        );
    }
}

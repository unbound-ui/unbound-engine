use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::graph_schema::{
    AnimGraphDocument, AnimGraphStateDoc, AnimParamDoc, AnimParamValueDoc, GraphDiagnostic,
    GraphDiagnosticSeverity, GraphTransitionDoc, PoseNodeDoc, sanitize_signed_f32,
};
use crate::timeline::TimelinePanel;

/// Coalescing key for continuous drags in `GraphEditSession` (mirrors `SceneMergeKey`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GraphMergeKey {
    pub target_id: String,
    pub field: String,
    pub drag_session_id: u64,
}

impl GraphMergeKey {
    #[must_use]
    pub fn new(
        target_id: impl Into<String>,
        field: impl Into<String>,
        drag_session_id: u64,
    ) -> Self {
        Self {
            target_id: target_id.into(),
            field: field.into(),
            drag_session_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphEditError {
    DuplicateId {
        kind: &'static str,
        id: String,
    },
    NotFound {
        kind: &'static str,
        id: String,
    },
    InvalidNodeKind {
        node_id: String,
        expected: &'static str,
    },
    InvalidArgument {
        message: String,
    },
    ValidationBlocked {
        error_count: usize,
        diagnostics: Vec<GraphDiagnostic>,
    },
    Io {
        path: String,
        message: String,
    },
    Serialization {
        message: String,
    },
}

impl fmt::Display for GraphEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateId { kind, id } => write!(f, "duplicate {kind} id `{id}`"),
            Self::NotFound { kind, id } => write!(f, "{kind} `{id}` not found"),
            Self::InvalidNodeKind { node_id, expected } => {
                write!(f, "node `{node_id}` is not a {expected}")
            }
            Self::InvalidArgument { message } => write!(f, "invalid argument: {message}"),
            Self::ValidationBlocked { error_count, .. } => {
                write!(f, "save blocked by {error_count} validation error(s)")
            }
            Self::Io { path, message } => write!(f, "io error at `{path}`: {message}"),
            Self::Serialization { message } => write!(f, "serialization error: {message}"),
        }
    }
}

impl std::error::Error for GraphEditError {}

/// Deterministic SSOT edit commands for `AnimGraphDocument`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GraphEditCommand {
    AddNode {
        node_id: String,
        node: PoseNodeDoc,
        layout_pos: Option<[f32; 2]>,
    },
    RemoveNode {
        node_id: String,
    },
    /// Moves a node on the 2D canvas (`editor_layout` only — never affects `graph_structure_hash`).
    MoveNode {
        node_id: String,
        new_pos: [f32; 2],
        merge_key: Option<GraphMergeKey>,
    },
    AddState {
        machine_node_id: String,
        state_id: String,
        state: AnimGraphStateDoc,
    },
    RemoveState {
        machine_node_id: String,
        state_id: String,
    },
    AddTransition {
        machine_node_id: String,
        transition: GraphTransitionDoc,
    },
    RemoveTransition {
        machine_node_id: String,
        rule_id: String,
    },
    SetParameter {
        param_name: String,
        param_def: AnimParamDoc,
    },
    RemoveParameter {
        param_name: String,
    },
    SetRootNode {
        root_node: String,
    },
    UpdateBlend1DSample {
        node_id: String,
        sample_index: usize,
        threshold: f32,
        speed: f32,
        merge_key: Option<GraphMergeKey>,
    },
    UpdateBlend2DSample {
        node_id: String,
        sample_index: usize,
        position: [f32; 2],
        speed: f32,
        merge_key: Option<GraphMergeKey>,
    },
}

impl GraphEditCommand {
    #[must_use]
    fn merge_key(&self) -> Option<&GraphMergeKey> {
        match self {
            Self::MoveNode { merge_key, .. }
            | Self::UpdateBlend1DSample { merge_key, .. }
            | Self::UpdateBlend2DSample { merge_key, .. } => merge_key.as_ref(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct GraphUndoEntry {
    before: AnimGraphDocument,
    after: AnimGraphDocument,
    merge_key: Option<GraphMergeKey>,
}

/// SSOT Undo/Redo editing session for `.animgraph.ron` documents.
#[derive(Debug, Clone)]
pub struct GraphEditSession {
    document: AnimGraphDocument,
    undo_stack: Vec<GraphUndoEntry>,
    redo_stack: Vec<GraphUndoEntry>,
    dirty: bool,
    revision: u64,
    last_diagnostics: Vec<GraphDiagnostic>,
}

impl GraphEditSession {
    #[must_use]
    pub fn new(document: AnimGraphDocument) -> Self {
        let last_diagnostics = document.validate();
        Self {
            document,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            dirty: false,
            revision: 0,
            last_diagnostics,
        }
    }

    #[must_use]
    pub const fn document(&self) -> &AnimGraphDocument {
        &self.document
    }

    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    #[must_use]
    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    #[must_use]
    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    #[must_use]
    pub fn undo_len(&self) -> usize {
        self.undo_stack.len()
    }

    #[must_use]
    pub fn redo_len(&self) -> usize {
        self.redo_stack.len()
    }

    #[must_use]
    pub fn graph_structure_hash(&self) -> [u8; 32] {
        self.document.graph_structure_hash()
    }

    #[must_use]
    pub fn graph_structure_hash_hex(&self) -> String {
        self.document.graph_structure_hash_hex()
    }

    #[must_use]
    pub fn last_diagnostics(&self) -> &[GraphDiagnostic] {
        &self.last_diagnostics
    }

    pub fn validate(&mut self) -> &[GraphDiagnostic] {
        self.last_diagnostics = self.document.validate();
        &self.last_diagnostics
    }

    pub fn apply(&mut self, command: GraphEditCommand) -> Result<(), GraphEditError> {
        let merge_key = command.merge_key().cloned();
        let before = self.document.clone();
        let mut next = self.document.clone();
        apply_command_to_doc(&mut next, command)?;

        if next == before {
            return Ok(());
        }

        if let Some(ref key) = merge_key
            && let Some(top) = self.undo_stack.last_mut()
            && top.merge_key.as_ref() == Some(key)
        {
            top.after = next.clone();
        } else {
            self.undo_stack.push(GraphUndoEntry {
                before,
                after: next.clone(),
                merge_key,
            });
        }

        self.document = next;
        self.redo_stack.clear();
        self.dirty = true;
        self.revision = self.revision.saturating_add(1);
        self.last_diagnostics = self.document.validate();
        Ok(())
    }

    pub fn undo(&mut self) -> bool {
        let Some(entry) = self.undo_stack.pop() else {
            return false;
        };
        self.document = entry.before.clone();
        self.redo_stack.push(entry);
        self.dirty = !self.undo_stack.is_empty();
        self.revision = self.revision.saturating_add(1);
        self.last_diagnostics = self.document.validate();
        true
    }

    pub fn redo(&mut self) -> bool {
        let Some(entry) = self.redo_stack.pop() else {
            return false;
        };
        self.document = entry.after.clone();
        self.undo_stack.push(entry);
        self.dirty = true;
        self.revision = self.revision.saturating_add(1);
        self.last_diagnostics = self.document.validate();
        true
    }

    pub fn save_canonical_ron(&mut self, path: &Path) -> Result<String, GraphEditError> {
        let diagnostics = self.document.validate();
        self.last_diagnostics = diagnostics.clone();
        let error_count = diagnostics
            .iter()
            .filter(|d| d.severity == GraphDiagnosticSeverity::Error)
            .count();
        if error_count > 0 {
            return Err(GraphEditError::ValidationBlocked {
                error_count,
                diagnostics,
            });
        }
        let ron_text =
            self.document
                .to_canonical_ron()
                .map_err(|err| GraphEditError::Serialization {
                    message: err.to_string(),
                })?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| GraphEditError::Io {
                path: parent.display().to_string(),
                message: err.to_string(),
            })?;
        }
        let tmp_path = path.with_extension("ron.tmp");
        fs::write(&tmp_path, &ron_text).map_err(|err| GraphEditError::Io {
            path: tmp_path.display().to_string(),
            message: err.to_string(),
        })?;
        fs::rename(&tmp_path, path).map_err(|err| GraphEditError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        self.dirty = false;
        Ok(ron_text)
    }
}

fn apply_command_to_doc(
    doc: &mut AnimGraphDocument,
    command: GraphEditCommand,
) -> Result<(), GraphEditError> {
    match command {
        GraphEditCommand::AddNode {
            node_id,
            node,
            layout_pos,
        } => {
            if node_id.trim().is_empty() {
                return Err(GraphEditError::InvalidArgument {
                    message: String::from("node_id must not be empty"),
                });
            }
            if doc.nodes.contains_key(&node_id) {
                return Err(GraphEditError::DuplicateId {
                    kind: "node",
                    id: node_id,
                });
            }
            doc.nodes.insert(node_id.clone(), node);
            if let Some(pos) = layout_pos {
                let sanitized = [sanitize_signed_f32(pos[0]), sanitize_signed_f32(pos[1])];
                doc.editor_layout
                    .get_or_insert_with(BTreeMap::new)
                    .insert(node_id, sanitized);
            }
            Ok(())
        }
        GraphEditCommand::RemoveNode { node_id } => {
            if doc.nodes.remove(&node_id).is_none() {
                return Err(GraphEditError::NotFound {
                    kind: "node",
                    id: node_id,
                });
            }
            if let Some(layout) = doc.editor_layout.as_mut() {
                layout.remove(&node_id);
            }
            Ok(())
        }
        GraphEditCommand::MoveNode {
            node_id, new_pos, ..
        } => {
            if !doc.nodes.contains_key(&node_id) {
                return Err(GraphEditError::NotFound {
                    kind: "node",
                    id: node_id,
                });
            }
            if !new_pos[0].is_finite() || !new_pos[1].is_finite() {
                return Err(GraphEditError::InvalidArgument {
                    message: String::from("layout coordinates must be finite"),
                });
            }
            let sanitized = [
                sanitize_signed_f32(new_pos[0]),
                sanitize_signed_f32(new_pos[1]),
            ];
            doc.editor_layout
                .get_or_insert_with(BTreeMap::new)
                .insert(node_id, sanitized);
            Ok(())
        }
        GraphEditCommand::AddState {
            machine_node_id,
            state_id,
            state,
        } => {
            if state_id.trim().is_empty() {
                return Err(GraphEditError::InvalidArgument {
                    message: String::from("state_id must not be empty"),
                });
            }
            let Some(node) = doc.nodes.get_mut(&machine_node_id) else {
                return Err(GraphEditError::NotFound {
                    kind: "node",
                    id: machine_node_id,
                });
            };
            let PoseNodeDoc::StateMachine(sm) = node else {
                return Err(GraphEditError::InvalidNodeKind {
                    node_id: machine_node_id,
                    expected: "StateMachine",
                });
            };
            if sm.states.contains_key(&state_id) {
                return Err(GraphEditError::DuplicateId {
                    kind: "state",
                    id: state_id,
                });
            }
            sm.states.insert(state_id, state);
            Ok(())
        }
        GraphEditCommand::RemoveState {
            machine_node_id,
            state_id,
        } => {
            let Some(node) = doc.nodes.get_mut(&machine_node_id) else {
                return Err(GraphEditError::NotFound {
                    kind: "node",
                    id: machine_node_id,
                });
            };
            let PoseNodeDoc::StateMachine(sm) = node else {
                return Err(GraphEditError::InvalidNodeKind {
                    node_id: machine_node_id,
                    expected: "StateMachine",
                });
            };
            if sm.states.remove(&state_id).is_none() {
                return Err(GraphEditError::NotFound {
                    kind: "state",
                    id: state_id,
                });
            }
            sm.transitions
                .retain(|t| t.to != state_id && t.from.as_deref() != Some(state_id.as_str()));
            Ok(())
        }
        GraphEditCommand::AddTransition {
            machine_node_id,
            transition,
        } => {
            if transition.rule_id.trim().is_empty() {
                return Err(GraphEditError::InvalidArgument {
                    message: String::from("transition rule_id must not be empty"),
                });
            }
            let Some(node) = doc.nodes.get_mut(&machine_node_id) else {
                return Err(GraphEditError::NotFound {
                    kind: "node",
                    id: machine_node_id,
                });
            };
            let PoseNodeDoc::StateMachine(sm) = node else {
                return Err(GraphEditError::InvalidNodeKind {
                    node_id: machine_node_id,
                    expected: "StateMachine",
                });
            };
            if sm
                .transitions
                .iter()
                .any(|t| t.rule_id == transition.rule_id)
            {
                return Err(GraphEditError::DuplicateId {
                    kind: "transition",
                    id: transition.rule_id,
                });
            }
            sm.transitions.push(transition);
            Ok(())
        }
        GraphEditCommand::RemoveTransition {
            machine_node_id,
            rule_id,
        } => {
            let Some(node) = doc.nodes.get_mut(&machine_node_id) else {
                return Err(GraphEditError::NotFound {
                    kind: "node",
                    id: machine_node_id,
                });
            };
            let PoseNodeDoc::StateMachine(sm) = node else {
                return Err(GraphEditError::InvalidNodeKind {
                    node_id: machine_node_id,
                    expected: "StateMachine",
                });
            };
            let prev_len = sm.transitions.len();
            sm.transitions.retain(|t| t.rule_id != rule_id);
            if sm.transitions.len() == prev_len {
                return Err(GraphEditError::NotFound {
                    kind: "transition",
                    id: rule_id,
                });
            }
            Ok(())
        }
        GraphEditCommand::SetParameter {
            param_name,
            param_def,
        } => {
            if param_name.trim().is_empty() {
                return Err(GraphEditError::InvalidArgument {
                    message: String::from("param_name must not be empty"),
                });
            }
            doc.parameters.insert(param_name, param_def);
            Ok(())
        }
        GraphEditCommand::RemoveParameter { param_name } => {
            if doc.parameters.remove(&param_name).is_none() {
                return Err(GraphEditError::NotFound {
                    kind: "parameter",
                    id: param_name,
                });
            }
            Ok(())
        }
        GraphEditCommand::SetRootNode { root_node } => {
            if !doc.nodes.contains_key(&root_node) {
                return Err(GraphEditError::NotFound {
                    kind: "node",
                    id: root_node,
                });
            }
            doc.root_node = root_node;
            Ok(())
        }
        GraphEditCommand::UpdateBlend1DSample {
            node_id,
            sample_index,
            threshold,
            speed,
            ..
        } => {
            if !threshold.is_finite() || !speed.is_finite() || speed < 0.0 {
                return Err(GraphEditError::InvalidArgument {
                    message: String::from("Blend1D threshold/speed must be finite (speed >= 0)"),
                });
            }
            let Some(node) = doc.nodes.get_mut(&node_id) else {
                return Err(GraphEditError::NotFound {
                    kind: "node",
                    id: node_id,
                });
            };
            let PoseNodeDoc::Blend1D { samples, .. } = node else {
                return Err(GraphEditError::InvalidNodeKind {
                    node_id,
                    expected: "Blend1D",
                });
            };
            let Some(sample) = samples.get_mut(sample_index) else {
                return Err(GraphEditError::InvalidArgument {
                    message: format!("sample index {sample_index} out of range"),
                });
            };
            sample.threshold = sanitize_signed_f32(threshold);
            sample.speed = sanitize_signed_f32(speed);
            Ok(())
        }
        GraphEditCommand::UpdateBlend2DSample {
            node_id,
            sample_index,
            position,
            speed,
            ..
        } => {
            if !position[0].is_finite()
                || !position[1].is_finite()
                || !speed.is_finite()
                || speed < 0.0
            {
                return Err(GraphEditError::InvalidArgument {
                    message: String::from("Blend2D position/speed must be finite (speed >= 0)"),
                });
            }
            let Some(node) = doc.nodes.get_mut(&node_id) else {
                return Err(GraphEditError::NotFound {
                    kind: "node",
                    id: node_id,
                });
            };
            let PoseNodeDoc::Blend2D { samples, .. } = node else {
                return Err(GraphEditError::InvalidNodeKind {
                    node_id,
                    expected: "Blend2D",
                });
            };
            let Some(sample) = samples.get_mut(sample_index) else {
                return Err(GraphEditError::InvalidArgument {
                    message: format!("sample index {sample_index} out of range"),
                });
            };
            sample.position = [
                sanitize_signed_f32(position[0]),
                sanitize_signed_f32(position[1]),
            ];
            sample.speed = sanitize_signed_f32(speed);
            Ok(())
        }
    }
}

/// Active state machine highlight captured at a specific simulation tick.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActiveStateHighlight {
    pub machine_id: String,
    pub active_state_id: String,
    pub state_time_sec: f32,
    pub crossfade_target: Option<String>,
    pub crossfade_weight: f32,
    pub transition_count: u64,
}

/// Per-tick AnimGraph runtime snapshot used for PIE overlay and TimeMachine scrub linkage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnimGraphTickSnapshot {
    pub sim_tick: u64,
    pub entity_bits: u64,
    pub graph_id: String,
    pub structure_hash_hex: String,
    pub params: BTreeMap<String, AnimParamValueDoc>,
    pub active_states: BTreeMap<String, ActiveStateHighlight>,
    pub active_notifies: Vec<String>,
    pub recent_events: Vec<String>,
}

/// Non-3D AnimGraph node editor panel with SSOT editing and `TimelinePanel` scrub highlight.
#[derive(Debug, Default)]
pub struct AnimGraphPanel {
    session: Option<GraphEditSession>,
    selected_node_id: Option<String>,
    selected_entity_bits: Option<u64>,
    runtime_history: BTreeMap<u64, AnimGraphTickSnapshot>,
    active_highlight: Option<AnimGraphTickSnapshot>,
    synced_timeline_tick: Option<u64>,
    structure_hash_mismatch: bool,
}

impl AnimGraphPanel {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open_document(&mut self, document: AnimGraphDocument) {
        self.session = Some(GraphEditSession::new(document));
        self.selected_node_id = None;
        self.structure_hash_mismatch = false;
    }

    #[must_use]
    pub const fn session(&self) -> Option<&GraphEditSession> {
        self.session.as_ref()
    }

    #[must_use]
    pub fn session_mut(&mut self) -> Option<&mut GraphEditSession> {
        self.session.as_mut()
    }

    pub fn select_node(&mut self, node_id: Option<String>) {
        self.selected_node_id = node_id;
    }

    #[must_use]
    pub fn selected_node_id(&self) -> Option<&str> {
        self.selected_node_id.as_deref()
    }

    pub fn select_entity(&mut self, entity_bits: Option<u64>) {
        self.selected_entity_bits = entity_bits;
    }

    #[must_use]
    pub const fn selected_entity_bits(&self) -> Option<u64> {
        self.selected_entity_bits
    }

    /// Records a per-tick runtime snapshot for PIE / TimeMachine scrubbing.
    pub fn record_runtime_tick(&mut self, snapshot: AnimGraphTickSnapshot) {
        self.runtime_history.insert(snapshot.sim_tick, snapshot);
    }

    #[must_use]
    pub fn recorded_tick_count(&self) -> usize {
        self.runtime_history.len()
    }

    /// Synchronizes panel highlight with `TimelinePanel`'s active cursor (`selected_tick` or `playhead_tick`).
    ///
    /// If a document is open and the historical snapshot's `structure_hash_hex` does not match
    /// the current document's `graph_structure_hash_hex()`, sets `structure_hash_mismatch = true`
    /// and clears the highlight instead of silently misaligning topology.
    pub fn sync_with_timeline(
        &mut self,
        timeline: &TimelinePanel,
    ) -> Option<&AnimGraphTickSnapshot> {
        let cursor_tick = timeline
            .selected_tick()
            .unwrap_or_else(|| timeline.playhead_tick());
        self.synced_timeline_tick = Some(cursor_tick);

        let candidate = self
            .runtime_history
            .range(..=cursor_tick)
            .next_back()
            .map(|(_, snap)| snap.clone());

        match candidate {
            Some(snap) => {
                if let Some(session) = &self.session
                    && snap.structure_hash_hex != session.graph_structure_hash_hex()
                {
                    self.structure_hash_mismatch = true;
                    self.active_highlight = None;
                    return None;
                }
                self.structure_hash_mismatch = false;
                self.active_highlight = Some(snap);
                self.active_highlight.as_ref()
            }
            None => {
                self.structure_hash_mismatch = false;
                self.active_highlight = None;
                None
            }
        }
    }

    #[must_use]
    pub const fn synced_timeline_tick(&self) -> Option<u64> {
        self.synced_timeline_tick
    }

    #[must_use]
    pub const fn active_highlight(&self) -> Option<&AnimGraphTickSnapshot> {
        self.active_highlight.as_ref()
    }

    #[must_use]
    pub const fn has_structure_hash_mismatch(&self) -> bool {
        self.structure_hash_mismatch
    }

    #[must_use]
    pub fn active_state_for_machine(&self, machine_id: &str) -> Option<&ActiveStateHighlight> {
        self.active_highlight
            .as_ref()
            .and_then(|hl| hl.active_states.get(machine_id))
    }

    #[must_use]
    pub fn is_state_highlighted(&self, machine_id: &str, state_id: &str) -> bool {
        self.active_state_for_machine(machine_id)
            .is_some_and(|hl| hl.active_state_id == state_id)
    }

    pub fn clear_runtime_history(&mut self) {
        self.runtime_history.clear();
        self.active_highlight = None;
        self.synced_timeline_tick = None;
        self.structure_hash_mismatch = false;
    }

    pub fn reset(&mut self) {
        self.session = None;
        self.selected_node_id = None;
        self.selected_entity_bits = None;
        self.clear_runtime_history();
    }
}

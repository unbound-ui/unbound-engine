use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::graph_schema::{
    EventBlueprintDocument, EventBlueprintRuleDoc, GraphDiagnostic, GraphDiagnosticSeverity,
    sanitize_signed_f32,
};
use crate::timeline::TimelinePanel;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EventBpMergeKey {
    pub rule_id: String,
    pub field: String,
    pub drag_session_id: u64,
}

impl EventBpMergeKey {
    #[must_use]
    pub fn new(
        rule_id: impl Into<String>,
        field: impl Into<String>,
        drag_session_id: u64,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            field: field.into(),
            drag_session_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventBpEditError {
    DuplicateRuleId {
        rule_id: String,
    },
    RuleNotFound {
        rule_id: String,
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

impl fmt::Display for EventBpEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateRuleId { rule_id } => write!(f, "duplicate rule_id `{rule_id}`"),
            Self::RuleNotFound { rule_id } => write!(f, "rule `{rule_id}` not found"),
            Self::InvalidArgument { message } => write!(f, "invalid argument: {message}"),
            Self::ValidationBlocked { error_count, .. } => {
                write!(f, "save blocked by {error_count} validation error(s)")
            }
            Self::Io { path, message } => write!(f, "io error at `{path}`: {message}"),
            Self::Serialization { message } => write!(f, "serialization error: {message}"),
        }
    }
}

impl std::error::Error for EventBpEditError {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EventBpEditCommand {
    AddRule {
        rule: EventBlueprintRuleDoc,
        layout_pos: Option<[f32; 2]>,
    },
    RemoveRule {
        rule_id: String,
    },
    UpdateRule {
        rule: EventBlueprintRuleDoc,
    },
    SetCooldownTicks {
        rule_id: String,
        cooldown_ticks: u32,
    },
    MoveRuleNode {
        rule_id: String,
        new_pos: [f32; 2],
        merge_key: Option<EventBpMergeKey>,
    },
}

impl EventBpEditCommand {
    #[must_use]
    fn merge_key(&self) -> Option<&EventBpMergeKey> {
        match self {
            Self::MoveRuleNode { merge_key, .. } => merge_key.as_ref(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct EventBpUndoEntry {
    before: EventBlueprintDocument,
    after: EventBlueprintDocument,
    merge_key: Option<EventBpMergeKey>,
}

/// SSOT Undo/Redo editing session for `.eventbp.ron` documents.
#[derive(Debug, Clone)]
pub struct EventBlueprintEditSession {
    document: EventBlueprintDocument,
    undo_stack: Vec<EventBpUndoEntry>,
    redo_stack: Vec<EventBpUndoEntry>,
    dirty: bool,
    revision: u64,
    last_diagnostics: Vec<GraphDiagnostic>,
}

impl EventBlueprintEditSession {
    #[must_use]
    pub fn new(document: EventBlueprintDocument) -> Self {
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
    pub const fn document(&self) -> &EventBlueprintDocument {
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
    pub fn structure_hash(&self) -> [u8; 32] {
        self.document.structure_hash()
    }

    #[must_use]
    pub fn structure_hash_hex(&self) -> String {
        self.document.structure_hash_hex()
    }

    #[must_use]
    pub fn last_diagnostics(&self) -> &[GraphDiagnostic] {
        &self.last_diagnostics
    }

    pub fn validate(&mut self) -> &[GraphDiagnostic] {
        self.last_diagnostics = self.document.validate();
        &self.last_diagnostics
    }

    pub fn apply(&mut self, command: EventBpEditCommand) -> Result<(), EventBpEditError> {
        let merge_key = command.merge_key().cloned();
        let before = self.document.clone();
        let mut next = self.document.clone();
        apply_bp_command(&mut next, command)?;

        if next == before {
            return Ok(());
        }

        if let Some(ref key) = merge_key
            && let Some(top) = self.undo_stack.last_mut()
            && top.merge_key.as_ref() == Some(key)
        {
            top.after = next.clone();
        } else {
            self.undo_stack.push(EventBpUndoEntry {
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

    pub fn save_canonical_ron(&mut self, path: &Path) -> Result<String, EventBpEditError> {
        let diagnostics = self.document.validate();
        self.last_diagnostics = diagnostics.clone();
        let error_count = diagnostics
            .iter()
            .filter(|d| d.severity == GraphDiagnosticSeverity::Error)
            .count();
        if error_count > 0 {
            return Err(EventBpEditError::ValidationBlocked {
                error_count,
                diagnostics,
            });
        }
        let ron_text =
            self.document
                .to_canonical_ron()
                .map_err(|err| EventBpEditError::Serialization {
                    message: err.to_string(),
                })?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| EventBpEditError::Io {
                path: parent.display().to_string(),
                message: err.to_string(),
            })?;
        }
        let tmp_path = path.with_extension("ron.tmp");
        fs::write(&tmp_path, &ron_text).map_err(|err| EventBpEditError::Io {
            path: tmp_path.display().to_string(),
            message: err.to_string(),
        })?;
        fs::rename(&tmp_path, path).map_err(|err| EventBpEditError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        self.dirty = false;
        Ok(ron_text)
    }
}

fn apply_bp_command(
    doc: &mut EventBlueprintDocument,
    command: EventBpEditCommand,
) -> Result<(), EventBpEditError> {
    match command {
        EventBpEditCommand::AddRule { rule, layout_pos } => {
            if rule.rule_id.trim().is_empty() {
                return Err(EventBpEditError::InvalidArgument {
                    message: String::from("rule_id must not be empty"),
                });
            }
            if doc.rules.iter().any(|r| r.rule_id == rule.rule_id) {
                return Err(EventBpEditError::DuplicateRuleId {
                    rule_id: rule.rule_id,
                });
            }
            let rule_id = rule.rule_id.clone();
            doc.rules.push(rule);
            if let Some(pos) = layout_pos {
                let sanitized = [sanitize_signed_f32(pos[0]), sanitize_signed_f32(pos[1])];
                doc.editor_layout
                    .get_or_insert_with(BTreeMap::new)
                    .insert(rule_id, sanitized);
            }
            Ok(())
        }
        EventBpEditCommand::RemoveRule { rule_id } => {
            let prev = doc.rules.len();
            doc.rules.retain(|r| r.rule_id != rule_id);
            if doc.rules.len() == prev {
                return Err(EventBpEditError::RuleNotFound { rule_id });
            }
            if let Some(layout) = doc.editor_layout.as_mut() {
                layout.remove(&rule_id);
            }
            Ok(())
        }
        EventBpEditCommand::UpdateRule { rule } => {
            let Some(existing) = doc.rules.iter_mut().find(|r| r.rule_id == rule.rule_id) else {
                return Err(EventBpEditError::RuleNotFound {
                    rule_id: rule.rule_id,
                });
            };
            *existing = rule;
            Ok(())
        }
        EventBpEditCommand::SetCooldownTicks {
            rule_id,
            cooldown_ticks,
        } => {
            let Some(existing) = doc.rules.iter_mut().find(|r| r.rule_id == rule_id) else {
                return Err(EventBpEditError::RuleNotFound { rule_id });
            };
            existing.cooldown_ticks = cooldown_ticks;
            Ok(())
        }
        EventBpEditCommand::MoveRuleNode {
            rule_id, new_pos, ..
        } => {
            if !doc.rules.iter().any(|r| r.rule_id == rule_id) {
                return Err(EventBpEditError::RuleNotFound { rule_id });
            }
            if !new_pos[0].is_finite() || !new_pos[1].is_finite() {
                return Err(EventBpEditError::InvalidArgument {
                    message: String::from("layout coordinates must be finite"),
                });
            }
            let sanitized = [
                sanitize_signed_f32(new_pos[0]),
                sanitize_signed_f32(new_pos[1]),
            ];
            doc.editor_layout
                .get_or_insert_with(BTreeMap::new)
                .insert(rule_id, sanitized);
            Ok(())
        }
    }
}

/// Deterministic trace record of an EventBlueprint rule evaluation at a tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBpRuleTraceRecord {
    pub sim_tick: u64,
    pub entity_bits: u64,
    pub rule_id: String,
    pub trigger_summary: String,
    pub guard_passed: bool,
    pub emitted_commands: Vec<String>,
    pub cascade_truncated: bool,
}

/// Aggregated tick highlight for the non-3D EventBlueprint editor panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBpTickHighlight {
    pub sim_tick: u64,
    pub fired_rules: BTreeMap<String, u32>,
    pub traces: Vec<EventBpRuleTraceRecord>,
    pub cascade_truncated: bool,
}

/// Non-3D EventBlueprint rule editor panel with Undo/Redo and `TimelinePanel` scrub highlight.
#[derive(Debug, Default)]
pub struct EventBlueprintPanel {
    session: Option<EventBlueprintEditSession>,
    selected_rule_id: Option<String>,
    trace_history: BTreeMap<u64, Vec<EventBpRuleTraceRecord>>,
    active_highlight: Option<EventBpTickHighlight>,
    synced_timeline_tick: Option<u64>,
}

impl EventBlueprintPanel {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open_document(&mut self, document: EventBlueprintDocument) {
        self.session = Some(EventBlueprintEditSession::new(document));
        self.selected_rule_id = None;
    }

    #[must_use]
    pub const fn session(&self) -> Option<&EventBlueprintEditSession> {
        self.session.as_ref()
    }

    #[must_use]
    pub fn session_mut(&mut self) -> Option<&mut EventBlueprintEditSession> {
        self.session.as_mut()
    }

    pub fn select_rule(&mut self, rule_id: Option<String>) {
        self.selected_rule_id = rule_id;
    }

    #[must_use]
    pub fn selected_rule_id(&self) -> Option<&str> {
        self.selected_rule_id.as_deref()
    }

    pub fn record_tick_trace(&mut self, trace: EventBpRuleTraceRecord) {
        self.trace_history
            .entry(trace.sim_tick)
            .or_default()
            .push(trace);
    }

    #[must_use]
    pub fn recorded_tick_count(&self) -> usize {
        self.trace_history.len()
    }

    /// Synchronizes rule pulse highlight with `TimelinePanel`'s active cursor.
    pub fn sync_with_timeline(&mut self, timeline: &TimelinePanel) -> Option<&EventBpTickHighlight> {
        let cursor_tick = timeline
            .selected_tick()
            .unwrap_or_else(|| timeline.playhead_tick());
        self.synced_timeline_tick = Some(cursor_tick);

        let Some(entries) = self.trace_history.get(&cursor_tick) else {
            self.active_highlight = None;
            return None;
        };

        let mut fired_rules: BTreeMap<String, u32> = BTreeMap::new();
        let mut cascade_truncated = false;
        let mut sorted = entries.clone();
        sorted.sort_by(|a, b| {
            (a.entity_bits, a.rule_id.as_str()).cmp(&(b.entity_bits, b.rule_id.as_str()))
        });
        for entry in &sorted {
            if entry.guard_passed {
                *fired_rules.entry(entry.rule_id.clone()).or_insert(0) += 1;
            }
            if entry.cascade_truncated {
                cascade_truncated = true;
            }
        }

        self.active_highlight = Some(EventBpTickHighlight {
            sim_tick: cursor_tick,
            fired_rules,
            traces: sorted,
            cascade_truncated,
        });
        self.active_highlight.as_ref()
    }

    #[must_use]
    pub const fn synced_timeline_tick(&self) -> Option<u64> {
        self.synced_timeline_tick
    }

    #[must_use]
    pub const fn active_highlight(&self) -> Option<&EventBpTickHighlight> {
        self.active_highlight.as_ref()
    }

    #[must_use]
    pub fn rule_pulse_count(&self, rule_id: &str) -> u32 {
        self.active_highlight
            .as_ref()
            .and_then(|hl| hl.fired_rules.get(rule_id).copied())
            .unwrap_or(0)
    }

    #[must_use]
    pub fn is_rule_highlighted(&self, rule_id: &str) -> bool {
        self.rule_pulse_count(rule_id) > 0
    }

    pub fn clear_trace_history(&mut self) {
        self.trace_history.clear();
        self.active_highlight = None;
        self.synced_timeline_tick = None;
    }

    pub fn reset(&mut self) {
        self.session = None;
        self.selected_rule_id = None;
        self.clear_trace_history();
    }
}

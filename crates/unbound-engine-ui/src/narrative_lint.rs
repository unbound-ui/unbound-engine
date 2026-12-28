use std::collections::{BTreeMap, BTreeSet, VecDeque};

use unbound_engine_core::{Blake3Hasher, StatId};
use unbound_i18n::Locale;

use crate::dialogue::{ChoiceLockPolicy, DialogueGraphDef, DialogueNodeDef};
use crate::localization::{
    LocalizationTable, PlaceholderKind, format_placeholder_signature, is_raw_key_leak,
};
use crate::quest::{
    CmpOp, ConditionExpr, MAX_EXPR_DEPTH, NarrativeValue, QuestGraphDef, QuestStageKind,
    QuestStatus, validate_loc_key,
};

pub const NARRATIVE_LINT_REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeLintSeverity {
    Error,
    Warning,
}

impl NarrativeLintSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }

    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Error => 1,
            Self::Warning => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeLintScope {
    Dialogue,
    Quest,
    Localization,
}

impl NarrativeLintScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dialogue => "dialogue",
            Self::Quest => "quest",
            Self::Localization => "localization",
        }
    }

    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Dialogue => 1,
            Self::Quest => 2,
            Self::Localization => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeLintCode {
    DanglingNode,
    DanglingStage,
    UnreachableNode,
    DeadEndNonTerminal,
    InfiniteLoopScc,
    DuplicateId,
    EmptyIdentifier,
    ContradictoryGuard,
    LocMissingKey,
    LocUnusedKey,
    LocPlaceholderMismatch,
    LocRawKeyLeak,
}

impl NarrativeLintCode {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::DanglingNode => "E_DANGLING_NODE",
            Self::DanglingStage => "E_DANGLING_STAGE",
            Self::UnreachableNode => "W_UNREACHABLE_NODE",
            Self::DeadEndNonTerminal => "E_DEAD_END_NON_TERMINAL",
            Self::InfiniteLoopScc => "E_INFINITE_LOOP_SCC",
            Self::DuplicateId => "E_DUPLICATE_ID",
            Self::EmptyIdentifier => "E_EMPTY_IDENTIFIER",
            Self::ContradictoryGuard => "W_CONTRADICTORY_GUARD",
            Self::LocMissingKey => "E_LOC_MISSING_KEY",
            Self::LocUnusedKey => "W_LOC_UNUSED_KEY",
            Self::LocPlaceholderMismatch => "E_LOC_PLACEHOLDER_MISMATCH",
            Self::LocRawKeyLeak => "E_LOC_RAW_KEY_LEAK",
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DanglingNode => "dangling_node",
            Self::DanglingStage => "dangling_stage",
            Self::UnreachableNode => "unreachable_node",
            Self::DeadEndNonTerminal => "dead_end_non_terminal",
            Self::InfiniteLoopScc => "infinite_loop_scc",
            Self::DuplicateId => "duplicate_id",
            Self::EmptyIdentifier => "empty_identifier",
            Self::ContradictoryGuard => "contradictory_guard",
            Self::LocMissingKey => "loc_missing_key",
            Self::LocUnusedKey => "loc_unused_key",
            Self::LocPlaceholderMismatch => "loc_placeholder_mismatch",
            Self::LocRawKeyLeak => "loc_raw_key_leak",
        }
    }

    #[must_use]
    pub const fn severity(self) -> NarrativeLintSeverity {
        match self {
            Self::DanglingNode
            | Self::DanglingStage
            | Self::DeadEndNonTerminal
            | Self::InfiniteLoopScc
            | Self::DuplicateId
            | Self::EmptyIdentifier
            | Self::LocMissingKey
            | Self::LocPlaceholderMismatch
            | Self::LocRawKeyLeak => NarrativeLintSeverity::Error,
            Self::UnreachableNode | Self::ContradictoryGuard | Self::LocUnusedKey => {
                NarrativeLintSeverity::Warning
            }
        }
    }

    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::DanglingNode => 1,
            Self::DanglingStage => 2,
            Self::UnreachableNode => 3,
            Self::DeadEndNonTerminal => 4,
            Self::InfiniteLoopScc => 5,
            Self::DuplicateId => 6,
            Self::EmptyIdentifier => 7,
            Self::ContradictoryGuard => 8,
            Self::LocMissingKey => 9,
            Self::LocUnusedKey => 10,
            Self::LocPlaceholderMismatch => 11,
            Self::LocRawKeyLeak => 12,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeLintDiagnostic {
    pub code: NarrativeLintCode,
    pub severity: NarrativeLintSeverity,
    pub scope: NarrativeLintScope,
    pub path: String,
    pub detail: String,
}

impl NarrativeLintDiagnostic {
    #[must_use]
    pub const fn code_str(&self) -> &'static str {
        self.code.code()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeLintConfig {
    pub known_external_loc_keys: BTreeSet<String>,
    pub ignored_locales: BTreeSet<Locale>,
    pub check_unused_loc_keys: bool,
    pub check_contradictory_guards: bool,
}

impl Default for NarrativeLintConfig {
    fn default() -> Self {
        Self {
            known_external_loc_keys: BTreeSet::new(),
            ignored_locales: BTreeSet::new(),
            check_unused_loc_keys: true,
            check_contradictory_guards: true,
        }
    }
}

impl NarrativeLintConfig {
    #[must_use]
    pub fn with_known_external_loc_keys<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.known_external_loc_keys
            .extend(keys.into_iter().map(Into::into));
        self
    }

    #[must_use]
    pub fn with_ignored_locale(mut self, locale: Locale) -> Self {
        self.ignored_locales.insert(locale);
        self
    }

    #[must_use]
    pub const fn with_check_unused_loc_keys(mut self, enabled: bool) -> Self {
        self.check_unused_loc_keys = enabled;
        self
    }

    #[must_use]
    pub const fn with_check_contradictory_guards(mut self, enabled: bool) -> Self {
        self.check_contradictory_guards = enabled;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeLintReport {
    pub schema_version: u32,
    pub dialogue_count: usize,
    pub quest_count: usize,
    pub referenced_loc_key_count: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub code_counts: BTreeMap<NarrativeLintCode, usize>,
    pub diagnostics: Vec<NarrativeLintDiagnostic>,
    pub fingerprint: [u8; 32],
}

impl NarrativeLintReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.diagnostics.is_empty()
    }

    #[must_use]
    pub const fn has_errors(&self) -> bool {
        self.error_count > 0
    }

    #[must_use]
    pub fn diagnostics_for_code(&self, code: NarrativeLintCode) -> Vec<&NarrativeLintDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|diag| diag.code == code)
            .collect()
    }

    #[must_use]
    pub fn fingerprint_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.fingerprint)
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        format_narrative_lint_report_json(self)
    }

    pub fn to_json_into(&self, out: &mut String) {
        format_narrative_lint_report_json_into(self, out);
    }

    fn compute_fingerprint(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.dialogue_count as u64);
        hasher.write_u64(self.quest_count as u64);
        hasher.write_u64(self.referenced_loc_key_count as u64);
        hasher.write_u64(self.error_count as u64);
        hasher.write_u64(self.warning_count as u64);
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hasher.write_u32(diag.severity.discriminant());
            hasher.write_u32(diag.code.discriminant());
            hasher.write_u32(diag.scope.discriminant());
            hasher.write_str(&diag.path);
            hasher.write_str(&diag.detail);
        }
        self.fingerprint = hasher.finalize();
    }
}

#[must_use]
pub fn lint_narrative(
    dialogues: &[DialogueGraphDef],
    quests: &[QuestGraphDef],
    table: &LocalizationTable,
) -> NarrativeLintReport {
    lint_narrative_with_config(dialogues, quests, table, &NarrativeLintConfig::default())
}

#[must_use]
pub fn lint_narrative_with_config(
    dialogues: &[DialogueGraphDef],
    quests: &[QuestGraphDef],
    table: &LocalizationTable,
    config: &NarrativeLintConfig,
) -> NarrativeLintReport {
    let mut diagnostics = Vec::new();
    let mut loc_refs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    let mut dialogue_groups: BTreeMap<&str, Vec<&DialogueGraphDef>> = BTreeMap::new();
    for graph in dialogues {
        dialogue_groups
            .entry(graph.dialogue_id.as_str())
            .or_default()
            .push(graph);
    }

    let mut primary_dialogues: BTreeMap<&str, &DialogueGraphDef> = BTreeMap::new();
    for (dialogue_id, group) in &dialogue_groups {
        if dialogue_id.trim().is_empty() {
            diagnostics.push(make_diag(
                NarrativeLintCode::EmptyIdentifier,
                NarrativeLintScope::Dialogue,
                "dialogue:<empty>".to_owned(),
                "dialogue_id is empty".to_owned(),
            ));
        } else {
            if let Some(first) = group.first() {
                primary_dialogues.insert(*dialogue_id, *first);
            }
            if group.len() > 1 {
                diagnostics.push(make_diag(
                    NarrativeLintCode::DuplicateId,
                    NarrativeLintScope::Dialogue,
                    format!("dialogue:{dialogue_id}"),
                    format!(
                        "duplicate dialogue_id '{dialogue_id}' declared {} times",
                        group.len()
                    ),
                ));
            }
        }
    }

    let mut external_jump_entries: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for group in dialogue_groups.values() {
        for graph in group {
            for node in graph.nodes.values() {
                if let DialogueNodeDef::Jump {
                    target_dialogue,
                    target_node,
                    ..
                } = node
                    && target_dialogue.as_str() != graph.dialogue_id.as_str()
                    && let Some(target_graph) = primary_dialogues.get(target_dialogue.as_str())
                    && target_graph.nodes.contains_key(target_node.as_str())
                {
                    external_jump_entries
                        .entry(target_dialogue.as_str())
                        .or_default()
                        .insert(target_node.as_str());
                }
            }
        }
    }

    for group in dialogue_groups.values() {
        let mut sorted_group = group.clone();
        sorted_group.sort_by(|a, b| {
            (a.entry_node.as_str(), a.nodes.len()).cmp(&(b.entry_node.as_str(), b.nodes.len()))
        });
        for graph in sorted_group {
            lint_dialogue_graph(
                graph,
                &primary_dialogues,
                external_jump_entries.get(graph.dialogue_id.as_str()),
                config,
                &mut loc_refs,
                &mut diagnostics,
            );
        }
    }

    let mut quest_groups: BTreeMap<&str, Vec<&QuestGraphDef>> = BTreeMap::new();
    for quest in quests {
        quest_groups
            .entry(quest.quest_id.as_str())
            .or_default()
            .push(quest);
    }

    for (quest_id, group) in &quest_groups {
        if quest_id.trim().is_empty() {
            diagnostics.push(make_diag(
                NarrativeLintCode::EmptyIdentifier,
                NarrativeLintScope::Quest,
                "quest:<empty>".to_owned(),
                "quest_id is empty".to_owned(),
            ));
        } else if group.len() > 1 {
            diagnostics.push(make_diag(
                NarrativeLintCode::DuplicateId,
                NarrativeLintScope::Quest,
                format!("quest:{quest_id}"),
                format!(
                    "duplicate quest_id '{quest_id}' declared {} times",
                    group.len()
                ),
            ));
        }
    }

    for group in quest_groups.values() {
        let mut sorted_group = group.clone();
        sorted_group.sort_by(|a, b| {
            (a.entry_stage.as_str(), a.stages.len()).cmp(&(b.entry_stage.as_str(), b.stages.len()))
        });
        for quest in sorted_group {
            lint_quest_graph(quest, config, &mut loc_refs, &mut diagnostics);
        }
    }

    let referenced_loc_key_count = loc_refs.len();
    lint_localization_cross_audit(table, &loc_refs, config, &mut diagnostics);

    diagnostics.sort_by(|a, b| {
        (
            a.severity,
            a.code,
            a.scope,
            a.path.as_str(),
            a.detail.as_str(),
        )
            .cmp(&(
                b.severity,
                b.code,
                b.scope,
                b.path.as_str(),
                b.detail.as_str(),
            ))
    });

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut code_counts = BTreeMap::new();
    for diag in &diagnostics {
        match diag.severity {
            NarrativeLintSeverity::Error => error_count += 1,
            NarrativeLintSeverity::Warning => warning_count += 1,
        }
        *code_counts.entry(diag.code).or_insert(0) += 1;
    }

    let mut report = NarrativeLintReport {
        schema_version: NARRATIVE_LINT_REPORT_SCHEMA_VERSION,
        dialogue_count: dialogues.len(),
        quest_count: quests.len(),
        referenced_loc_key_count,
        error_count,
        warning_count,
        code_counts,
        diagnostics,
        fingerprint: [0u8; 32],
    };
    report.compute_fingerprint();
    report
}

#[must_use]
pub fn export_narrative_lint_report_json(
    dialogues: &[DialogueGraphDef],
    quests: &[QuestGraphDef],
    table: &LocalizationTable,
) -> String {
    let mut out = String::new();
    export_narrative_lint_report_json_into(dialogues, quests, table, &mut out);
    out
}

pub fn export_narrative_lint_report_json_into(
    dialogues: &[DialogueGraphDef],
    quests: &[QuestGraphDef],
    table: &LocalizationTable,
    out: &mut String,
) {
    let report = lint_narrative(dialogues, quests, table);
    format_narrative_lint_report_json_into(&report, out);
}

#[must_use]
pub fn export_narrative_lint_report_json_with_config(
    dialogues: &[DialogueGraphDef],
    quests: &[QuestGraphDef],
    table: &LocalizationTable,
    config: &NarrativeLintConfig,
) -> String {
    let mut out = String::new();
    export_narrative_lint_report_json_with_config_into(dialogues, quests, table, config, &mut out);
    out
}

pub fn export_narrative_lint_report_json_with_config_into(
    dialogues: &[DialogueGraphDef],
    quests: &[QuestGraphDef],
    table: &LocalizationTable,
    config: &NarrativeLintConfig,
    out: &mut String,
) {
    let report = lint_narrative_with_config(dialogues, quests, table, config);
    format_narrative_lint_report_json_into(&report, out);
}

#[must_use]
pub fn format_narrative_lint_report_json(report: &NarrativeLintReport) -> String {
    let mut out = String::new();
    format_narrative_lint_report_json_into(report, &mut out);
    out
}

pub fn format_narrative_lint_report_json_into(report: &NarrativeLintReport, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_usize_into(out, report.schema_version as usize);
    out.push_str(",\n");

    out.push_str("  \"dialogue_count\": ");
    push_usize_into(out, report.dialogue_count);
    out.push_str(",\n");

    out.push_str("  \"quest_count\": ");
    push_usize_into(out, report.quest_count);
    out.push_str(",\n");

    out.push_str("  \"referenced_loc_key_count\": ");
    push_usize_into(out, report.referenced_loc_key_count);
    out.push_str(",\n");

    out.push_str("  \"fingerprint\": ");
    push_json_hex_32(out, &report.fingerprint);
    out.push_str(",\n");

    out.push_str("  \"summary\": {\n");
    out.push_str("    \"is_clean\": ");
    out.push_str(if report.is_clean() { "true" } else { "false" });
    out.push_str(",\n");
    out.push_str("    \"total_diagnostics\": ");
    push_usize_into(out, report.diagnostics.len());
    out.push_str(",\n");
    out.push_str("    \"error_count\": ");
    push_usize_into(out, report.error_count);
    out.push_str(",\n");
    out.push_str("    \"warning_count\": ");
    push_usize_into(out, report.warning_count);
    out.push_str(",\n");
    out.push_str("    \"code_counts\": {");
    if !report.code_counts.is_empty() {
        out.push('\n');
        for (idx, (code, count)) in report.code_counts.iter().enumerate() {
            out.push_str("      ");
            push_json_str(out, code.code());
            out.push_str(": ");
            push_usize_into(out, *count);
            if idx + 1 < report.code_counts.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("    ");
    }
    out.push_str("}\n  },\n");

    out.push_str("  \"diagnostics\": [");
    if !report.diagnostics.is_empty() {
        out.push('\n');
        for (idx, diag) in report.diagnostics.iter().enumerate() {
            out.push_str("    {\n      \"code\": ");
            push_json_str(out, diag.code.code());
            out.push_str(",\n      \"kind\": ");
            push_json_str(out, diag.code.as_str());
            out.push_str(",\n      \"severity\": ");
            push_json_str(out, diag.severity.as_str());
            out.push_str(",\n      \"scope\": ");
            push_json_str(out, diag.scope.as_str());
            out.push_str(",\n      \"path\": ");
            push_json_str(out, &diag.path);
            out.push_str(",\n      \"detail\": ");
            push_json_str(out, &diag.detail);
            out.push_str("\n    }");
            if idx + 1 < report.diagnostics.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

fn make_diag(
    code: NarrativeLintCode,
    scope: NarrativeLintScope,
    path: String,
    detail: String,
) -> NarrativeLintDiagnostic {
    NarrativeLintDiagnostic {
        code,
        severity: code.severity(),
        scope,
        path,
        detail,
    }
}

fn record_loc_ref(
    loc_refs: &mut BTreeMap<String, BTreeSet<String>>,
    key: &str,
    path: String,
    diagnostics: &mut Vec<NarrativeLintDiagnostic>,
) {
    if validate_loc_key(key).is_err() {
        diagnostics.push(make_diag(
            NarrativeLintCode::LocRawKeyLeak,
            NarrativeLintScope::Localization,
            path,
            format!("narrative field '{key}' is not a valid LocKey (suspected bare natural language or malformed key)"),
        ));
        return;
    }
    loc_refs.entry(key.to_owned()).or_default().insert(path);
}

fn lint_dialogue_graph(
    graph: &DialogueGraphDef,
    all_dialogues: &BTreeMap<&str, &DialogueGraphDef>,
    external_entries: Option<&BTreeSet<&str>>,
    config: &NarrativeLintConfig,
    loc_refs: &mut BTreeMap<String, BTreeSet<String>>,
    diagnostics: &mut Vec<NarrativeLintDiagnostic>,
) {
    let dialogue_label = if graph.dialogue_id.trim().is_empty() {
        "<empty>"
    } else {
        graph.dialogue_id.as_str()
    };

    if graph.entry_node.trim().is_empty() {
        diagnostics.push(make_diag(
            NarrativeLintCode::EmptyIdentifier,
            NarrativeLintScope::Dialogue,
            format!("dialogue:{dialogue_label}/entry"),
            "entry_node is empty".to_owned(),
        ));
    } else if !graph.nodes.contains_key(&graph.entry_node) {
        diagnostics.push(make_diag(
            NarrativeLintCode::DanglingNode,
            NarrativeLintScope::Dialogue,
            format!("dialogue:{dialogue_label}/entry"),
            format!(
                "entry_node '{}' does not exist in dialogue",
                graph.entry_node
            ),
        ));
    }

    let mut adjacency: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut terminal_nodes: BTreeSet<&str> = BTreeSet::new();

    for (node_id, node) in &graph.nodes {
        let edges = adjacency.entry(node_id.as_str()).or_default();
        if node_id.trim().is_empty() {
            diagnostics.push(make_diag(
                NarrativeLintCode::EmptyIdentifier,
                NarrativeLintScope::Dialogue,
                format!("dialogue:{dialogue_label}/node:<empty>"),
                "dialogue node_id is empty".to_owned(),
            ));
        }

        let node_path = format!("dialogue:{dialogue_label}/node:{node_id}");

        match node {
            DialogueNodeDef::Line {
                speaker_name_key,
                text_key,
                next,
                ..
            } => {
                record_loc_ref(
                    loc_refs,
                    speaker_name_key,
                    format!("{node_path}/speaker_name_key"),
                    diagnostics,
                );
                record_loc_ref(
                    loc_refs,
                    text_key,
                    format!("{node_path}/text_key"),
                    diagnostics,
                );
                if graph.nodes.contains_key(next) {
                    edges.insert(next.as_str());
                } else {
                    diagnostics.push(make_diag(
                        NarrativeLintCode::DanglingNode,
                        NarrativeLintScope::Dialogue,
                        node_path,
                        format!("line node '{node_id}' references missing next node '{next}'"),
                    ));
                }
            }
            DialogueNodeDef::Choice {
                speaker_name_key,
                prompt_key,
                options,
                ..
            } => {
                record_loc_ref(
                    loc_refs,
                    speaker_name_key,
                    format!("{node_path}/speaker_name_key"),
                    diagnostics,
                );
                record_loc_ref(
                    loc_refs,
                    prompt_key,
                    format!("{node_path}/prompt_key"),
                    diagnostics,
                );

                if options.is_empty() {
                    diagnostics.push(make_diag(
                        NarrativeLintCode::DeadEndNonTerminal,
                        NarrativeLintScope::Dialogue,
                        node_path,
                        format!("choice node '{node_id}' declares zero options"),
                    ));
                } else {
                    let mut seen_options = BTreeSet::new();
                    for (idx, opt) in options.iter().enumerate() {
                        let opt_path = if opt.option_id.trim().is_empty() {
                            diagnostics.push(make_diag(
                                NarrativeLintCode::EmptyIdentifier,
                                NarrativeLintScope::Dialogue,
                                format!("{node_path}/option_index:{idx}"),
                                format!(
                                    "choice option at index {idx} in node '{node_id}' has empty option_id"
                                ),
                            ));
                            format!("{node_path}/option_index:{idx}")
                        } else {
                            let path = format!("{node_path}/option:{}", opt.option_id);
                            if !seen_options.insert(opt.option_id.as_str()) {
                                diagnostics.push(make_diag(
                                    NarrativeLintCode::DuplicateId,
                                    NarrativeLintScope::Dialogue,
                                    path.clone(),
                                    format!(
                                        "duplicate option_id '{}' in choice node '{node_id}'",
                                        opt.option_id
                                    ),
                                ));
                            }
                            path
                        };

                        record_loc_ref(
                            loc_refs,
                            &opt.label_key,
                            format!("{opt_path}/label_key"),
                            diagnostics,
                        );
                        if let ChoiceLockPolicy::DisableWithReason(reason_key) = &opt.lock_policy {
                            record_loc_ref(
                                loc_refs,
                                reason_key,
                                format!("{opt_path}/lock_reason_key"),
                                diagnostics,
                            );
                        }

                        if config.check_contradictory_guards
                            && let Some(cond) = &opt.condition
                            && is_contradictory_condition(cond)
                        {
                            diagnostics.push(make_diag(
                                NarrativeLintCode::ContradictoryGuard,
                                NarrativeLintScope::Dialogue,
                                opt_path.clone(),
                                format!(
                                    "choice option '{}' has an unsatisfiable guard condition",
                                    opt.option_id
                                ),
                            ));
                        }

                        if graph.nodes.contains_key(&opt.next) {
                            edges.insert(opt.next.as_str());
                        } else {
                            diagnostics.push(make_diag(
                                NarrativeLintCode::DanglingNode,
                                NarrativeLintScope::Dialogue,
                                opt_path,
                                format!(
                                    "choice option '{}' references missing next node '{}'",
                                    opt.option_id, opt.next
                                ),
                            ));
                        }
                    }
                }
            }
            DialogueNodeDef::Branch {
                cases,
                default_next,
            } => {
                for (idx, (cond, target)) in cases.iter().enumerate() {
                    let case_path = format!("{node_path}/case:{idx}");
                    if config.check_contradictory_guards && is_contradictory_condition(cond) {
                        diagnostics.push(make_diag(
                            NarrativeLintCode::ContradictoryGuard,
                            NarrativeLintScope::Dialogue,
                            case_path.clone(),
                            format!(
                                "branch case {idx} in node '{node_id}' has an unsatisfiable guard condition"
                            ),
                        ));
                    }
                    if graph.nodes.contains_key(target) {
                        edges.insert(target.as_str());
                    } else {
                        diagnostics.push(make_diag(
                            NarrativeLintCode::DanglingNode,
                            NarrativeLintScope::Dialogue,
                            case_path,
                            format!(
                                "branch case {idx} in node '{node_id}' references missing target '{target}'"
                            ),
                        ));
                    }
                }
                if graph.nodes.contains_key(default_next) {
                    edges.insert(default_next.as_str());
                } else {
                    diagnostics.push(make_diag(
                        NarrativeLintCode::DanglingNode,
                        NarrativeLintScope::Dialogue,
                        format!("{node_path}/default"),
                        format!(
                            "branch node '{node_id}' references missing default_next '{default_next}'"
                        ),
                    ));
                }
            }
            DialogueNodeDef::RandomBranch { weighted_targets } => {
                let mut has_positive_weight = false;
                for (idx, (weight, target)) in weighted_targets.iter().enumerate() {
                    if *weight > 0 {
                        has_positive_weight = true;
                    }
                    if graph.nodes.contains_key(target) {
                        if *weight > 0 {
                            edges.insert(target.as_str());
                        }
                    } else {
                        diagnostics.push(make_diag(
                            NarrativeLintCode::DanglingNode,
                            NarrativeLintScope::Dialogue,
                            format!("{node_path}/target:{idx}"),
                            format!(
                                "random branch node '{node_id}' references missing target '{target}'"
                            ),
                        ));
                    }
                }
                if !has_positive_weight {
                    diagnostics.push(make_diag(
                        NarrativeLintCode::DeadEndNonTerminal,
                        NarrativeLintScope::Dialogue,
                        node_path,
                        format!("random branch node '{node_id}' has no positive-weight target"),
                    ));
                }
            }
            DialogueNodeDef::Jump {
                target_dialogue,
                target_node,
                ..
            } => {
                if target_dialogue.trim().is_empty() || target_node.trim().is_empty() {
                    diagnostics.push(make_diag(
                        NarrativeLintCode::EmptyIdentifier,
                        NarrativeLintScope::Dialogue,
                        node_path.clone(),
                        format!("jump node '{node_id}' has empty target_dialogue or target_node"),
                    ));
                } else if target_dialogue.as_str() == graph.dialogue_id.as_str() {
                    if graph.nodes.contains_key(target_node) {
                        edges.insert(target_node.as_str());
                    } else {
                        diagnostics.push(make_diag(
                            NarrativeLintCode::DanglingNode,
                            NarrativeLintScope::Dialogue,
                            node_path,
                            format!(
                                "jump node '{node_id}' references missing node '{target_node}' in dialogue '{target_dialogue}'"
                            ),
                        ));
                    }
                } else if let Some(target_graph) = all_dialogues.get(target_dialogue.as_str()) {
                    if target_graph.nodes.contains_key(target_node) {
                        terminal_nodes.insert(node_id.as_str());
                    } else {
                        diagnostics.push(make_diag(
                            NarrativeLintCode::DanglingNode,
                            NarrativeLintScope::Dialogue,
                            node_path,
                            format!(
                                "jump node '{node_id}' references missing target node '{target_node}' in dialogue '{target_dialogue}'"
                            ),
                        ));
                    }
                } else {
                    diagnostics.push(make_diag(
                        NarrativeLintCode::DanglingNode,
                        NarrativeLintScope::Dialogue,
                        node_path,
                        format!(
                            "jump node '{node_id}' references missing target dialogue '{target_dialogue}'"
                        ),
                    ));
                }
            }
            DialogueNodeDef::End { .. } => {
                terminal_nodes.insert(node_id.as_str());
            }
        }
    }

    let mut seeds = BTreeSet::new();
    if graph.nodes.contains_key(&graph.entry_node) {
        seeds.insert(graph.entry_node.as_str());
    }
    if let Some(ext) = external_entries {
        for &entry in ext {
            if graph.nodes.contains_key(entry) {
                seeds.insert(entry);
            }
        }
    }

    let reachable = bfs_reachable(&seeds, &adjacency);
    for node_id in graph.nodes.keys() {
        if !reachable.contains(node_id.as_str()) {
            diagnostics.push(make_diag(
                NarrativeLintCode::UnreachableNode,
                NarrativeLintScope::Dialogue,
                format!("dialogue:{dialogue_label}/node:{node_id}"),
                format!(
                    "node '{node_id}' is unreachable from entry '{}'",
                    graph.entry_node
                ),
            ));
        }
    }

    for scc in find_no_exit_cyclic_sccs(&adjacency, &terminal_nodes) {
        let first = scc.first().copied().unwrap_or("<empty>");
        let joined = scc.join(", ");
        diagnostics.push(make_diag(
            NarrativeLintCode::InfiniteLoopScc,
            NarrativeLintScope::Dialogue,
            format!("dialogue:{dialogue_label}/scc:{first}"),
            format!("no-exit strongly connected cycle containing nodes [{joined}]"),
        ));
    }
}

fn lint_quest_graph(
    quest: &QuestGraphDef,
    config: &NarrativeLintConfig,
    loc_refs: &mut BTreeMap<String, BTreeSet<String>>,
    diagnostics: &mut Vec<NarrativeLintDiagnostic>,
) {
    let quest_label = if quest.quest_id.trim().is_empty() {
        "<empty>"
    } else {
        quest.quest_id.as_str()
    };

    record_loc_ref(
        loc_refs,
        &quest.title_key,
        format!("quest:{quest_label}/title_key"),
        diagnostics,
    );
    record_loc_ref(
        loc_refs,
        &quest.summary_key,
        format!("quest:{quest_label}/summary_key"),
        diagnostics,
    );

    if quest.entry_stage.trim().is_empty() {
        diagnostics.push(make_diag(
            NarrativeLintCode::EmptyIdentifier,
            NarrativeLintScope::Quest,
            format!("quest:{quest_label}/entry"),
            "entry_stage is empty".to_owned(),
        ));
    } else if !quest.stages.contains_key(&quest.entry_stage) {
        diagnostics.push(make_diag(
            NarrativeLintCode::DanglingStage,
            NarrativeLintScope::Quest,
            format!("quest:{quest_label}/entry"),
            format!(
                "entry_stage '{}' does not exist in quest",
                quest.entry_stage
            ),
        ));
    }

    let mut adjacency: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut terminal_stages: BTreeSet<&str> = BTreeSet::new();

    for (stage_id, stage) in &quest.stages {
        let edges = adjacency.entry(stage_id.as_str()).or_default();
        if stage_id.trim().is_empty() {
            diagnostics.push(make_diag(
                NarrativeLintCode::EmptyIdentifier,
                NarrativeLintScope::Quest,
                format!("quest:{quest_label}/stage:<empty>"),
                "quest stage_id is empty".to_owned(),
            ));
        }

        let stage_path = format!("quest:{quest_label}/stage:{stage_id}");
        record_loc_ref(
            loc_refs,
            &stage.title_key,
            format!("{stage_path}/title_key"),
            diagnostics,
        );

        let mut seen_objectives = BTreeSet::new();
        for (idx, obj) in stage.objectives.iter().enumerate() {
            let obj_path = if obj.objective_id.trim().is_empty() {
                diagnostics.push(make_diag(
                    NarrativeLintCode::EmptyIdentifier,
                    NarrativeLintScope::Quest,
                    format!("{stage_path}/objective_index:{idx}"),
                    format!(
                        "objective at index {idx} in stage '{stage_id}' has empty objective_id"
                    ),
                ));
                format!("{stage_path}/objective_index:{idx}")
            } else {
                let path = format!("{stage_path}/objective:{}", obj.objective_id);
                if !seen_objectives.insert(obj.objective_id.as_str()) {
                    diagnostics.push(make_diag(
                        NarrativeLintCode::DuplicateId,
                        NarrativeLintScope::Quest,
                        path.clone(),
                        format!(
                            "duplicate objective_id '{}' in stage '{stage_id}'",
                            obj.objective_id
                        ),
                    ));
                }
                path
            };
            record_loc_ref(
                loc_refs,
                &obj.desc_key,
                format!("{obj_path}/desc_key"),
                diagnostics,
            );
        }

        match stage.kind {
            QuestStageKind::Terminal(_) => {
                terminal_stages.insert(stage_id.as_str());
            }
            QuestStageKind::Active => {
                if stage.transitions.is_empty() {
                    diagnostics.push(make_diag(
                        NarrativeLintCode::DeadEndNonTerminal,
                        NarrativeLintScope::Quest,
                        stage_path.clone(),
                        format!("active quest stage '{stage_id}' has zero outgoing transitions"),
                    ));
                }
            }
        }

        for (idx, transition) in stage.transitions.iter().enumerate() {
            let tr_path = format!("{stage_path}/transition:{idx}");
            if config.check_contradictory_guards
                && is_contradictory_condition(&transition.condition)
            {
                diagnostics.push(make_diag(
                    NarrativeLintCode::ContradictoryGuard,
                    NarrativeLintScope::Quest,
                    tr_path.clone(),
                    format!(
                        "transition {idx} in stage '{stage_id}' has an unsatisfiable guard condition"
                    ),
                ));
            }
            if quest.stages.contains_key(&transition.next_stage) {
                edges.insert(transition.next_stage.as_str());
            } else {
                diagnostics.push(make_diag(
                    NarrativeLintCode::DanglingStage,
                    NarrativeLintScope::Quest,
                    tr_path,
                    format!(
                        "transition {idx} in stage '{stage_id}' references missing next_stage '{}'",
                        transition.next_stage
                    ),
                ));
            }
        }
    }

    let mut seeds = BTreeSet::new();
    if quest.stages.contains_key(&quest.entry_stage) {
        seeds.insert(quest.entry_stage.as_str());
    }
    let reachable = bfs_reachable(&seeds, &adjacency);
    for stage_id in quest.stages.keys() {
        if !reachable.contains(stage_id.as_str()) {
            diagnostics.push(make_diag(
                NarrativeLintCode::UnreachableNode,
                NarrativeLintScope::Quest,
                format!("quest:{quest_label}/stage:{stage_id}"),
                format!(
                    "stage '{stage_id}' is unreachable from entry '{}'",
                    quest.entry_stage
                ),
            ));
        }
    }

    for scc in find_no_exit_cyclic_sccs(&adjacency, &terminal_stages) {
        let first = scc.first().copied().unwrap_or("<empty>");
        let joined = scc.join(", ");
        diagnostics.push(make_diag(
            NarrativeLintCode::InfiniteLoopScc,
            NarrativeLintScope::Quest,
            format!("quest:{quest_label}/scc:{first}"),
            format!("no-exit strongly connected cycle containing stages [{joined}]"),
        ));
    }
}

fn lint_localization_cross_audit(
    table: &LocalizationTable,
    loc_refs: &BTreeMap<String, BTreeSet<String>>,
    config: &NarrativeLintConfig,
    diagnostics: &mut Vec<NarrativeLintDiagnostic>,
) {
    let entries = table.entries_map();
    let base_locale = table.base_locale();

    let mut audited_locales: Vec<Locale> = entries
        .keys()
        .copied()
        .filter(|locale| !config.ignored_locales.contains(locale))
        .collect();
    if audited_locales.is_empty() && !config.ignored_locales.contains(&base_locale) {
        audited_locales.push(base_locale);
    }
    audited_locales.sort_by(|a, b| a.tag().cmp(b.tag()));

    for (key, ref_paths) in loc_refs {
        let ref_list = join_set_preview(ref_paths);
        for &locale in &audited_locales {
            if !table.contains_key(locale, key) {
                diagnostics.push(make_diag(
                    NarrativeLintCode::LocMissingKey,
                    NarrativeLintScope::Localization,
                    format!("loc:{}/{key}", locale.tag()),
                    format!(
                        "missing localization key '{key}' for locale '{}' (referenced by {ref_list})",
                        locale.tag()
                    ),
                ));
            }
        }
    }

    let mut table_key_locales: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let base_table = entries.get(&base_locale);
    let mut base_placeholders: BTreeMap<&str, BTreeMap<String, PlaceholderKind>> = BTreeMap::new();
    if let Some(base) = base_table {
        for (key, entry) in base {
            if let Ok(map) = entry.collect_placeholders() {
                base_placeholders.insert(key.as_str(), map);
            }
        }
    }

    for &locale in &audited_locales {
        let Some(locale_table) = entries.get(&locale) else {
            continue;
        };
        for (key, entry) in locale_table {
            table_key_locales
                .entry(key.as_str())
                .or_default()
                .insert(locale.tag());

            entry.for_each_form(|form_name, template| {
                if is_raw_key_leak(template) {
                    diagnostics.push(make_diag(
                        NarrativeLintCode::LocRawKeyLeak,
                        NarrativeLintScope::Localization,
                        format!("loc:{}/{key}/{form_name}", locale.tag()),
                        format!(
                            "localized form '{form_name}' for '{key}' in '{}' appears to leak a raw key",
                            locale.tag()
                        ),
                    ));
                }
            });

            match entry.collect_placeholders() {
                Err(reason) => {
                    diagnostics.push(make_diag(
                        NarrativeLintCode::LocPlaceholderMismatch,
                        NarrativeLintScope::Localization,
                        format!("loc:{}/{key}", locale.tag()),
                        format!(
                            "malformed placeholder syntax in '{}': {reason}",
                            locale.tag()
                        ),
                    ));
                }
                Ok(actual_ph) => {
                    if locale != base_locale
                        && let Some(expected_ph) = base_placeholders.get(key.as_str())
                        && &actual_ph != expected_ph
                    {
                        diagnostics.push(make_diag(
                            NarrativeLintCode::LocPlaceholderMismatch,
                            NarrativeLintScope::Localization,
                            format!("loc:{}/{key}", locale.tag()),
                            format!(
                                "placeholder mismatch against base '{}': expected [{}], got [{}]",
                                base_locale.tag(),
                                format_placeholder_signature(expected_ph),
                                format_placeholder_signature(&actual_ph)
                            ),
                        ));
                    }
                }
            }
        }
    }

    if config.check_unused_loc_keys {
        for (key, locales_present) in &table_key_locales {
            if !loc_refs.contains_key(*key) && !config.known_external_loc_keys.contains(*key) {
                let locale_list: Vec<&str> = locales_present.iter().copied().collect();
                diagnostics.push(make_diag(
                    NarrativeLintCode::LocUnusedKey,
                    NarrativeLintScope::Localization,
                    format!("loc:{key}"),
                    format!(
                        "localization key '{key}' in [{}] is not referenced by any narrative graph or known external key set",
                        locale_list.join(", ")
                    ),
                ));
            }
        }
    }
}

fn join_set_preview(paths: &BTreeSet<String>) -> String {
    let mut out = String::new();
    for (idx, path) in paths.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(path);
    }
    out
}

fn bfs_reachable<'a>(
    seeds: &BTreeSet<&'a str>,
    adjacency: &BTreeMap<&'a str, BTreeSet<&'a str>>,
) -> BTreeSet<&'a str> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for &seed in seeds {
        if visited.insert(seed) {
            queue.push_back(seed);
        }
    }
    while let Some(node) = queue.pop_front() {
        if let Some(neighbors) = adjacency.get(node) {
            for &next in neighbors {
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }
    visited
}

struct TarjanState<'a> {
    next_index: usize,
    indices: BTreeMap<&'a str, usize>,
    lowlink: BTreeMap<&'a str, usize>,
    stack: Vec<&'a str>,
    on_stack: BTreeSet<&'a str>,
    sccs: Vec<Vec<&'a str>>,
}

fn find_no_exit_cyclic_sccs<'a>(
    adjacency: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    terminal_nodes: &BTreeSet<&'a str>,
) -> Vec<Vec<&'a str>> {
    let mut state = TarjanState {
        next_index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        sccs: Vec::new(),
    };

    for &node in adjacency.keys() {
        if !state.indices.contains_key(node) {
            tarjan_strongconnect(node, adjacency, &mut state);
        }
    }

    let mut no_exit = Vec::new();
    for mut scc in state.sccs {
        scc.sort_unstable();
        let member_set: BTreeSet<&'a str> = scc.iter().copied().collect();

        let has_cycle = if scc.len() > 1 {
            true
        } else if let Some(&single) = scc.first() {
            adjacency
                .get(single)
                .is_some_and(|neighbors| neighbors.contains(single))
        } else {
            false
        };
        if !has_cycle {
            continue;
        }

        let contains_terminal = scc.iter().any(|node| terminal_nodes.contains(node));
        if contains_terminal {
            continue;
        }

        let has_exit_edge = scc.iter().any(|node| {
            adjacency
                .get(node)
                .is_some_and(|neighbors| neighbors.iter().any(|n| !member_set.contains(n)))
        });
        if !has_exit_edge {
            no_exit.push(scc);
        }
    }

    no_exit.sort();
    no_exit
}

fn tarjan_strongconnect<'a>(
    v: &'a str,
    adjacency: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    state: &mut TarjanState<'a>,
) {
    let idx = state.next_index;
    state.next_index += 1;
    state.indices.insert(v, idx);
    state.lowlink.insert(v, idx);
    state.stack.push(v);
    state.on_stack.insert(v);

    if let Some(neighbors) = adjacency.get(v) {
        for &w in neighbors {
            if !state.indices.contains_key(w) {
                tarjan_strongconnect(w, adjacency, state);
                let low_v = state.lowlink.get(v).copied().unwrap_or(idx);
                let low_w = state.lowlink.get(w).copied().unwrap_or(idx);
                state.lowlink.insert(v, low_v.min(low_w));
            } else if state.on_stack.contains(w) {
                let low_v = state.lowlink.get(v).copied().unwrap_or(idx);
                let idx_w = state.indices.get(w).copied().unwrap_or(idx);
                state.lowlink.insert(v, low_v.min(idx_w));
            }
        }
    }

    let low_v = state.lowlink.get(v).copied().unwrap_or(idx);
    if low_v == idx {
        let mut scc = Vec::new();
        while let Some(w) = state.stack.pop() {
            state.on_stack.remove(w);
            scc.push(w);
            if w == v {
                break;
            }
        }
        state.sccs.push(scc);
    }
}

fn is_contradictory_condition(expr: &ConditionExpr) -> bool {
    is_contradictory_inner(expr, 1)
}

fn is_contradictory_inner(expr: &ConditionExpr, depth: usize) -> bool {
    if depth > MAX_EXPR_DEPTH {
        return false;
    }
    match expr {
        ConditionExpr::ObjectiveCountCmp {
            op: CmpOp::Lt,
            rhs: 0,
            ..
        } => true,
        ConditionExpr::Any(items) => items
            .iter()
            .all(|item| is_contradictory_inner(item, depth + 1)),
        ConditionExpr::Not(inner) => match inner.as_ref() {
            ConditionExpr::All(items) if items.is_empty() => true,
            ConditionExpr::Not(double_inner) => is_contradictory_inner(double_inner, depth + 2),
            _ => false,
        },
        ConditionExpr::All(items) => {
            if items
                .iter()
                .any(|item| is_contradictory_inner(item, depth + 1))
            {
                return true;
            }
            let mut flat = Vec::new();
            flatten_conjuncts(items, depth + 1, &mut flat);
            conjuncts_contradict(&flat)
        }
        _ => false,
    }
}

fn flatten_conjuncts<'a>(
    items: &'a [ConditionExpr],
    depth: usize,
    out: &mut Vec<&'a ConditionExpr>,
) {
    if depth > MAX_EXPR_DEPTH {
        return;
    }
    for item in items {
        if let ConditionExpr::All(nested) = item {
            flatten_conjuncts(nested, depth + 1, out);
        } else {
            out.push(item);
        }
    }
}

fn conjuncts_contradict(conjuncts: &[&ConditionExpr]) -> bool {
    let mut positives: Vec<&ConditionExpr> = Vec::new();
    let mut negated: Vec<&ConditionExpr> = Vec::new();

    let mut quest_statuses: BTreeMap<&str, QuestStatus> = BTreeMap::new();
    let mut quest_stages: BTreeMap<&str, &str> = BTreeMap::new();
    let mut var_i64_cmps: BTreeMap<&str, Vec<(CmpOp, i64)>> = BTreeMap::new();
    let mut var_permille_cmps: BTreeMap<&str, Vec<(CmpOp, i64)>> = BTreeMap::new();
    let mut var_bool_cmps: BTreeMap<&str, Vec<(CmpOp, bool)>> = BTreeMap::new();
    let mut var_types: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stat_cmps: BTreeMap<&StatId, Vec<(CmpOp, i64)>> = BTreeMap::new();
    let mut obj_count_cmps: BTreeMap<(&str, &str), Vec<(CmpOp, u32)>> = BTreeMap::new();

    for &expr in conjuncts {
        if let ConditionExpr::Not(inner) = expr {
            negated.push(inner.as_ref());
        } else {
            positives.push(expr);
        }

        match expr {
            ConditionExpr::QuestStatusIs { quest_id, status } => {
                if let Some(&prev) = quest_statuses.get(quest_id.as_str()) {
                    if prev != *status {
                        return true;
                    }
                } else {
                    quest_statuses.insert(quest_id.as_str(), *status);
                }
            }
            ConditionExpr::QuestInStage { quest_id, stage_id } => {
                if let Some(&prev) = quest_stages.get(quest_id.as_str()) {
                    if prev != stage_id.as_str() {
                        return true;
                    }
                } else {
                    quest_stages.insert(quest_id.as_str(), stage_id.as_str());
                }
            }
            ConditionExpr::VarCmp { key, op, rhs } => {
                let kind_tag = match rhs {
                    NarrativeValue::Bool(_) => 1,
                    NarrativeValue::I64(_) => 2,
                    NarrativeValue::Permille(_) => 3,
                };
                if let Some(&prev_tag) = var_types.get(key.as_str()) {
                    if prev_tag != kind_tag {
                        return true;
                    }
                } else {
                    var_types.insert(key.as_str(), kind_tag);
                }
                match *rhs {
                    NarrativeValue::Bool(v) => {
                        var_bool_cmps
                            .entry(key.as_str())
                            .or_default()
                            .push((*op, v));
                    }
                    NarrativeValue::I64(v) => {
                        var_i64_cmps.entry(key.as_str()).or_default().push((*op, v));
                    }
                    NarrativeValue::Permille(v) => {
                        var_permille_cmps
                            .entry(key.as_str())
                            .or_default()
                            .push((*op, v));
                    }
                }
            }
            ConditionExpr::StatCmp {
                stat,
                op,
                rhs_permille,
            } => {
                stat_cmps
                    .entry(stat)
                    .or_default()
                    .push((*op, *rhs_permille));
            }
            ConditionExpr::ObjectiveCountCmp {
                quest_id,
                objective_id,
                op,
                rhs,
            } => {
                obj_count_cmps
                    .entry((quest_id.as_str(), objective_id.as_str()))
                    .or_default()
                    .push((*op, *rhs));
            }
            _ => {}
        }
    }

    for neg in &negated {
        if positives.iter().any(|pos| pos == neg) {
            return true;
        }
    }

    for quest_id in quest_stages.keys() {
        if quest_statuses.get(quest_id) == Some(&QuestStatus::Inactive) {
            return true;
        }
    }

    for cmps in var_bool_cmps.values() {
        let sat_false = cmps.iter().all(|(op, rhs)| op.eval_bool(false, *rhs));
        let sat_true = cmps.iter().all(|(op, rhs)| op.eval_bool(true, *rhs));
        if !sat_false && !sat_true {
            return true;
        }
    }

    for cmps in var_i64_cmps.values() {
        if !i64_constraints_satisfiable(cmps) {
            return true;
        }
    }

    for cmps in var_permille_cmps.values() {
        if !i64_constraints_satisfiable(cmps) {
            return true;
        }
    }

    for cmps in stat_cmps.values() {
        if !i64_constraints_satisfiable(cmps) {
            return true;
        }
    }

    for cmps in obj_count_cmps.values() {
        if !u32_constraints_satisfiable(cmps) {
            return true;
        }
    }

    false
}

fn i64_constraints_satisfiable(cmps: &[(CmpOp, i64)]) -> bool {
    let mut min_val = i64::MIN;
    let mut max_val = i64::MAX;
    let mut excluded = BTreeSet::new();

    for &(op, rhs) in cmps {
        match op {
            CmpOp::Eq => {
                min_val = min_val.max(rhs);
                max_val = max_val.min(rhs);
            }
            CmpOp::Ne => {
                excluded.insert(rhs);
            }
            CmpOp::Gt => {
                if rhs == i64::MAX {
                    return false;
                }
                min_val = min_val.max(rhs + 1);
            }
            CmpOp::Ge => {
                min_val = min_val.max(rhs);
            }
            CmpOp::Lt => {
                if rhs == i64::MIN {
                    return false;
                }
                max_val = max_val.min(rhs - 1);
            }
            CmpOp::Le => {
                max_val = max_val.min(rhs);
            }
        }
    }

    if min_val > max_val {
        return false;
    }
    let mut probe = min_val;
    loop {
        if !excluded.contains(&probe) {
            return true;
        }
        if probe == max_val {
            return false;
        }
        probe += 1;
    }
}

fn u32_constraints_satisfiable(cmps: &[(CmpOp, u32)]) -> bool {
    let mut min_val = 0u32;
    let mut max_val = u32::MAX;
    let mut excluded = BTreeSet::new();

    for &(op, rhs) in cmps {
        match op {
            CmpOp::Eq => {
                min_val = min_val.max(rhs);
                max_val = max_val.min(rhs);
            }
            CmpOp::Ne => {
                excluded.insert(rhs);
            }
            CmpOp::Gt => {
                if rhs == u32::MAX {
                    return false;
                }
                min_val = min_val.max(rhs + 1);
            }
            CmpOp::Ge => {
                min_val = min_val.max(rhs);
            }
            CmpOp::Lt => {
                if rhs == 0 {
                    return false;
                }
                max_val = max_val.min(rhs - 1);
            }
            CmpOp::Le => {
                max_val = max_val.min(rhs);
            }
        }
    }

    if min_val > max_val {
        return false;
    }
    let mut probe = min_val;
    loop {
        if !excluded.contains(&probe) {
            return true;
        }
        if probe == max_val {
            return false;
        }
        probe += 1;
    }
}

fn push_usize_into(out: &mut String, mut value: usize) {
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut len = 0usize;
    while value > 0 {
        buf[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
    }
    for idx in (0..len).rev() {
        out.push(buf[idx] as char);
    }
}

fn push_json_hex_32(out: &mut String, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out.push('"');
}

fn push_json_str(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                out.push_str("\\u00");
                out.push(HEX[((code >> 4) & 0x0f) as usize] as char);
                out.push(HEX[(code & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialogue::DialogueEndReason;
    use crate::quest::{QuestObjectiveDef, QuestOutcome, QuestStageDef, QuestTransitionDef};
    use unbound_engine_core::GameplayTag;

    fn sample_clean_dialogue() -> DialogueGraphDef {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "start".to_owned(),
            DialogueNodeDef::Line {
                speaker_id: "elder".to_owned(),
                speaker_name_key: "npc.elder.name".to_owned(),
                text_key: "dlg.intro.hello".to_owned(),
                voice_cue: None,
                actions: Vec::new(),
                next: "end".to_owned(),
            },
        );
        nodes.insert(
            "end".to_owned(),
            DialogueNodeDef::End {
                reason: DialogueEndReason::Completed,
                actions: Vec::new(),
            },
        );
        DialogueGraphDef {
            schema_version: 1,
            dialogue_id: "intro".to_owned(),
            entry_node: "start".to_owned(),
            nodes,
        }
    }

    fn sample_clean_quest() -> QuestGraphDef {
        let mut stages = BTreeMap::new();
        stages.insert(
            "gather".to_owned(),
            QuestStageDef {
                title_key: "quest.herb.stage_gather".to_owned(),
                kind: QuestStageKind::Active,
                objectives: vec![QuestObjectiveDef {
                    objective_id: "pick_herbs".to_owned(),
                    desc_key: "quest.herb.obj_pick".to_owned(),
                    required_count: 3,
                    optional: false,
                }],
                on_enter: Vec::new(),
                transitions: vec![QuestTransitionDef {
                    condition: ConditionExpr::ObjectiveCompleted {
                        quest_id: "herb_quest".to_owned(),
                        objective_id: "pick_herbs".to_owned(),
                    },
                    actions: Vec::new(),
                    next_stage: "done".to_owned(),
                }],
            },
        );
        stages.insert(
            "done".to_owned(),
            QuestStageDef {
                title_key: "quest.herb.stage_done".to_owned(),
                kind: QuestStageKind::Terminal(QuestOutcome::Completed),
                objectives: Vec::new(),
                on_enter: Vec::new(),
                transitions: Vec::new(),
            },
        );
        QuestGraphDef {
            schema_version: 1,
            quest_id: "herb_quest".to_owned(),
            title_key: "quest.herb.title".to_owned(),
            summary_key: "quest.herb.summary".to_owned(),
            entry_stage: "gather".to_owned(),
            stages,
        }
    }

    fn sample_clean_table() -> LocalizationTable {
        let mut table = LocalizationTable::new();
        table.insert_batch(
            Locale::EnUs,
            [
                ("npc.elder.name", "Elder Rowan"),
                ("dlg.intro.hello", "Welcome, {player}!"),
                ("quest.herb.title", "Herbal Remedy"),
                ("quest.herb.summary", "Collect moon herbs."),
                ("quest.herb.stage_gather", "Gather Herbs"),
                ("quest.herb.obj_pick", "Pick {count:int} herbs"),
                ("quest.herb.stage_done", "Quest Complete"),
            ],
        );
        table.insert_batch(
            Locale::ZhCn,
            [
                ("npc.elder.name", "罗文长老"),
                ("dlg.intro.hello", "欢迎你，{player}！"),
                ("quest.herb.title", "草药配方"),
                ("quest.herb.summary", "收集月光草药。"),
                ("quest.herb.stage_gather", "采集草药"),
                ("quest.herb.obj_pick", "采集 {count:int} 株草药"),
                ("quest.herb.stage_done", "任务完成"),
            ],
        );
        table
    }

    #[test]
    fn clean_narrative_produces_zero_diagnostics() {
        let report = lint_narrative(
            &[sample_clean_dialogue()],
            &[sample_clean_quest()],
            &sample_clean_table(),
        );
        assert!(report.is_clean());
        assert!(!report.has_errors());
        assert_eq!(report.error_count, 0);
        assert_eq!(report.warning_count, 0);
        assert_eq!(report.referenced_loc_key_count, 7);
    }

    #[test]
    fn contradictory_guard_detects_unsatisfiable_conditions() {
        let tag = GameplayTag::new("quest.hero").expect("valid tag");
        let contra_tag = ConditionExpr::All(vec![
            ConditionExpr::HasTag(tag.clone()),
            ConditionExpr::Not(Box::new(ConditionExpr::HasTag(tag))),
        ]);
        assert!(is_contradictory_condition(&contra_tag));

        let contra_range = ConditionExpr::All(vec![
            ConditionExpr::VarCmp {
                key: "gold".to_owned(),
                op: CmpOp::Gt,
                rhs: NarrativeValue::I64(10),
            },
            ConditionExpr::VarCmp {
                key: "gold".to_owned(),
                op: CmpOp::Lt,
                rhs: NarrativeValue::I64(5),
            },
        ]);
        assert!(is_contradictory_condition(&contra_range));

        let satisfiable = ConditionExpr::All(vec![
            ConditionExpr::VarCmp {
                key: "gold".to_owned(),
                op: CmpOp::Ge,
                rhs: NarrativeValue::I64(5),
            },
            ConditionExpr::VarCmp {
                key: "gold".to_owned(),
                op: CmpOp::Le,
                rhs: NarrativeValue::I64(10),
            },
        ]);
        assert!(!is_contradictory_condition(&satisfiable));
    }
}

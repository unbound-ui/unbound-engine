use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{canonical_f32_bits, canonical_f64_bits};

use crate::error::InspectorError;
use crate::protocol::{
    WorldSummary, deserialize_json, deserialize_ron, serialize_json, serialize_ron,
};
use crate::registry::EntitySnapshot;

pub const SCENE_HIERARCHY_DIGEST_DOMAIN: &str = "unbound-engine-inspector-scene-hierarchy-v1";
pub const SCENE_DIFF_DIGEST_DOMAIN: &str = "unbound-engine-inspector-scene-diff-v1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SceneEntityRecord {
    pub entity_bits: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_bits: Option<u64>,
    #[serde(default = "default_true")]
    pub active: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub tags: BTreeSet<String>,
    #[serde(default)]
    pub components: BTreeMap<String, BTreeMap<String, SerializedFieldValue>>,
}

const fn default_true() -> bool {
    true
}

impl SceneEntityRecord {
    #[must_use]
    pub fn new(entity_bits: u64, name: impl Into<String>) -> Self {
        Self {
            entity_bits,
            name: name.into(),
            parent_bits: None,
            active: true,
            hidden: false,
            tags: BTreeSet::new(),
            components: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn from_entity_snapshot(snapshot: &EntitySnapshot) -> Self {
        let name = snapshot
            .name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("Entity#{}", snapshot.entity_bits));
        let mut components = BTreeMap::new();
        for comp in &snapshot.components {
            let mut fields = BTreeMap::new();
            for field in &comp.fields {
                fields.insert(field.name.clone(), field.value.clone());
            }
            components.insert(comp.name.clone(), fields);
        }
        Self {
            entity_bits: snapshot.entity_bits,
            name,
            parent_bits: snapshot.parent_bits,
            active: true,
            hidden: false,
            tags: BTreeSet::new(),
            components,
        }
    }

    #[must_use]
    pub const fn with_parent(mut self, parent_bits: Option<u64>) -> Self {
        self.parent_bits = parent_bits;
        self
    }

    #[must_use]
    pub const fn with_active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }

    #[must_use]
    pub const fn with_hidden(mut self, hidden: bool) -> Self {
        self.hidden = hidden;
        self
    }

    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        let trimmed = tag.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.tags.insert(trimmed);
        }
        self
    }

    #[must_use]
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for tag in tags {
            let trimmed = tag.into().trim().to_owned();
            if !trimmed.is_empty() {
                self.tags.insert(trimmed);
            }
        }
        self
    }

    #[must_use]
    pub fn with_component(
        mut self,
        component_name: impl Into<String>,
        fields: BTreeMap<String, SerializedFieldValue>,
    ) -> Self {
        self.components.insert(component_name.into(), fields);
        self
    }

    #[must_use]
    pub fn with_field(
        mut self,
        component_name: impl Into<String>,
        field_name: impl Into<String>,
        value: SerializedFieldValue,
    ) -> Self {
        self.components
            .entry(component_name.into())
            .or_default()
            .insert(field_name.into(), value);
        self
    }

    #[must_use]
    pub fn component_types(&self) -> BTreeSet<String> {
        self.components.keys().cloned().collect()
    }

    #[must_use]
    pub fn display_name(&self) -> &str {
        if self.name.is_empty() {
            "<unnamed>"
        } else {
            &self.name
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HierarchyDetachmentReason {
    DanglingParent,
    SelfParent,
    CyclicParent,
}

impl HierarchyDetachmentReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DanglingParent => "dangling_parent",
            Self::SelfParent => "self_parent",
            Self::CyclicParent => "cyclic_parent",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SceneHierarchyAnomaly {
    DanglingParent {
        entity_bits: u64,
        missing_parent_bits: u64,
    },
    SelfParent {
        entity_bits: u64,
    },
    CyclicParent {
        anchor_entity_bits: u64,
        cycle_member_bits: Vec<u64>,
    },
}

impl SceneHierarchyAnomaly {
    #[must_use]
    pub const fn is_cycle(&self) -> bool {
        matches!(self, Self::SelfParent { .. } | Self::CyclicParent { .. })
    }

    #[must_use]
    pub const fn is_dangling(&self) -> bool {
        matches!(self, Self::DanglingParent { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HierarchySubtreeStats {
    pub depth: usize,
    pub direct_child_count: usize,
    pub descendant_count: usize,
    pub subtree_entity_count: usize,
    pub max_subtree_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneHierarchyNode {
    pub entity_bits: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_bits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_parent_bits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached_reason: Option<HierarchyDetachmentReason>,
    pub depth: usize,
    pub hierarchy_path: String,
    pub direct_child_count: usize,
    pub descendant_count: usize,
    pub subtree_entity_count: usize,
    pub max_subtree_depth: usize,
    pub active: bool,
    pub hidden: bool,
    pub effective_active: bool,
    pub effective_hidden: bool,
    pub tags: BTreeSet<String>,
    pub component_types: BTreeSet<String>,
    pub children: Vec<SceneHierarchyNode>,
}

impl SceneHierarchyNode {
    #[must_use]
    pub fn find_entity(&self, entity_bits: u64) -> Option<&Self> {
        if self.entity_bits == entity_bits {
            return Some(self);
        }
        for child in &self.children {
            if let Some(found) = child.find_entity(entity_bits) {
                return Some(found);
            }
        }
        None
    }

    fn write_summary_lines(&self, out: &mut String, indent: usize) {
        for _ in 0..indent {
            out.push_str("  ");
        }
        let mut flags = Vec::new();
        if !self.active {
            flags.push("inactive");
        } else if !self.effective_active {
            flags.push("eff_inactive");
        }
        if self.hidden {
            flags.push("hidden");
        } else if self.effective_hidden {
            flags.push("eff_hidden");
        }
        if let Some(reason) = self.detached_reason {
            flags.push(reason.as_str());
        }
        let flag_str = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(","))
        };
        let _ = writeln!(
            out,
            "- {} (#{}, depth={}, subtree={}, comps={}){}",
            self.name,
            self.entity_bits,
            self.depth,
            self.subtree_entity_count,
            self.component_types.len(),
            flag_str
        );
        for child in &self.children {
            child.write_summary_lines(out, indent + 1);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HierarchyFlatRow {
    pub entity_bits: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_bits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached_reason: Option<HierarchyDetachmentReason>,
    pub depth: usize,
    pub hierarchy_path: String,
    pub has_children: bool,
    pub expanded: bool,
    pub direct_child_count: usize,
    pub descendant_count: usize,
    pub subtree_entity_count: usize,
    pub active: bool,
    pub hidden: bool,
    pub effective_active: bool,
    pub effective_hidden: bool,
    pub tags: BTreeSet<String>,
    pub component_types: BTreeSet<String>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ComponentFilterMode {
    #[default]
    AllOf,
    AnyOf,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TagFilterMode {
    #[default]
    AllOf,
    AnyOf,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActiveStateFilter {
    #[default]
    Any,
    ActiveOnly,
    InactiveOnly,
    EffectiveActiveOnly,
    EffectiveInactiveOnly,
}

impl ActiveStateFilter {
    #[must_use]
    pub const fn matches(self, active: bool, effective_active: bool) -> bool {
        match self {
            Self::Any => true,
            Self::ActiveOnly => active,
            Self::InactiveOnly => !active,
            Self::EffectiveActiveOnly => effective_active,
            Self::EffectiveInactiveOnly => !effective_active,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VisibilityStateFilter {
    #[default]
    Any,
    VisibleOnly,
    HiddenOnly,
    EffectiveVisibleOnly,
    EffectiveHiddenOnly,
}

impl VisibilityStateFilter {
    #[must_use]
    pub const fn matches(self, hidden: bool, effective_hidden: bool) -> bool {
        match self {
            Self::Any => true,
            Self::VisibleOnly => !hidden,
            Self::HiddenOnly => hidden,
            Self::EffectiveVisibleOnly => !effective_hidden,
            Self::EffectiveHiddenOnly => effective_hidden,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SceneEntitySortKey {
    #[default]
    HierarchyPath,
    EntityBits,
    Name,
    Depth,
    SubtreeSize,
    ComponentCount,
}

impl SceneEntitySortKey {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HierarchyPath => "hierarchy_path",
            Self::EntityBits => "entity_bits",
            Self::Name => "name",
            Self::Depth => "depth",
            Self::SubtreeSize => "subtree_size",
            Self::ComponentCount => "component_count",
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SceneSortDirection {
    #[default]
    Ascending,
    Descending,
}

impl SceneSortDirection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ascending => "asc",
            Self::Descending => "desc",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SceneSortSpec {
    pub key: SceneEntitySortKey,
    pub direction: SceneSortDirection,
}

impl SceneSortSpec {
    #[must_use]
    pub const fn asc(key: SceneEntitySortKey) -> Self {
        Self {
            key,
            direction: SceneSortDirection::Ascending,
        }
    }

    #[must_use]
    pub const fn desc(key: SceneEntitySortKey) -> Self {
        Self {
            key,
            direction: SceneSortDirection::Descending,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneEntityQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_prefix: Option<String>,
    #[serde(default)]
    pub tags: BTreeSet<String>,
    #[serde(default)]
    pub tag_mode: TagFilterMode,
    #[serde(default)]
    pub components: BTreeSet<String>,
    #[serde(default)]
    pub component_mode: ComponentFilterMode,
    #[serde(default)]
    pub active_filter: ActiveStateFilter,
    #[serde(default)]
    pub visibility_filter: VisibilityStateFilter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_depth: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub sort_keys: Vec<SceneSortSpec>,
}

impl SceneEntityQuery {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_name_contains(mut self, keyword: impl Into<String>) -> Self {
        let trimmed = keyword.into().trim().to_owned();
        self.name_contains = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    #[must_use]
    pub fn with_name_prefix(mut self, prefix: impl Into<String>) -> Self {
        let trimmed = prefix.into().trim().to_owned();
        self.name_prefix = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        let trimmed = tag.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.tags.insert(trimmed);
        }
        self
    }

    #[must_use]
    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for tag in tags {
            let trimmed = tag.into().trim().to_owned();
            if !trimmed.is_empty() {
                self.tags.insert(trimmed);
            }
        }
        self
    }

    #[must_use]
    pub const fn with_tag_mode(mut self, mode: TagFilterMode) -> Self {
        self.tag_mode = mode;
        self
    }

    #[must_use]
    pub fn with_component(mut self, component: impl Into<String>) -> Self {
        let trimmed = component.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.components.insert(trimmed);
        }
        self
    }

    #[must_use]
    pub fn with_components<I, S>(mut self, components: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for component in components {
            let trimmed = component.into().trim().to_owned();
            if !trimmed.is_empty() {
                self.components.insert(trimmed);
            }
        }
        self
    }

    #[must_use]
    pub const fn with_component_mode(mut self, mode: ComponentFilterMode) -> Self {
        self.component_mode = mode;
        self
    }

    #[must_use]
    pub const fn with_active_filter(mut self, filter: ActiveStateFilter) -> Self {
        self.active_filter = filter;
        self
    }

    #[must_use]
    pub const fn with_visibility_filter(mut self, filter: VisibilityStateFilter) -> Self {
        self.visibility_filter = filter;
        self
    }

    #[must_use]
    pub const fn with_min_depth(mut self, min_depth: usize) -> Self {
        self.min_depth = Some(min_depth);
        self
    }

    #[must_use]
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = Some(max_depth);
        self
    }

    #[must_use]
    pub const fn with_depth_range(mut self, min_depth: usize, max_depth: usize) -> Self {
        self.min_depth = Some(min_depth);
        self.max_depth = Some(max_depth);
        self
    }

    #[must_use]
    pub fn with_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        let trimmed = prefix.into().trim().to_owned();
        self.path_prefix = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    #[must_use]
    pub fn with_sort(mut self, spec: SceneSortSpec) -> Self {
        self.sort_keys = vec![spec];
        self
    }

    #[must_use]
    pub fn then_sort(mut self, spec: SceneSortSpec) -> Self {
        self.sort_keys.push(spec);
        self
    }

    #[must_use]
    pub fn matches_row(&self, row: &HierarchyFlatRow) -> bool {
        if let Some(keyword) = &self.name_contains {
            let needle = keyword.to_ascii_lowercase();
            if !row.name.to_ascii_lowercase().contains(&needle) {
                return false;
            }
        }
        if let Some(prefix) = &self.name_prefix {
            let needle = prefix.to_ascii_lowercase();
            if !row.name.to_ascii_lowercase().starts_with(&needle) {
                return false;
            }
        }
        if !self.tags.is_empty() {
            let matched = match self.tag_mode {
                TagFilterMode::AllOf => self.tags.iter().all(|tag| row.tags.contains(tag)),
                TagFilterMode::AnyOf => self.tags.iter().any(|tag| row.tags.contains(tag)),
            };
            if !matched {
                return false;
            }
        }
        if !self.components.is_empty() {
            let matched = match self.component_mode {
                ComponentFilterMode::AllOf => self
                    .components
                    .iter()
                    .all(|comp| row.component_types.contains(comp)),
                ComponentFilterMode::AnyOf => self
                    .components
                    .iter()
                    .any(|comp| row.component_types.contains(comp)),
            };
            if !matched {
                return false;
            }
        }
        if !self.active_filter.matches(row.active, row.effective_active) {
            return false;
        }
        if !self
            .visibility_filter
            .matches(row.hidden, row.effective_hidden)
        {
            return false;
        }
        if let Some(min_d) = self.min_depth
            && row.depth < min_d
        {
            return false;
        }
        if let Some(max_d) = self.max_depth
            && row.depth > max_d
        {
            return false;
        }
        if let Some(prefix) = &self.path_prefix
            && !path_matches_prefix(&row.hierarchy_path, prefix)
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SceneHierarchyViewModel {
    pub query: SceneEntityQuery,
    pub total_entity_count: usize,
    pub matched_entity_count: usize,
    pub root_count: usize,
    pub max_depth: usize,
    pub roots: Vec<SceneHierarchyNode>,
    pub matched_entities: Vec<HierarchyFlatRow>,
    pub anomalies: Vec<SceneHierarchyAnomaly>,
    pub content_digest_hex: String,
}

impl SceneHierarchyViewModel {
    #[must_use]
    pub fn to_summary_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "SceneHierarchyViewModel matched={}/{} roots={} max_depth={} anomalies={} digest={}",
            self.matched_entity_count,
            self.total_entity_count,
            self.root_count,
            self.max_depth,
            self.anomalies.len(),
            self.content_digest_hex
        );

        let _ = writeln!(out, "Hierarchy:");
        if self.roots.is_empty() {
            let _ = writeln!(out, "  (empty)");
        } else {
            for root in &self.roots {
                root.write_summary_lines(&mut out, 1);
            }
        }

        let _ = writeln!(out, "MatchedEntities:");
        if self.matched_entities.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            for row in &self.matched_entities {
                let _ = writeln!(
                    out,
                    "  #{} {} path={} depth={} subtree={} active={}/{} hidden={}/{} comps={}",
                    row.entity_bits,
                    row.name,
                    row.hierarchy_path,
                    row.depth,
                    row.subtree_entity_count,
                    row.active,
                    row.effective_active,
                    row.hidden,
                    row.effective_hidden,
                    row.component_types.len()
                );
            }
        }

        let _ = writeln!(out, "Anomalies:");
        if self.anomalies.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            for anomaly in &self.anomalies {
                match anomaly {
                    SceneHierarchyAnomaly::DanglingParent {
                        entity_bits,
                        missing_parent_bits,
                    } => {
                        let _ = writeln!(
                            out,
                            "  dangling_parent entity=#{} missing_parent=#{}",
                            entity_bits, missing_parent_bits
                        );
                    }
                    SceneHierarchyAnomaly::SelfParent { entity_bits } => {
                        let _ = writeln!(out, "  self_parent entity=#{}", entity_bits);
                    }
                    SceneHierarchyAnomaly::CyclicParent {
                        anchor_entity_bits,
                        cycle_member_bits,
                    } => {
                        let members: Vec<String> = cycle_member_bits
                            .iter()
                            .map(|bits| format!("#{bits}"))
                            .collect();
                        let _ = writeln!(
                            out,
                            "  cyclic_parent anchor=#{} cycle=[{}]",
                            anchor_entity_bits,
                            members.join(" -> ")
                        );
                    }
                }
            }
        }

        out
    }

    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct SceneHierarchyIndex {
    entities: BTreeMap<u64, SceneEntityRecord>,
}

struct ResolvedTopology {
    effective_parents: BTreeMap<u64, Option<u64>>,
    detached_reasons: BTreeMap<u64, HierarchyDetachmentReason>,
    children_map: BTreeMap<u64, Vec<u64>>,
    root_ids: Vec<u64>,
    anomalies: Vec<SceneHierarchyAnomaly>,
}

impl SceneHierarchyIndex {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn from_records<I>(records: I) -> Self
    where
        I: IntoIterator<Item = SceneEntityRecord>,
    {
        let mut index = Self::new();
        for record in records {
            let _ = index.upsert(record);
        }
        index
    }

    #[must_use]
    pub fn from_world_summary(summary: &WorldSummary) -> Self {
        Self::from_records(
            summary
                .entities
                .iter()
                .map(SceneEntityRecord::from_entity_snapshot),
        )
    }

    pub fn upsert(&mut self, record: SceneEntityRecord) -> Option<SceneEntityRecord> {
        self.entities.insert(record.entity_bits, record)
    }

    pub fn remove(&mut self, entity_bits: u64) -> Option<SceneEntityRecord> {
        self.entities.remove(&entity_bits)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entities.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    #[must_use]
    pub fn get(&self, entity_bits: u64) -> Option<&SceneEntityRecord> {
        self.entities.get(&entity_bits)
    }

    #[must_use]
    pub fn records(&self) -> Vec<&SceneEntityRecord> {
        self.entities.values().collect()
    }

    #[must_use]
    pub fn detect_anomalies(&self) -> Vec<SceneHierarchyAnomaly> {
        self.resolve_topology().anomalies
    }

    #[must_use]
    pub fn build_tree(&self) -> Vec<SceneHierarchyNode> {
        let topology = self.resolve_topology();
        self.build_roots_from_topology(&topology)
    }

    #[must_use]
    pub fn node_depth(&self, entity_bits: u64) -> Option<usize> {
        self.subtree_stats(entity_bits).map(|stats| stats.depth)
    }

    #[must_use]
    pub fn subtree_stats(&self, entity_bits: u64) -> Option<HierarchySubtreeStats> {
        let roots = self.build_tree();
        for root in &roots {
            if let Some(node) = root.find_entity(entity_bits) {
                return Some(HierarchySubtreeStats {
                    depth: node.depth,
                    direct_child_count: node.direct_child_count,
                    descendant_count: node.descendant_count,
                    subtree_entity_count: node.subtree_entity_count,
                    max_subtree_depth: node.max_subtree_depth,
                });
            }
        }
        None
    }

    #[must_use]
    pub fn hierarchy_path(&self, entity_bits: u64) -> Option<String> {
        let roots = self.build_tree();
        for root in &roots {
            if let Some(node) = root.find_entity(entity_bits) {
                return Some(node.hierarchy_path.clone());
            }
        }
        None
    }

    #[must_use]
    pub fn build_expanded_rows(&self, expanded_entities: &BTreeSet<u64>) -> Vec<HierarchyFlatRow> {
        let roots = self.build_tree();
        let mut rows = Vec::new();
        for root in &roots {
            flatten_node_respecting_expansion(root, expanded_entities, false, &mut rows);
        }
        rows
    }

    #[must_use]
    pub fn build_all_expanded_rows(&self) -> Vec<HierarchyFlatRow> {
        let roots = self.build_tree();
        let empty = BTreeSet::new();
        let mut rows = Vec::new();
        for root in &roots {
            flatten_node_respecting_expansion(root, &empty, true, &mut rows);
        }
        rows
    }

    #[must_use]
    pub fn query(&self, query: &SceneEntityQuery) -> SceneHierarchyViewModel {
        let topology = self.resolve_topology();
        let roots = self.build_roots_from_topology(&topology);
        let max_depth = roots
            .iter()
            .map(|root| root.max_subtree_depth)
            .max()
            .unwrap_or(0);

        let empty = BTreeSet::new();
        let mut all_rows = Vec::with_capacity(self.entities.len());
        for root in &roots {
            flatten_node_respecting_expansion(root, &empty, true, &mut all_rows);
        }

        let mut matched_entities: Vec<HierarchyFlatRow> = all_rows
            .into_iter()
            .filter(|row| query.matches_row(row))
            .collect();
        sort_flat_rows(&mut matched_entities, &query.sort_keys);

        let mut view = SceneHierarchyViewModel {
            query: query.clone(),
            total_entity_count: self.entities.len(),
            matched_entity_count: matched_entities.len(),
            root_count: roots.len(),
            max_depth,
            roots,
            matched_entities,
            anomalies: topology.anomalies,
            content_digest_hex: String::new(),
        };
        view.content_digest_hex = compute_hierarchy_view_digest(&view);
        view
    }

    #[must_use]
    pub fn content_digest_hex(&self) -> String {
        self.query(&SceneEntityQuery::default()).content_digest_hex
    }

    fn resolve_topology(&self) -> ResolvedTopology {
        let mut anomaly_set: BTreeSet<SceneHierarchyAnomaly> = BTreeSet::new();
        let mut detached_reasons: BTreeMap<u64, HierarchyDetachmentReason> = BTreeMap::new();
        let mut effective_parents: BTreeMap<u64, Option<u64>> = BTreeMap::new();

        for (&entity_bits, record) in &self.entities {
            match record.parent_bits {
                None => {
                    effective_parents.insert(entity_bits, None);
                }
                Some(parent_bits) if parent_bits == entity_bits => {
                    anomaly_set.insert(SceneHierarchyAnomaly::SelfParent { entity_bits });
                    detached_reasons.insert(entity_bits, HierarchyDetachmentReason::SelfParent);
                    effective_parents.insert(entity_bits, None);
                }
                Some(parent_bits) if !self.entities.contains_key(&parent_bits) => {
                    anomaly_set.insert(SceneHierarchyAnomaly::DanglingParent {
                        entity_bits,
                        missing_parent_bits: parent_bits,
                    });
                    detached_reasons.insert(entity_bits, HierarchyDetachmentReason::DanglingParent);
                    effective_parents.insert(entity_bits, None);
                }
                Some(parent_bits) => {
                    effective_parents.insert(entity_bits, Some(parent_bits));
                }
            }
        }

        let mut cycle_anchors: BTreeSet<u64> = BTreeSet::new();
        for &start_bits in self.entities.keys() {
            let mut visited_order: Vec<u64> = Vec::new();
            let mut visited_index: BTreeMap<u64, usize> = BTreeMap::new();
            let mut current = Some(start_bits);

            while let Some(node_bits) = current {
                if let Some(&cycle_start) = visited_index.get(&node_bits) {
                    let raw_cycle = &visited_order[cycle_start..];
                    if raw_cycle.len() > 1 {
                        let (min_pos, &anchor) = raw_cycle
                            .iter()
                            .enumerate()
                            .min_by_key(|&(_, bits)| bits)
                            .expect("non-empty cycle");
                        let mut canonical_cycle = Vec::with_capacity(raw_cycle.len());
                        canonical_cycle.extend_from_slice(&raw_cycle[min_pos..]);
                        canonical_cycle.extend_from_slice(&raw_cycle[..min_pos]);
                        anomaly_set.insert(SceneHierarchyAnomaly::CyclicParent {
                            anchor_entity_bits: anchor,
                            cycle_member_bits: canonical_cycle,
                        });
                        cycle_anchors.insert(anchor);
                    }
                    break;
                }
                visited_index.insert(node_bits, visited_order.len());
                visited_order.push(node_bits);
                current = effective_parents.get(&node_bits).copied().flatten();
            }
        }

        for anchor in cycle_anchors {
            effective_parents.insert(anchor, None);
            detached_reasons.insert(anchor, HierarchyDetachmentReason::CyclicParent);
        }

        let mut children_map: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut root_ids: Vec<u64> = Vec::new();
        for (&entity_bits, &parent_opt) in &effective_parents {
            match parent_opt {
                Some(parent_bits) => {
                    children_map
                        .entry(parent_bits)
                        .or_default()
                        .push(entity_bits);
                }
                None => {
                    root_ids.push(entity_bits);
                }
            }
        }

        let sort_ids = |ids: &mut Vec<u64>| {
            ids.sort_by(|&a, &b| {
                let rec_a = &self.entities[&a];
                let rec_b = &self.entities[&b];
                rec_a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&rec_b.name.to_ascii_lowercase())
                    .then_with(|| rec_a.name.cmp(&rec_b.name))
                    .then_with(|| a.cmp(&b))
            });
        };

        sort_ids(&mut root_ids);
        for children in children_map.values_mut() {
            sort_ids(children);
        }

        ResolvedTopology {
            effective_parents,
            detached_reasons,
            children_map,
            root_ids,
            anomalies: anomaly_set.into_iter().collect(),
        }
    }

    fn build_roots_from_topology(&self, topology: &ResolvedTopology) -> Vec<SceneHierarchyNode> {
        topology
            .root_ids
            .iter()
            .map(|&root_bits| self.build_node_recursive(root_bits, 0, "", true, false, topology))
            .collect()
    }

    fn build_node_recursive(
        &self,
        entity_bits: u64,
        depth: usize,
        parent_path: &str,
        parent_effective_active: bool,
        parent_effective_hidden: bool,
        topology: &ResolvedTopology,
    ) -> SceneHierarchyNode {
        let record = &self.entities[&entity_bits];
        let segment = record.display_name();
        let hierarchy_path = if parent_path.is_empty() {
            format!("/{segment}")
        } else {
            format!("{parent_path}/{segment}")
        };
        let effective_active = parent_effective_active && record.active;
        let effective_hidden = parent_effective_hidden || record.hidden;

        let child_ids = topology
            .children_map
            .get(&entity_bits)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut children = Vec::with_capacity(child_ids.len());
        let mut descendant_count = 0_usize;
        let mut max_subtree_depth = depth;
        for &child_bits in child_ids {
            let child_node = self.build_node_recursive(
                child_bits,
                depth + 1,
                &hierarchy_path,
                effective_active,
                effective_hidden,
                topology,
            );
            descendant_count += child_node.subtree_entity_count;
            max_subtree_depth = max_subtree_depth.max(child_node.max_subtree_depth);
            children.push(child_node);
        }

        SceneHierarchyNode {
            entity_bits,
            name: record.name.clone(),
            parent_bits: topology
                .effective_parents
                .get(&entity_bits)
                .copied()
                .flatten(),
            raw_parent_bits: record.parent_bits,
            detached_reason: topology.detached_reasons.get(&entity_bits).copied(),
            depth,
            hierarchy_path,
            direct_child_count: children.len(),
            descendant_count,
            subtree_entity_count: 1 + descendant_count,
            max_subtree_depth,
            active: record.active,
            hidden: record.hidden,
            effective_active,
            effective_hidden,
            tags: record.tags.clone(),
            component_types: record.component_types(),
            children,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ComponentChangeKind {
    Added,
    Removed,
    Modified,
}

impl ComponentChangeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PropertyChangeKind {
    Added,
    Removed,
    Modified,
}

impl PropertyChangeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityAddedDiff {
    pub entity_bits: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_bits: Option<u64>,
    pub hierarchy_path: String,
    pub component_types: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityRemovedDiff {
    pub entity_bits: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_bits: Option<u64>,
    pub hierarchy_path: String,
    pub component_types: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityReparentDiff {
    pub entity_bits: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_parent_bits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_parent_bits: Option<u64>,
    pub before_path: String,
    pub after_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityMetadataDiff {
    pub entity_bits: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_change: Option<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_change: Option<(bool, bool)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden_change: Option<(bool, bool)>,
    #[serde(default)]
    pub added_tags: BTreeSet<String>,
    #[serde(default)]
    pub removed_tags: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PropertyFieldDiff {
    pub field_name: String,
    pub kind: PropertyChangeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<SerializedFieldValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<SerializedFieldValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentChangeRecord {
    pub component_name: String,
    pub kind: ComponentChangeKind,
    pub field_diffs: Vec<PropertyFieldDiff>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntityComponentDiffRecord {
    pub entity_bits: u64,
    pub entity_name: String,
    pub component_diffs: Vec<ComponentChangeRecord>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SceneSnapshotDiffReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_tick: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_tick: Option<u64>,
    pub before_entity_count: usize,
    pub after_entity_count: usize,
    pub added_entity_count: usize,
    pub removed_entity_count: usize,
    pub reparented_entity_count: usize,
    pub metadata_changed_entity_count: usize,
    pub modified_entity_count: usize,
    pub added_component_count: usize,
    pub removed_component_count: usize,
    pub modified_component_count: usize,
    pub added_field_count: usize,
    pub removed_field_count: usize,
    pub modified_field_count: usize,
    pub added_entities: Vec<EntityAddedDiff>,
    pub removed_entities: Vec<EntityRemovedDiff>,
    pub reparented_entities: Vec<EntityReparentDiff>,
    pub metadata_changes: Vec<EntityMetadataDiff>,
    pub entity_component_diffs: Vec<EntityComponentDiffRecord>,
    pub content_digest_hex: String,
}

impl SceneSnapshotDiffReport {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added_entities.is_empty()
            && self.removed_entities.is_empty()
            && self.reparented_entities.is_empty()
            && self.metadata_changes.is_empty()
            && self.entity_component_diffs.is_empty()
    }

    #[must_use]
    pub fn total_change_count(&self) -> usize {
        self.added_entity_count
            + self.removed_entity_count
            + self.reparented_entity_count
            + self.metadata_changed_entity_count
            + self.added_field_count
            + self.removed_field_count
            + self.modified_field_count
    }

    #[must_use]
    pub fn to_summary_text(&self) -> String {
        let mut out = String::new();
        let tick_span = match (self.before_tick, self.after_tick) {
            (Some(b), Some(a)) => format!(" ticks={b}->{a}"),
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "SceneSnapshotDiffReport{} entities={}->{} (+{} -{} reparent={} meta={} comp_entities={}) comps(+{} -{} ~{}) fields(+{} -{} ~{}) digest={}",
            tick_span,
            self.before_entity_count,
            self.after_entity_count,
            self.added_entity_count,
            self.removed_entity_count,
            self.reparented_entity_count,
            self.metadata_changed_entity_count,
            self.modified_entity_count,
            self.added_component_count,
            self.removed_component_count,
            self.modified_component_count,
            self.added_field_count,
            self.removed_field_count,
            self.modified_field_count,
            self.content_digest_hex
        );

        let _ = writeln!(out, "AddedEntities:");
        if self.added_entities.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            for item in &self.added_entities {
                let _ = writeln!(
                    out,
                    "  + #{} {} path={} comps={}",
                    item.entity_bits,
                    item.name,
                    item.hierarchy_path,
                    item.component_types.len()
                );
            }
        }

        let _ = writeln!(out, "RemovedEntities:");
        if self.removed_entities.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            for item in &self.removed_entities {
                let _ = writeln!(
                    out,
                    "  - #{} {} path={} comps={}",
                    item.entity_bits,
                    item.name,
                    item.hierarchy_path,
                    item.component_types.len()
                );
            }
        }

        let _ = writeln!(out, "ReparentedEntities:");
        if self.reparented_entities.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            for item in &self.reparented_entities {
                let _ = writeln!(
                    out,
                    "  ~ #{} {} parent={:?}->{:?} path={} -> {}",
                    item.entity_bits,
                    item.name,
                    item.before_parent_bits,
                    item.after_parent_bits,
                    item.before_path,
                    item.after_path
                );
            }
        }

        let _ = writeln!(out, "ComponentDiffs:");
        if self.entity_component_diffs.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            for entity_diff in &self.entity_component_diffs {
                let _ = writeln!(
                    out,
                    "  Entity #{} ({}):",
                    entity_diff.entity_bits, entity_diff.entity_name
                );
                for comp in &entity_diff.component_diffs {
                    let _ = writeln!(
                        out,
                        "    [{}] {} ({} field diffs)",
                        comp.kind.as_str(),
                        comp.component_name,
                        comp.field_diffs.len()
                    );
                    for field in &comp.field_diffs {
                        let _ = writeln!(
                            out,
                            "      - [{}] {}: {} -> {}",
                            field.kind.as_str(),
                            field.field_name,
                            format_opt_field_value(field.before.as_ref()),
                            format_opt_field_value(field.after.as_ref())
                        );
                    }
                }
            }
        }

        out
    }

    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

#[must_use]
pub fn diff_scene_snapshots(
    before: &SceneHierarchyIndex,
    after: &SceneHierarchyIndex,
) -> SceneSnapshotDiffReport {
    diff_scene_snapshots_internal(before, after, None, None)
}

#[must_use]
pub fn diff_scene_snapshots_with_ticks(
    before: &SceneHierarchyIndex,
    before_tick: u64,
    after: &SceneHierarchyIndex,
    after_tick: u64,
) -> SceneSnapshotDiffReport {
    diff_scene_snapshots_internal(before, after, Some(before_tick), Some(after_tick))
}

#[must_use]
pub fn diff_world_summary_scenes(
    before: &WorldSummary,
    after: &WorldSummary,
) -> SceneSnapshotDiffReport {
    let before_index = SceneHierarchyIndex::from_world_summary(before);
    let after_index = SceneHierarchyIndex::from_world_summary(after);
    diff_scene_snapshots_with_ticks(&before_index, before.tick, &after_index, after.tick)
}

fn diff_scene_snapshots_internal(
    before: &SceneHierarchyIndex,
    after: &SceneHierarchyIndex,
    before_tick: Option<u64>,
    after_tick: Option<u64>,
) -> SceneSnapshotDiffReport {
    let before_paths = collect_hierarchy_paths(before);
    let after_paths = collect_hierarchy_paths(after);

    let mut all_entity_ids: BTreeSet<u64> = BTreeSet::new();
    all_entity_ids.extend(before.entities.keys().copied());
    all_entity_ids.extend(after.entities.keys().copied());

    let mut added_entities = Vec::new();
    let mut removed_entities = Vec::new();
    let mut reparented_entities = Vec::new();
    let mut metadata_changes = Vec::new();
    let mut entity_component_diffs = Vec::new();

    let mut added_component_count = 0_usize;
    let mut removed_component_count = 0_usize;
    let mut modified_component_count = 0_usize;
    let mut added_field_count = 0_usize;
    let mut removed_field_count = 0_usize;
    let mut modified_field_count = 0_usize;

    for entity_bits in all_entity_ids {
        match (
            before.entities.get(&entity_bits),
            after.entities.get(&entity_bits),
        ) {
            (None, Some(after_rec)) => {
                added_entities.push(EntityAddedDiff {
                    entity_bits,
                    name: after_rec.name.clone(),
                    parent_bits: after_rec.parent_bits,
                    hierarchy_path: after_paths.get(&entity_bits).cloned().unwrap_or_default(),
                    component_types: after_rec.component_types(),
                });
            }
            (Some(before_rec), None) => {
                removed_entities.push(EntityRemovedDiff {
                    entity_bits,
                    name: before_rec.name.clone(),
                    parent_bits: before_rec.parent_bits,
                    hierarchy_path: before_paths.get(&entity_bits).cloned().unwrap_or_default(),
                    component_types: before_rec.component_types(),
                });
            }
            (Some(before_rec), Some(after_rec)) => {
                if before_rec.parent_bits != after_rec.parent_bits {
                    reparented_entities.push(EntityReparentDiff {
                        entity_bits,
                        name: after_rec.name.clone(),
                        before_parent_bits: before_rec.parent_bits,
                        after_parent_bits: after_rec.parent_bits,
                        before_path: before_paths.get(&entity_bits).cloned().unwrap_or_default(),
                        after_path: after_paths.get(&entity_bits).cloned().unwrap_or_default(),
                    });
                }

                let name_change = if before_rec.name != after_rec.name {
                    Some((before_rec.name.clone(), after_rec.name.clone()))
                } else {
                    None
                };
                let active_change = if before_rec.active != after_rec.active {
                    Some((before_rec.active, after_rec.active))
                } else {
                    None
                };
                let hidden_change = if before_rec.hidden != after_rec.hidden {
                    Some((before_rec.hidden, after_rec.hidden))
                } else {
                    None
                };
                let added_tags: BTreeSet<String> = after_rec
                    .tags
                    .difference(&before_rec.tags)
                    .cloned()
                    .collect();
                let removed_tags: BTreeSet<String> = before_rec
                    .tags
                    .difference(&after_rec.tags)
                    .cloned()
                    .collect();

                if name_change.is_some()
                    || active_change.is_some()
                    || hidden_change.is_some()
                    || !added_tags.is_empty()
                    || !removed_tags.is_empty()
                {
                    metadata_changes.push(EntityMetadataDiff {
                        entity_bits,
                        name_change,
                        active_change,
                        hidden_change,
                        added_tags,
                        removed_tags,
                    });
                }

                let mut comp_names: BTreeSet<&str> = BTreeSet::new();
                comp_names.extend(before_rec.components.keys().map(String::as_str));
                comp_names.extend(after_rec.components.keys().map(String::as_str));

                let mut component_diffs = Vec::new();
                for comp_name in comp_names {
                    match (
                        before_rec.components.get(comp_name),
                        after_rec.components.get(comp_name),
                    ) {
                        (None, Some(after_fields)) => {
                            added_component_count += 1;
                            let field_diffs: Vec<PropertyFieldDiff> = after_fields
                                .iter()
                                .map(|(field_name, value)| PropertyFieldDiff {
                                    field_name: field_name.clone(),
                                    kind: PropertyChangeKind::Added,
                                    before: None,
                                    after: Some(value.clone()),
                                })
                                .collect();
                            added_field_count += field_diffs.len();
                            component_diffs.push(ComponentChangeRecord {
                                component_name: comp_name.to_owned(),
                                kind: ComponentChangeKind::Added,
                                field_diffs,
                            });
                        }
                        (Some(before_fields), None) => {
                            removed_component_count += 1;
                            let field_diffs: Vec<PropertyFieldDiff> = before_fields
                                .iter()
                                .map(|(field_name, value)| PropertyFieldDiff {
                                    field_name: field_name.clone(),
                                    kind: PropertyChangeKind::Removed,
                                    before: Some(value.clone()),
                                    after: None,
                                })
                                .collect();
                            removed_field_count += field_diffs.len();
                            component_diffs.push(ComponentChangeRecord {
                                component_name: comp_name.to_owned(),
                                kind: ComponentChangeKind::Removed,
                                field_diffs,
                            });
                        }
                        (Some(before_fields), Some(after_fields)) => {
                            let mut field_names: BTreeSet<&str> = BTreeSet::new();
                            field_names.extend(before_fields.keys().map(String::as_str));
                            field_names.extend(after_fields.keys().map(String::as_str));

                            let mut field_diffs = Vec::new();
                            for field_name in field_names {
                                match (before_fields.get(field_name), after_fields.get(field_name))
                                {
                                    (None, Some(after_val)) => {
                                        added_field_count += 1;
                                        field_diffs.push(PropertyFieldDiff {
                                            field_name: field_name.to_owned(),
                                            kind: PropertyChangeKind::Added,
                                            before: None,
                                            after: Some(after_val.clone()),
                                        });
                                    }
                                    (Some(before_val), None) => {
                                        removed_field_count += 1;
                                        field_diffs.push(PropertyFieldDiff {
                                            field_name: field_name.to_owned(),
                                            kind: PropertyChangeKind::Removed,
                                            before: Some(before_val.clone()),
                                            after: None,
                                        });
                                    }
                                    (Some(before_val), Some(after_val)) => {
                                        if !canonical_field_value_eq(before_val, after_val) {
                                            modified_field_count += 1;
                                            field_diffs.push(PropertyFieldDiff {
                                                field_name: field_name.to_owned(),
                                                kind: PropertyChangeKind::Modified,
                                                before: Some(before_val.clone()),
                                                after: Some(after_val.clone()),
                                            });
                                        }
                                    }
                                    (None, None) => {}
                                }
                            }

                            if !field_diffs.is_empty() {
                                modified_component_count += 1;
                                component_diffs.push(ComponentChangeRecord {
                                    component_name: comp_name.to_owned(),
                                    kind: ComponentChangeKind::Modified,
                                    field_diffs,
                                });
                            }
                        }
                        (None, None) => {}
                    }
                }

                if !component_diffs.is_empty() {
                    entity_component_diffs.push(EntityComponentDiffRecord {
                        entity_bits,
                        entity_name: after_rec.name.clone(),
                        component_diffs,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut report = SceneSnapshotDiffReport {
        before_tick,
        after_tick,
        before_entity_count: before.len(),
        after_entity_count: after.len(),
        added_entity_count: added_entities.len(),
        removed_entity_count: removed_entities.len(),
        reparented_entity_count: reparented_entities.len(),
        metadata_changed_entity_count: metadata_changes.len(),
        modified_entity_count: entity_component_diffs.len(),
        added_component_count,
        removed_component_count,
        modified_component_count,
        added_field_count,
        removed_field_count,
        modified_field_count,
        added_entities,
        removed_entities,
        reparented_entities,
        metadata_changes,
        entity_component_diffs,
        content_digest_hex: String::new(),
    };
    report.content_digest_hex = compute_diff_report_digest(&report);
    report
}

fn collect_hierarchy_paths(index: &SceneHierarchyIndex) -> BTreeMap<u64, String> {
    let mut paths = BTreeMap::new();
    for row in index.build_all_expanded_rows() {
        paths.insert(row.entity_bits, row.hierarchy_path);
    }
    paths
}

fn flatten_node_respecting_expansion(
    node: &SceneHierarchyNode,
    expanded_entities: &BTreeSet<u64>,
    expand_all: bool,
    out: &mut Vec<HierarchyFlatRow>,
) {
    let has_children = !node.children.is_empty();
    let expanded = has_children && (expand_all || expanded_entities.contains(&node.entity_bits));
    out.push(HierarchyFlatRow {
        entity_bits: node.entity_bits,
        name: node.name.clone(),
        parent_bits: node.parent_bits,
        detached_reason: node.detached_reason,
        depth: node.depth,
        hierarchy_path: node.hierarchy_path.clone(),
        has_children,
        expanded,
        direct_child_count: node.direct_child_count,
        descendant_count: node.descendant_count,
        subtree_entity_count: node.subtree_entity_count,
        active: node.active,
        hidden: node.hidden,
        effective_active: node.effective_active,
        effective_hidden: node.effective_hidden,
        tags: node.tags.clone(),
        component_types: node.component_types.clone(),
    });
    if expanded {
        for child in &node.children {
            flatten_node_respecting_expansion(child, expanded_entities, expand_all, out);
        }
    }
}

fn sort_flat_rows(rows: &mut [HierarchyFlatRow], sort_keys: &[SceneSortSpec]) {
    if sort_keys.is_empty() {
        return;
    }
    rows.sort_by(|a, b| {
        for spec in sort_keys {
            let ord = match spec.key {
                SceneEntitySortKey::HierarchyPath => a
                    .hierarchy_path
                    .to_ascii_lowercase()
                    .cmp(&b.hierarchy_path.to_ascii_lowercase())
                    .then_with(|| a.hierarchy_path.cmp(&b.hierarchy_path)),
                SceneEntitySortKey::EntityBits => a.entity_bits.cmp(&b.entity_bits),
                SceneEntitySortKey::Name => a
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
                    .then_with(|| a.name.cmp(&b.name)),
                SceneEntitySortKey::Depth => a.depth.cmp(&b.depth),
                SceneEntitySortKey::SubtreeSize => {
                    a.subtree_entity_count.cmp(&b.subtree_entity_count)
                }
                SceneEntitySortKey::ComponentCount => {
                    a.component_types.len().cmp(&b.component_types.len())
                }
            };
            let directed = match spec.direction {
                SceneSortDirection::Ascending => ord,
                SceneSortDirection::Descending => ord.reverse(),
            };
            if directed != Ordering::Equal {
                return directed;
            }
        }
        a.entity_bits.cmp(&b.entity_bits)
    });
}

fn path_matches_prefix(path: &str, raw_prefix: &str) -> bool {
    let trimmed = raw_prefix.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return true;
    }
    let normalized = if trimmed.starts_with('/') {
        trimmed.trim_end_matches('/').to_owned()
    } else {
        format!("/{}", trimmed.trim_end_matches('/'))
    };
    if path == normalized {
        return true;
    }
    path.strip_prefix(&normalized)
        .is_some_and(|rest| rest.starts_with('/'))
}

#[must_use]
pub fn canonical_field_value_eq(a: &SerializedFieldValue, b: &SerializedFieldValue) -> bool {
    match (a, b) {
        (SerializedFieldValue::Bool(x), SerializedFieldValue::Bool(y)) => x == y,
        (SerializedFieldValue::I32(x), SerializedFieldValue::I32(y)) => x == y,
        (SerializedFieldValue::I64(x), SerializedFieldValue::I64(y)) => x == y,
        (SerializedFieldValue::U32(x), SerializedFieldValue::U32(y)) => x == y,
        (SerializedFieldValue::U64(x), SerializedFieldValue::U64(y)) => x == y,
        (SerializedFieldValue::Usize(x), SerializedFieldValue::Usize(y)) => x == y,
        (SerializedFieldValue::F32(x), SerializedFieldValue::F32(y)) => {
            canonical_f32_bits(*x) == canonical_f32_bits(*y)
        }
        (SerializedFieldValue::F64(x), SerializedFieldValue::F64(y)) => {
            canonical_f64_bits(*x) == canonical_f64_bits(*y)
        }
        (SerializedFieldValue::String(x), SerializedFieldValue::String(y)) => x == y,
        (SerializedFieldValue::Vec2(x), SerializedFieldValue::Vec2(y)) => {
            canonical_f32_bits(x[0]) == canonical_f32_bits(y[0])
                && canonical_f32_bits(x[1]) == canonical_f32_bits(y[1])
        }
        (SerializedFieldValue::Vec3(x), SerializedFieldValue::Vec3(y)) => {
            canonical_f32_bits(x[0]) == canonical_f32_bits(y[0])
                && canonical_f32_bits(x[1]) == canonical_f32_bits(y[1])
                && canonical_f32_bits(x[2]) == canonical_f32_bits(y[2])
        }
        (SerializedFieldValue::Quat(x), SerializedFieldValue::Quat(y)) => {
            canonical_f32_bits(x[0]) == canonical_f32_bits(y[0])
                && canonical_f32_bits(x[1]) == canonical_f32_bits(y[1])
                && canonical_f32_bits(x[2]) == canonical_f32_bits(y[2])
                && canonical_f32_bits(x[3]) == canonical_f32_bits(y[3])
        }
        (
            SerializedFieldValue::Enum {
                variant: vx,
                fields: fx,
            },
            SerializedFieldValue::Enum {
                variant: vy,
                fields: fy,
            },
        ) => {
            vx == vy
                && fx.len() == fy.len()
                && fx.iter().zip(fy.iter()).all(|((kx, val_x), (ky, val_y))| {
                    kx == ky && canonical_field_value_eq(val_x, val_y)
                })
        }
        _ => false,
    }
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_opt_u64(hasher: &mut blake3::Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hasher.update(&v.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_field_value(hasher: &mut blake3::Hasher, value: &SerializedFieldValue) {
    match value {
        SerializedFieldValue::Bool(v) => {
            hasher.update(&[1, u8::from(*v)]);
        }
        SerializedFieldValue::I32(v) => {
            hasher.update(&[2]);
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::I64(v) => {
            hasher.update(&[3]);
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::U32(v) => {
            hasher.update(&[4]);
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::U64(v) => {
            hasher.update(&[5]);
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::Usize(v) => {
            hasher.update(&[6]);
            hasher.update(&(*v as u64).to_le_bytes());
        }
        SerializedFieldValue::F32(v) => {
            hasher.update(&[7]);
            hasher.update(&canonical_f32_bits(*v).to_le_bytes());
        }
        SerializedFieldValue::F64(v) => {
            hasher.update(&[8]);
            hasher.update(&canonical_f64_bits(*v).to_le_bytes());
        }
        SerializedFieldValue::String(v) => {
            hasher.update(&[9]);
            hash_str(hasher, v);
        }
        SerializedFieldValue::Vec2(v) => {
            hasher.update(&[10]);
            for component in v {
                hasher.update(&canonical_f32_bits(*component).to_le_bytes());
            }
        }
        SerializedFieldValue::Vec3(v) => {
            hasher.update(&[11]);
            for component in v {
                hasher.update(&canonical_f32_bits(*component).to_le_bytes());
            }
        }
        SerializedFieldValue::Quat(v) => {
            hasher.update(&[12]);
            for component in v {
                hasher.update(&canonical_f32_bits(*component).to_le_bytes());
            }
        }
        SerializedFieldValue::Enum { variant, fields } => {
            hasher.update(&[13]);
            hash_str(hasher, variant);
            hasher.update(&(fields.len() as u64).to_le_bytes());
            for (k, val) in fields {
                hash_str(hasher, k);
                hash_field_value(hasher, val);
            }
        }
    }
}

fn compute_hierarchy_view_digest(view: &SceneHierarchyViewModel) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SCENE_HIERARCHY_DIGEST_DOMAIN.as_bytes());
    hasher.update(&[0]);
    hasher.update(&(view.total_entity_count as u64).to_le_bytes());
    hasher.update(&(view.matched_entity_count as u64).to_le_bytes());
    hasher.update(&(view.root_count as u64).to_le_bytes());
    hasher.update(&(view.max_depth as u64).to_le_bytes());

    hasher.update(&(view.matched_entities.len() as u64).to_le_bytes());
    for row in &view.matched_entities {
        hasher.update(&row.entity_bits.to_le_bytes());
        hash_str(&mut hasher, &row.name);
        hash_opt_u64(&mut hasher, row.parent_bits);
        hasher.update(&(row.depth as u64).to_le_bytes());
        hash_str(&mut hasher, &row.hierarchy_path);
        hasher.update(&(row.subtree_entity_count as u64).to_le_bytes());
        hasher.update(&[
            u8::from(row.active),
            u8::from(row.hidden),
            u8::from(row.effective_active),
            u8::from(row.effective_hidden),
        ]);
        hasher.update(&(row.tags.len() as u64).to_le_bytes());
        for tag in &row.tags {
            hash_str(&mut hasher, tag);
        }
        hasher.update(&(row.component_types.len() as u64).to_le_bytes());
        for comp in &row.component_types {
            hash_str(&mut hasher, comp);
        }
    }

    hasher.update(&(view.anomalies.len() as u64).to_le_bytes());
    for anomaly in &view.anomalies {
        match anomaly {
            SceneHierarchyAnomaly::DanglingParent {
                entity_bits,
                missing_parent_bits,
            } => {
                hasher.update(&[1]);
                hasher.update(&entity_bits.to_le_bytes());
                hasher.update(&missing_parent_bits.to_le_bytes());
            }
            SceneHierarchyAnomaly::SelfParent { entity_bits } => {
                hasher.update(&[2]);
                hasher.update(&entity_bits.to_le_bytes());
            }
            SceneHierarchyAnomaly::CyclicParent {
                anchor_entity_bits,
                cycle_member_bits,
            } => {
                hasher.update(&[3]);
                hasher.update(&anchor_entity_bits.to_le_bytes());
                hasher.update(&(cycle_member_bits.len() as u64).to_le_bytes());
                for member in cycle_member_bits {
                    hasher.update(&member.to_le_bytes());
                }
            }
        }
    }

    encode_hex_bytes(hasher.finalize().as_bytes())
}

fn compute_diff_report_digest(report: &SceneSnapshotDiffReport) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SCENE_DIFF_DIGEST_DOMAIN.as_bytes());
    hasher.update(&[0]);
    hash_opt_u64(&mut hasher, report.before_tick);
    hash_opt_u64(&mut hasher, report.after_tick);
    hasher.update(&(report.before_entity_count as u64).to_le_bytes());
    hasher.update(&(report.after_entity_count as u64).to_le_bytes());

    hasher.update(&(report.added_entities.len() as u64).to_le_bytes());
    for item in &report.added_entities {
        hasher.update(&item.entity_bits.to_le_bytes());
        hash_str(&mut hasher, &item.name);
        hash_opt_u64(&mut hasher, item.parent_bits);
        hash_str(&mut hasher, &item.hierarchy_path);
        hasher.update(&(item.component_types.len() as u64).to_le_bytes());
        for comp in &item.component_types {
            hash_str(&mut hasher, comp);
        }
    }

    hasher.update(&(report.removed_entities.len() as u64).to_le_bytes());
    for item in &report.removed_entities {
        hasher.update(&item.entity_bits.to_le_bytes());
        hash_str(&mut hasher, &item.name);
        hash_opt_u64(&mut hasher, item.parent_bits);
        hash_str(&mut hasher, &item.hierarchy_path);
        hasher.update(&(item.component_types.len() as u64).to_le_bytes());
        for comp in &item.component_types {
            hash_str(&mut hasher, comp);
        }
    }

    hasher.update(&(report.reparented_entities.len() as u64).to_le_bytes());
    for item in &report.reparented_entities {
        hasher.update(&item.entity_bits.to_le_bytes());
        hash_str(&mut hasher, &item.name);
        hash_opt_u64(&mut hasher, item.before_parent_bits);
        hash_opt_u64(&mut hasher, item.after_parent_bits);
        hash_str(&mut hasher, &item.before_path);
        hash_str(&mut hasher, &item.after_path);
    }

    hasher.update(&(report.metadata_changes.len() as u64).to_le_bytes());
    for item in &report.metadata_changes {
        hasher.update(&item.entity_bits.to_le_bytes());
        match &item.name_change {
            Some((a, b)) => {
                hasher.update(&[1]);
                hash_str(&mut hasher, a);
                hash_str(&mut hasher, b);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        match item.active_change {
            Some((a, b)) => {
                hasher.update(&[1, u8::from(a), u8::from(b)]);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        match item.hidden_change {
            Some((a, b)) => {
                hasher.update(&[1, u8::from(a), u8::from(b)]);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&(item.added_tags.len() as u64).to_le_bytes());
        for tag in &item.added_tags {
            hash_str(&mut hasher, tag);
        }
        hasher.update(&(item.removed_tags.len() as u64).to_le_bytes());
        for tag in &item.removed_tags {
            hash_str(&mut hasher, tag);
        }
    }

    hasher.update(&(report.entity_component_diffs.len() as u64).to_le_bytes());
    for entity_diff in &report.entity_component_diffs {
        hasher.update(&entity_diff.entity_bits.to_le_bytes());
        hash_str(&mut hasher, &entity_diff.entity_name);
        hasher.update(&(entity_diff.component_diffs.len() as u64).to_le_bytes());
        for comp in &entity_diff.component_diffs {
            hash_str(&mut hasher, &comp.component_name);
            hash_str(&mut hasher, comp.kind.as_str());
            hasher.update(&(comp.field_diffs.len() as u64).to_le_bytes());
            for field in &comp.field_diffs {
                hash_str(&mut hasher, &field.field_name);
                hash_str(&mut hasher, field.kind.as_str());
                match &field.before {
                    Some(val) => {
                        hasher.update(&[1]);
                        hash_field_value(&mut hasher, val);
                    }
                    None => {
                        hasher.update(&[0]);
                    }
                }
                match &field.after {
                    Some(val) => {
                        hasher.update(&[1]);
                        hash_field_value(&mut hasher, val);
                    }
                    None => {
                        hasher.update(&[0]);
                    }
                }
            }
        }
    }

    encode_hex_bytes(hasher.finalize().as_bytes())
}

fn format_opt_field_value(value: Option<&SerializedFieldValue>) -> String {
    match value {
        Some(v) => format!("{v:?}"),
        None => String::from("<none>"),
    }
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

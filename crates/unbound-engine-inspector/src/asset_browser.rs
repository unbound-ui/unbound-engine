use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{AssetIndex, AssetKind, AssetRecord, AssetUid, normalize_asset_path};

use crate::error::InspectorError;
use crate::protocol::{deserialize_json, deserialize_ron, serialize_json, serialize_ron};

pub const ASSET_BROWSER_DIGEST_DOMAIN: &str = "unbound-engine-inspector-asset-browser-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetBrowserEntry {
    pub uid: AssetUid,
    pub kind: AssetKind,
    pub path: String,
    pub display_name: String,
    pub directory: String,
    pub tags: BTreeSet<String>,
    pub import_settings: BTreeMap<String, String>,
    pub has_sidecar: bool,
    pub content_hash_hex: String,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default)]
    pub dependencies: BTreeSet<AssetUid>,
}

impl AssetBrowserEntry {
    #[must_use]
    pub fn from_record(record: &AssetRecord) -> Self {
        let (directory, display_name) = split_asset_path(&record.path);
        let tags = extract_tags_from_import_settings(&record.meta.import_settings);
        let size_bytes = record
            .meta
            .import_settings
            .get("size_bytes")
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or(0);
        Self {
            uid: record.uid,
            kind: record.kind,
            path: record.path.clone(),
            display_name,
            directory,
            tags,
            import_settings: record.meta.import_settings.clone(),
            has_sidecar: record.has_sidecar,
            content_hash_hex: encode_hex_bytes(&record.content_hash),
            size_bytes,
            dependencies: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn new(uid: AssetUid, kind: AssetKind, path: impl Into<String>) -> Self {
        let raw_path = path.into();
        let normalized = normalize_asset_path(&raw_path).unwrap_or(raw_path);
        let (directory, display_name) = split_asset_path(&normalized);
        Self {
            uid,
            kind,
            path: normalized,
            display_name,
            directory,
            tags: BTreeSet::new(),
            import_settings: BTreeMap::new(),
            has_sidecar: false,
            content_hash_hex: String::new(),
            size_bytes: 0,
            dependencies: BTreeSet::new(),
        }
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
    pub const fn with_sidecar(mut self, has_sidecar: bool) -> Self {
        self.has_sidecar = has_sidecar;
        self
    }

    #[must_use]
    pub const fn with_size_bytes(mut self, size_bytes: u64) -> Self {
        self.size_bytes = size_bytes;
        self
    }

    #[must_use]
    pub fn with_dependency(mut self, target_uid: AssetUid) -> Self {
        self.dependencies.insert(target_uid);
        self
    }

    #[must_use]
    pub fn with_dependencies<I>(mut self, targets: I) -> Self
    where
        I: IntoIterator<Item = AssetUid>,
    {
        self.dependencies.extend(targets);
        self
    }

    #[must_use]
    pub fn with_content_hash_hex(mut self, content_hash_hex: impl Into<String>) -> Self {
        self.content_hash_hex = content_hash_hex.into();
        self
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssetKindFilter {
    #[default]
    All,
    Only(AssetKind),
    AnyOf(BTreeSet<AssetKind>),
}

impl AssetKindFilter {
    #[must_use]
    pub const fn all() -> Self {
        Self::All
    }

    #[must_use]
    pub const fn only(kind: AssetKind) -> Self {
        Self::Only(kind)
    }

    #[must_use]
    pub fn any_of<I>(kinds: I) -> Self
    where
        I: IntoIterator<Item = AssetKind>,
    {
        let set: BTreeSet<AssetKind> = kinds.into_iter().collect();
        if set.is_empty() {
            Self::All
        } else {
            Self::AnyOf(set)
        }
    }

    #[must_use]
    pub fn matches(&self, kind: AssetKind) -> bool {
        match self {
            Self::All => true,
            Self::Only(expected) => *expected == kind,
            Self::AnyOf(allowed) => allowed.is_empty() || allowed.contains(&kind),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AssetSortKey {
    #[default]
    Name,
    Path,
    Kind,
    Tag,
    SizeBytes,
}

impl AssetSortKey {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Path => "path",
            Self::Kind => "kind",
            Self::Tag => "tag",
            Self::SizeBytes => "size_bytes",
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AssetSortDirection {
    #[default]
    Ascending,
    Descending,
}

impl AssetSortDirection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ascending => "asc",
            Self::Descending => "desc",
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetBrowserQuery {
    pub kind_filter: AssetKindFilter,
    pub text_substring: Option<String>,
    pub path_prefix: Option<String>,
    pub directory_prefix: Option<String>,
    pub required_tags: BTreeSet<String>,
    pub sidecar_only: bool,
    pub orphans_only: bool,
    pub broken_refs_only: bool,
    pub sort_key: AssetSortKey,
    pub sort_direction: AssetSortDirection,
}

impl AssetBrowserQuery {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_kind_filter(mut self, kind_filter: AssetKindFilter) -> Self {
        self.kind_filter = kind_filter;
        self
    }

    #[must_use]
    pub fn with_text_substring(mut self, substring: impl Into<String>) -> Self {
        let trimmed = substring.into().trim().to_owned();
        self.text_substring = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    #[must_use]
    pub fn with_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        let trimmed = prefix.into().trim().trim_start_matches('/').to_owned();
        self.path_prefix = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    #[must_use]
    pub fn with_directory_prefix(mut self, prefix: impl Into<String>) -> Self {
        let trimmed = prefix.into().trim().trim_matches('/').to_owned();
        self.directory_prefix = if trimmed.is_empty() {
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
            self.required_tags.insert(trimmed);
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
                self.required_tags.insert(trimmed);
            }
        }
        self
    }

    #[must_use]
    pub const fn with_sidecar_only(mut self, sidecar_only: bool) -> Self {
        self.sidecar_only = sidecar_only;
        self
    }

    #[must_use]
    pub const fn with_orphans_only(mut self, orphans_only: bool) -> Self {
        self.orphans_only = orphans_only;
        self
    }

    #[must_use]
    pub const fn with_broken_refs_only(mut self, broken_refs_only: bool) -> Self {
        self.broken_refs_only = broken_refs_only;
        self
    }

    #[must_use]
    pub const fn with_sort(
        mut self,
        sort_key: AssetSortKey,
        sort_direction: AssetSortDirection,
    ) -> Self {
        self.sort_key = sort_key;
        self.sort_direction = sort_direction;
        self
    }

    #[must_use]
    pub const fn with_sort_key(mut self, sort_key: AssetSortKey) -> Self {
        self.sort_key = sort_key;
        self
    }

    #[must_use]
    pub const fn with_sort_direction(mut self, sort_direction: AssetSortDirection) -> Self {
        self.sort_direction = sort_direction;
        self
    }

    #[must_use]
    pub fn matches_entry(
        &self,
        entry: &AssetBrowserEntry,
        is_orphan: bool,
        has_broken_refs: bool,
    ) -> bool {
        if !self.kind_filter.matches(entry.kind) {
            return false;
        }
        if self.sidecar_only && !entry.has_sidecar {
            return false;
        }
        if self.orphans_only && !is_orphan {
            return false;
        }
        if self.broken_refs_only && !has_broken_refs {
            return false;
        }
        if let Some(prefix) = self.path_prefix.as_deref() {
            let clean_prefix = prefix.trim().trim_start_matches('/');
            if !clean_prefix.is_empty() {
                let prefix_lower = clean_prefix.to_lowercase();
                let path_lower = entry.path.to_lowercase();
                if !path_lower.starts_with(&prefix_lower) {
                    return false;
                }
            }
        }
        if let Some(dir_prefix) = self.directory_prefix.as_deref() {
            let clean_dir = dir_prefix.trim().trim_matches('/');
            if !clean_dir.is_empty() {
                let dir_lower = clean_dir.to_lowercase();
                let entry_dir_lower = entry.directory.to_lowercase();
                let in_dir = entry_dir_lower == dir_lower
                    || entry_dir_lower
                        .strip_prefix(&dir_lower)
                        .is_some_and(|rest| rest.starts_with('/'));
                if !in_dir {
                    return false;
                }
            }
        }
        if let Some(substring) = self.text_substring.as_deref() {
            let needle = substring.trim().to_lowercase();
            if !needle.is_empty() {
                let path_hit = entry.path.to_lowercase().contains(&needle);
                let name_hit = entry.display_name.to_lowercase().contains(&needle);
                let tag_hit = entry
                    .tags
                    .iter()
                    .any(|tag| tag.to_lowercase().contains(&needle));
                if !(path_hit || name_hit || tag_hit) {
                    return false;
                }
            }
        }
        self.required_tags.iter().all(|required| {
            entry
                .tags
                .iter()
                .any(|tag| tag.eq_ignore_ascii_case(required))
        })
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetDirectoryNode {
    pub path: String,
    pub name: String,
    pub depth: usize,
    pub direct_asset_count: usize,
    pub total_asset_count: usize,
    pub total_size_bytes: u64,
    pub child_directories: BTreeMap<String, AssetDirectoryNode>,
    pub asset_uids: Vec<AssetUid>,
}

impl AssetDirectoryNode {
    #[must_use]
    pub fn find_directory(&self, virtual_path: &str) -> Option<&Self> {
        let clean = virtual_path.trim().trim_matches('/');
        if clean.is_empty() {
            return Some(self);
        }
        let mut cursor = self;
        for segment in clean.split('/').filter(|part| !part.is_empty()) {
            cursor = cursor.child_directories.get(segment)?;
        }
        Some(cursor)
    }

    fn insert_entry(&mut self, entry: &AssetBrowserEntry) {
        let mut cursor = self;
        cursor.total_asset_count = cursor.total_asset_count.saturating_add(1);
        cursor.total_size_bytes = cursor.total_size_bytes.saturating_add(entry.size_bytes);

        if !entry.directory.is_empty() {
            let mut prefix = String::new();
            for (idx, segment) in entry
                .directory
                .split('/')
                .filter(|part| !part.is_empty())
                .enumerate()
            {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(segment);
                let next_path = prefix.clone();
                let next_depth = idx + 1;
                cursor = cursor
                    .child_directories
                    .entry(segment.to_owned())
                    .or_insert_with(|| Self {
                        path: next_path,
                        name: segment.to_owned(),
                        depth: next_depth,
                        direct_asset_count: 0,
                        total_asset_count: 0,
                        total_size_bytes: 0,
                        child_directories: BTreeMap::new(),
                        asset_uids: Vec::new(),
                    });
                cursor.total_asset_count = cursor.total_asset_count.saturating_add(1);
                cursor.total_size_bytes = cursor.total_size_bytes.saturating_add(entry.size_bytes);
            }
        }

        cursor.direct_asset_count = cursor.direct_asset_count.saturating_add(1);
        cursor.asset_uids.push(entry.uid);
    }

    fn write_summary_lines(&self, out: &mut String, indent: usize) {
        let label = if self.path.is_empty() {
            "<root>"
        } else {
            self.name.as_str()
        };
        let _ = writeln!(
            out,
            "{}{}/ (direct={}, total={}, bytes={})",
            "  ".repeat(indent),
            label,
            self.direct_asset_count,
            self.total_asset_count,
            self.total_size_bytes
        );
        for child in self.child_directories.values() {
            child.write_summary_lines(out, indent + 1);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BrokenAssetReference {
    pub source_uid: AssetUid,
    pub source_path: String,
    pub missing_target_uid: AssetUid,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetDependencySummary {
    pub total_assets: usize,
    pub total_edges: usize,
    pub orphan_uids: Vec<AssetUid>,
    pub broken_references: Vec<BrokenAssetReference>,
    pub forward_dependencies: BTreeMap<AssetUid, BTreeSet<AssetUid>>,
    pub reverse_dependents: BTreeMap<AssetUid, BTreeSet<AssetUid>>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetBrowserIndex {
    by_uid: BTreeMap<AssetUid, AssetBrowserEntry>,
    by_path: BTreeMap<String, AssetUid>,
    forward_dependencies: BTreeMap<AssetUid, BTreeSet<AssetUid>>,
    reverse_dependents: BTreeMap<AssetUid, BTreeSet<AssetUid>>,
}

impl AssetBrowserIndex {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn from_entries<I>(entries: I) -> Self
    where
        I: IntoIterator<Item = AssetBrowserEntry>,
    {
        let mut index = Self::new();
        for entry in entries {
            let _ = index.upsert(entry);
        }
        index
    }

    #[must_use]
    pub fn from_asset_index(asset_index: &AssetIndex) -> Self {
        Self::from_entries(asset_index.iter().map(AssetBrowserEntry::from_record))
    }

    #[must_use]
    pub fn from_data_source(source: &dyn AssetBrowserDataSource) -> Self {
        Self::from_entries(source.list_entries())
    }

    pub fn upsert(&mut self, mut entry: AssetBrowserEntry) -> Option<AssetBrowserEntry> {
        let normalized = normalize_asset_path(&entry.path).unwrap_or_else(|_| entry.path.clone());
        let (directory, display_name) = split_asset_path(&normalized);
        entry.path = normalized.clone();
        entry.directory = directory;
        entry.display_name = display_name;

        let uid = entry.uid;
        let previous = self.remove_internal(uid);

        self.by_path.insert(normalized, uid);
        let deps = entry.dependencies.clone();
        for target in &deps {
            self.reverse_dependents
                .entry(*target)
                .or_default()
                .insert(uid);
        }
        self.forward_dependencies.insert(uid, deps);
        self.by_uid.insert(uid, entry);
        previous
    }

    pub fn remove(&mut self, uid: AssetUid) -> Option<AssetBrowserEntry> {
        self.remove_internal(uid)
    }

    pub fn add_dependency(&mut self, source_uid: AssetUid, target_uid: AssetUid) -> bool {
        let Some(entry) = self.by_uid.get_mut(&source_uid) else {
            return false;
        };
        let inserted = entry.dependencies.insert(target_uid);
        if inserted {
            self.forward_dependencies
                .entry(source_uid)
                .or_default()
                .insert(target_uid);
            self.reverse_dependents
                .entry(target_uid)
                .or_default()
                .insert(source_uid);
        }
        inserted
    }

    pub fn remove_dependency(&mut self, source_uid: AssetUid, target_uid: AssetUid) -> bool {
        let Some(entry) = self.by_uid.get_mut(&source_uid) else {
            return false;
        };
        let removed = entry.dependencies.remove(&target_uid);
        if removed {
            if let Some(forward) = self.forward_dependencies.get_mut(&source_uid) {
                forward.remove(&target_uid);
            }
            if let Some(reverse) = self.reverse_dependents.get_mut(&target_uid) {
                reverse.remove(&source_uid);
                if reverse.is_empty() {
                    self.reverse_dependents.remove(&target_uid);
                }
            }
        }
        removed
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_uid.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_uid.is_empty()
    }

    #[must_use]
    pub fn get_by_uid(&self, uid: AssetUid) -> Option<&AssetBrowserEntry> {
        self.by_uid.get(&uid)
    }

    #[must_use]
    pub fn get_by_path(&self, path: &str) -> Option<&AssetBrowserEntry> {
        let normalized = normalize_asset_path(path).ok()?;
        let uid = self.by_path.get(&normalized)?;
        self.by_uid.get(uid)
    }

    #[must_use]
    pub fn entries(&self) -> Vec<&AssetBrowserEntry> {
        let mut items: Vec<&AssetBrowserEntry> = self.by_uid.values().collect();
        items.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));
        items
    }

    #[must_use]
    pub fn forward_dependencies(&self, uid: AssetUid) -> BTreeSet<AssetUid> {
        self.forward_dependencies
            .get(&uid)
            .cloned()
            .unwrap_or_default()
    }

    #[must_use]
    pub fn transitive_dependencies(&self, uid: AssetUid) -> BTreeSet<AssetUid> {
        let mut visited = BTreeSet::new();
        let mut frontier: BTreeSet<AssetUid> = self.forward_dependencies(uid);
        while let Some(next) = frontier.pop_first() {
            if next == uid || !visited.insert(next) {
                continue;
            }
            if let Some(children) = self.forward_dependencies.get(&next) {
                for child in children {
                    if *child != uid && !visited.contains(child) {
                        frontier.insert(*child);
                    }
                }
            }
        }
        visited
    }

    #[must_use]
    pub fn reverse_dependents(&self, uid: AssetUid) -> BTreeSet<AssetUid> {
        self.reverse_dependents
            .get(&uid)
            .cloned()
            .unwrap_or_default()
    }

    #[must_use]
    pub fn transitive_dependents(&self, uid: AssetUid) -> BTreeSet<AssetUid> {
        let mut visited = BTreeSet::new();
        let mut frontier: BTreeSet<AssetUid> = self.reverse_dependents(uid);
        while let Some(next) = frontier.pop_first() {
            if next == uid || !visited.insert(next) {
                continue;
            }
            if let Some(parents) = self.reverse_dependents.get(&next) {
                for parent in parents {
                    if *parent != uid && !visited.contains(parent) {
                        frontier.insert(*parent);
                    }
                }
            }
        }
        visited
    }

    #[must_use]
    pub fn is_orphan(&self, uid: AssetUid) -> bool {
        if !self.by_uid.contains_key(&uid) {
            return false;
        }
        self.reverse_dependents
            .get(&uid)
            .is_none_or(|dependents| dependents.iter().all(|dep| *dep == uid))
    }

    #[must_use]
    pub fn orphan_assets(&self) -> Vec<AssetUid> {
        self.entries()
            .into_iter()
            .filter(|entry| self.is_orphan(entry.uid))
            .map(|entry| entry.uid)
            .collect()
    }

    #[must_use]
    pub fn orphan_assets_excluding_kinds(&self, root_kinds: &BTreeSet<AssetKind>) -> Vec<AssetUid> {
        self.entries()
            .into_iter()
            .filter(|entry| !root_kinds.contains(&entry.kind) && self.is_orphan(entry.uid))
            .map(|entry| entry.uid)
            .collect()
    }

    #[must_use]
    pub fn broken_references_for(&self, uid: AssetUid) -> Vec<AssetUid> {
        self.forward_dependencies
            .get(&uid)
            .map(|deps| {
                deps.iter()
                    .copied()
                    .filter(|target| !self.by_uid.contains_key(target))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[must_use]
    pub fn broken_references(&self) -> Vec<BrokenAssetReference> {
        let mut broken = Vec::new();
        for entry in self.entries() {
            for target_uid in self.broken_references_for(entry.uid) {
                broken.push(BrokenAssetReference {
                    source_uid: entry.uid,
                    source_path: entry.path.clone(),
                    missing_target_uid: target_uid,
                });
            }
        }
        broken.sort_by(|a, b| {
            a.source_path
                .cmp(&b.source_path)
                .then_with(|| a.source_uid.cmp(&b.source_uid))
                .then_with(|| a.missing_target_uid.cmp(&b.missing_target_uid))
        });
        broken
    }

    #[must_use]
    pub fn dependency_summary(&self) -> AssetDependencySummary {
        let total_edges: usize = self.forward_dependencies.values().map(BTreeSet::len).sum();
        let mut reverse_dependents = BTreeMap::new();
        for uid in self.by_uid.keys() {
            if let Some(dependents) = self.reverse_dependents.get(uid)
                && !dependents.is_empty()
            {
                reverse_dependents.insert(*uid, dependents.clone());
            }
        }
        AssetDependencySummary {
            total_assets: self.by_uid.len(),
            total_edges,
            orphan_uids: self.orphan_assets(),
            broken_references: self.broken_references(),
            forward_dependencies: self.forward_dependencies.clone(),
            reverse_dependents,
        }
    }

    #[must_use]
    pub fn build_directory_tree(&self) -> AssetDirectoryNode {
        let entries = self.entries();
        build_directory_tree_from_slice(&entries)
    }

    #[must_use]
    pub fn query(&self, query: &AssetBrowserQuery) -> AssetBrowserViewModel {
        let orphan_set: BTreeSet<AssetUid> = self.orphan_assets().into_iter().collect();
        let all_broken = self.broken_references();
        let broken_sources: BTreeSet<AssetUid> =
            all_broken.iter().map(|item| item.source_uid).collect();

        let mut matched: Vec<AssetBrowserEntry> = self
            .by_uid
            .values()
            .filter(|entry| {
                query.matches_entry(
                    entry,
                    orphan_set.contains(&entry.uid),
                    broken_sources.contains(&entry.uid),
                )
            })
            .cloned()
            .collect();

        sort_entries_with_query(&mut matched, query.sort_key, query.sort_direction);

        let matched_uids: BTreeSet<AssetUid> = matched.iter().map(|entry| entry.uid).collect();
        let matched_refs: Vec<&AssetBrowserEntry> = matched.iter().collect();
        let directory_tree = build_directory_tree_from_slice(&matched_refs);

        let mut kind_counts: BTreeMap<AssetKind, usize> = BTreeMap::new();
        let mut matched_total_size_bytes: u64 = 0;
        for entry in &matched {
            *kind_counts.entry(entry.kind).or_insert(0) += 1;
            matched_total_size_bytes = matched_total_size_bytes.saturating_add(entry.size_bytes);
        }

        let orphan_uids: Vec<AssetUid> = matched
            .iter()
            .filter(|entry| orphan_set.contains(&entry.uid))
            .map(|entry| entry.uid)
            .collect();

        let broken_references: Vec<BrokenAssetReference> = all_broken
            .into_iter()
            .filter(|item| matched_uids.contains(&item.source_uid))
            .collect();

        let mut view = AssetBrowserViewModel {
            query: query.clone(),
            total_asset_count: self.by_uid.len(),
            matched_asset_count: matched.len(),
            matched_total_size_bytes,
            kind_counts,
            directory_tree,
            entries: matched,
            orphan_uids,
            broken_references,
            content_digest_hex: String::new(),
        };
        view.content_digest_hex = compute_view_model_digest(&view);
        view
    }

    fn remove_internal(&mut self, uid: AssetUid) -> Option<AssetBrowserEntry> {
        let removed = self.by_uid.remove(&uid)?;
        if self.by_path.get(&removed.path) == Some(&uid) {
            self.by_path.remove(&removed.path);
        }
        if let Some(old_deps) = self.forward_dependencies.remove(&uid) {
            for target in old_deps {
                if let Some(reverse) = self.reverse_dependents.get_mut(&target) {
                    reverse.remove(&uid);
                    if reverse.is_empty() {
                        self.reverse_dependents.remove(&target);
                    }
                }
            }
        }
        Some(removed)
    }
}

impl AssetBrowserDataSource for AssetBrowserIndex {
    fn list_entries(&self) -> Vec<AssetBrowserEntry> {
        let mut entries: Vec<AssetBrowserEntry> = self.by_uid.values().cloned().collect();
        sort_entries_deterministically(&mut entries);
        entries
    }

    fn get_by_uid(&self, uid: AssetUid) -> Option<AssetBrowserEntry> {
        self.by_uid.get(&uid).cloned()
    }

    fn get_by_path(&self, path: &str) -> Option<AssetBrowserEntry> {
        Self::get_by_path(self, path).cloned()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetBrowserViewModel {
    pub query: AssetBrowserQuery,
    pub total_asset_count: usize,
    pub matched_asset_count: usize,
    pub matched_total_size_bytes: u64,
    pub kind_counts: BTreeMap<AssetKind, usize>,
    pub directory_tree: AssetDirectoryNode,
    pub entries: Vec<AssetBrowserEntry>,
    pub orphan_uids: Vec<AssetUid>,
    pub broken_references: Vec<BrokenAssetReference>,
    pub content_digest_hex: String,
}

impl AssetBrowserViewModel {
    #[must_use]
    pub fn to_summary_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "AssetBrowserViewModel matched={}/{} total_bytes={} sort={}:{} orphans={} broken_refs={} digest={}",
            self.matched_asset_count,
            self.total_asset_count,
            self.matched_total_size_bytes,
            self.query.sort_key.as_str(),
            self.query.sort_direction.as_str(),
            self.orphan_uids.len(),
            self.broken_references.len(),
            self.content_digest_hex
        );

        let _ = writeln!(out, "Kinds:");
        if self.kind_counts.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            for (kind, count) in &self.kind_counts {
                let _ = writeln!(out, "  {}: {}", asset_kind_label(*kind), count);
            }
        }

        let _ = writeln!(out, "Tree:");
        self.directory_tree.write_summary_lines(&mut out, 1);

        let _ = writeln!(out, "Entries:");
        if self.entries.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            for entry in &self.entries {
                let tags = if entry.tags.is_empty() {
                    String::from("-")
                } else {
                    entry.tags.iter().cloned().collect::<Vec<_>>().join(",")
                };
                let _ = writeln!(
                    out,
                    "  [{}] {} ({} bytes, deps={}, tags={})",
                    asset_kind_label(entry.kind),
                    entry.path,
                    entry.size_bytes,
                    entry.dependencies.len(),
                    tags
                );
            }
        }

        let _ = writeln!(out, "Orphans:");
        if self.orphan_uids.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            let path_by_uid: BTreeMap<AssetUid, &str> = self
                .entries
                .iter()
                .map(|entry| (entry.uid, entry.path.as_str()))
                .collect();
            for uid in &self.orphan_uids {
                let path = path_by_uid.get(uid).copied().unwrap_or("<unknown>");
                let _ = writeln!(out, "  {} ({})", path, uid.to_hex());
            }
        }

        let _ = writeln!(out, "BrokenReferences:");
        if self.broken_references.is_empty() {
            let _ = writeln!(out, "  (none)");
        } else {
            for broken in &self.broken_references {
                let _ = writeln!(
                    out,
                    "  {} ({}) -> missing {}",
                    broken.source_path,
                    broken.source_uid.to_hex(),
                    broken.missing_target_uid.to_hex()
                );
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

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetBrowserFilter {
    pub kinds: BTreeSet<AssetKind>,
    pub path_query: String,
    pub required_tags: BTreeSet<String>,
    pub directory_prefix: Option<String>,
    pub sidecar_only: bool,
}

impl AssetBrowserFilter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_kind(mut self, kind: AssetKind) -> Self {
        self.kinds.insert(kind);
        self
    }

    #[must_use]
    pub fn with_kinds<I>(mut self, kinds: I) -> Self
    where
        I: IntoIterator<Item = AssetKind>,
    {
        self.kinds.extend(kinds);
        self
    }

    #[must_use]
    pub fn with_path_query(mut self, query: impl Into<String>) -> Self {
        self.path_query = query.into();
        self
    }

    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        let trimmed = tag.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.required_tags.insert(trimmed);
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
                self.required_tags.insert(trimmed);
            }
        }
        self
    }

    #[must_use]
    pub fn with_directory_prefix(mut self, prefix: impl Into<String>) -> Self {
        let trimmed = prefix.into().trim().trim_matches('/').to_owned();
        self.directory_prefix = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    #[must_use]
    pub const fn with_sidecar_only(mut self, sidecar_only: bool) -> Self {
        self.sidecar_only = sidecar_only;
        self
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.kinds.is_empty()
            && self.path_query.trim().is_empty()
            && self.required_tags.is_empty()
            && self
                .directory_prefix
                .as_deref()
                .is_none_or(|p| p.trim().is_empty())
            && !self.sidecar_only
    }

    #[must_use]
    pub fn matches(&self, entry: &AssetBrowserEntry) -> bool {
        if !self.kinds.is_empty() && !self.kinds.contains(&entry.kind) {
            return false;
        }
        if self.sidecar_only && !entry.has_sidecar {
            return false;
        }
        let query = self.path_query.trim();
        if !query.is_empty() {
            let needle = query.to_lowercase();
            let path_lower = entry.path.to_lowercase();
            if !path_lower.contains(&needle) {
                return false;
            }
        }
        if let Some(prefix) = self.directory_prefix.as_deref() {
            let clean_prefix = prefix.trim().trim_matches('/');
            if !clean_prefix.is_empty() {
                let in_dir = entry.directory == clean_prefix
                    || entry
                        .directory
                        .strip_prefix(clean_prefix)
                        .is_some_and(|rest| rest.starts_with('/'));
                if !in_dir {
                    return false;
                }
            }
        }
        self.required_tags
            .iter()
            .all(|required| entry.tags.contains(required))
    }
}

pub trait AssetBrowserDataSource {
    fn list_entries(&self) -> Vec<AssetBrowserEntry>;

    fn get_by_uid(&self, uid: AssetUid) -> Option<AssetBrowserEntry>;

    fn get_by_path(&self, path: &str) -> Option<AssetBrowserEntry>;
}

impl AssetBrowserDataSource for AssetIndex {
    fn list_entries(&self) -> Vec<AssetBrowserEntry> {
        let mut entries: Vec<AssetBrowserEntry> =
            self.iter().map(AssetBrowserEntry::from_record).collect();
        sort_entries_deterministically(&mut entries);
        entries
    }

    fn get_by_uid(&self, uid: AssetUid) -> Option<AssetBrowserEntry> {
        AssetIndex::get_by_uid(self, uid).map(AssetBrowserEntry::from_record)
    }

    fn get_by_path(&self, path: &str) -> Option<AssetBrowserEntry> {
        AssetIndex::get_by_path(self, path).map(AssetBrowserEntry::from_record)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct InMemoryAssetBrowserDataSource {
    by_uid: BTreeMap<AssetUid, AssetBrowserEntry>,
    by_path: BTreeMap<String, AssetUid>,
}

impl InMemoryAssetBrowserDataSource {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, entry: AssetBrowserEntry) -> Option<AssetBrowserEntry> {
        let path_key = normalize_asset_path(&entry.path).unwrap_or_else(|_| entry.path.clone());
        let uid = entry.uid;
        self.by_path.insert(path_key, uid);
        self.by_uid.insert(uid, entry)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_uid.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_uid.is_empty()
    }
}

impl AssetBrowserDataSource for InMemoryAssetBrowserDataSource {
    fn list_entries(&self) -> Vec<AssetBrowserEntry> {
        let mut entries: Vec<AssetBrowserEntry> = self.by_uid.values().cloned().collect();
        sort_entries_deterministically(&mut entries);
        entries
    }

    fn get_by_uid(&self, uid: AssetUid) -> Option<AssetBrowserEntry> {
        self.by_uid.get(&uid).cloned()
    }

    fn get_by_path(&self, path: &str) -> Option<AssetBrowserEntry> {
        let normalized = normalize_asset_path(path).ok()?;
        let uid = self.by_path.get(&normalized)?;
        self.by_uid.get(uid).cloned()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AssetBrowserPanel {
    filter: AssetBrowserFilter,
    entries: Vec<AssetBrowserEntry>,
    visible_entries: Vec<AssetBrowserEntry>,
    selected_uid: Option<AssetUid>,
    expanded_directories: BTreeSet<String>,
    kind_counts: BTreeMap<AssetKind, usize>,
}

impl AssetBrowserPanel {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_filter(filter: AssetBrowserFilter) -> Self {
        Self {
            filter,
            ..Self::default()
        }
    }

    pub fn refresh(&mut self, source: &dyn AssetBrowserDataSource) {
        let mut entries = source.list_entries();
        sort_entries_deterministically(&mut entries);
        let mut kind_counts = BTreeMap::new();
        for entry in &entries {
            *kind_counts.entry(entry.kind).or_insert(0) += 1;
        }
        self.entries = entries;
        self.kind_counts = kind_counts;
        self.rebuild_visible_entries();
        if let Some(selected) = self.selected_uid
            && !self.entries.iter().any(|entry| entry.uid == selected)
        {
            self.selected_uid = None;
        }
    }

    #[must_use]
    pub const fn filter(&self) -> &AssetBrowserFilter {
        &self.filter
    }

    pub fn set_filter(&mut self, filter: AssetBrowserFilter) {
        self.filter = filter;
        self.rebuild_visible_entries();
    }

    pub fn clear_filter(&mut self) {
        self.filter = AssetBrowserFilter::default();
        self.rebuild_visible_entries();
    }

    pub fn set_kind_filter(&mut self, kinds: BTreeSet<AssetKind>) {
        self.filter.kinds = kinds;
        self.rebuild_visible_entries();
    }

    pub fn set_path_query(&mut self, query: impl Into<String>) {
        self.filter.path_query = query.into();
        self.rebuild_visible_entries();
    }

    pub fn set_required_tags(&mut self, tags: BTreeSet<String>) {
        self.filter.required_tags = tags;
        self.rebuild_visible_entries();
    }

    pub fn set_directory_prefix(&mut self, prefix: Option<String>) {
        self.filter.directory_prefix = prefix
            .map(|p| p.trim().trim_matches('/').to_owned())
            .filter(|p| !p.is_empty());
        self.rebuild_visible_entries();
    }

    #[must_use]
    pub fn visible_entries(&self) -> &[AssetBrowserEntry] {
        &self.visible_entries
    }

    #[must_use]
    pub fn all_entries(&self) -> &[AssetBrowserEntry] {
        &self.entries
    }

    #[must_use]
    pub fn total_asset_count(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn visible_count(&self) -> usize {
        self.visible_entries.len()
    }

    #[must_use]
    pub const fn kind_counts(&self) -> &BTreeMap<AssetKind, usize> {
        &self.kind_counts
    }

    #[must_use]
    pub fn visible_directories(&self) -> BTreeSet<String> {
        self.visible_entries
            .iter()
            .filter(|entry| !entry.directory.is_empty())
            .map(|entry| entry.directory.clone())
            .collect()
    }

    pub fn select_uid(&mut self, uid: Option<AssetUid>) -> bool {
        match uid {
            None => {
                self.selected_uid = None;
                true
            }
            Some(target) => {
                if self.entries.iter().any(|entry| entry.uid == target) {
                    self.selected_uid = Some(target);
                    true
                } else {
                    false
                }
            }
        }
    }

    #[must_use]
    pub const fn selected_uid(&self) -> Option<AssetUid> {
        self.selected_uid
    }

    #[must_use]
    pub fn selected_entry(&self) -> Option<&AssetBrowserEntry> {
        let uid = self.selected_uid?;
        self.entries.iter().find(|entry| entry.uid == uid)
    }

    pub fn set_directory_expanded(&mut self, directory: impl Into<String>, expanded: bool) {
        let clean = directory.into().trim().trim_matches('/').to_owned();
        if clean.is_empty() {
            return;
        }
        if expanded {
            self.expanded_directories.insert(clean);
        } else {
            self.expanded_directories.remove(&clean);
        }
    }

    #[must_use]
    pub fn is_directory_expanded(&self, directory: &str) -> bool {
        let clean = directory.trim().trim_matches('/');
        self.expanded_directories.contains(clean)
    }

    #[must_use]
    pub const fn expanded_directories(&self) -> &BTreeSet<String> {
        &self.expanded_directories
    }

    pub fn reset(&mut self) {
        self.filter = AssetBrowserFilter::default();
        self.entries.clear();
        self.visible_entries.clear();
        self.selected_uid = None;
        self.expanded_directories.clear();
        self.kind_counts.clear();
    }

    fn rebuild_visible_entries(&mut self) {
        self.visible_entries = self
            .entries
            .iter()
            .filter(|entry| self.filter.matches(entry))
            .cloned()
            .collect();
        sort_entries_deterministically(&mut self.visible_entries);
    }
}

fn build_directory_tree_from_slice(entries: &[&AssetBrowserEntry]) -> AssetDirectoryNode {
    let mut root = AssetDirectoryNode::default();
    for entry in entries {
        root.insert_entry(entry);
    }
    root
}

fn sort_entries_deterministically(entries: &mut [AssetBrowserEntry]) {
    entries.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));
}

fn sort_entries_with_query(
    entries: &mut [AssetBrowserEntry],
    sort_key: AssetSortKey,
    sort_direction: AssetSortDirection,
) {
    entries.sort_by(|a, b| compare_entries_with_query(a, b, sort_key, sort_direction));
}

fn compare_entries_with_query(
    a: &AssetBrowserEntry,
    b: &AssetBrowserEntry,
    sort_key: AssetSortKey,
    sort_direction: AssetSortDirection,
) -> Ordering {
    let primary = match sort_key {
        AssetSortKey::Name => a
            .display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
            .then_with(|| a.display_name.cmp(&b.display_name)),
        AssetSortKey::Path => a
            .path
            .to_lowercase()
            .cmp(&b.path.to_lowercase())
            .then_with(|| a.path.cmp(&b.path)),
        AssetSortKey::Kind => asset_kind_label(a.kind).cmp(asset_kind_label(b.kind)),
        AssetSortKey::Tag => a.tags.cmp(&b.tags),
        AssetSortKey::SizeBytes => a.size_bytes.cmp(&b.size_bytes),
    };
    let ordered = match sort_direction {
        AssetSortDirection::Ascending => primary,
        AssetSortDirection::Descending => primary.reverse(),
    };
    ordered
        .then_with(|| a.path.cmp(&b.path))
        .then_with(|| a.uid.cmp(&b.uid))
}

const fn asset_kind_label(kind: AssetKind) -> &'static str {
    match kind {
        AssetKind::Audio => "audio",
        AssetKind::Binary => "binary",
        AssetKind::Gltf => "gltf",
        AssetKind::Prefab => "prefab",
        AssetKind::RonData => "ron_data",
        AssetKind::Scene => "scene",
        AssetKind::Texture => "texture",
    }
}

fn compute_view_model_digest(view: &AssetBrowserViewModel) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ASSET_BROWSER_DIGEST_DOMAIN.as_bytes());
    hasher.update(&[0]);
    hasher.update(&(view.total_asset_count as u64).to_le_bytes());
    hasher.update(&(view.matched_asset_count as u64).to_le_bytes());
    hasher.update(&view.matched_total_size_bytes.to_le_bytes());
    hasher.update(view.query.sort_key.as_str().as_bytes());
    hasher.update(&[0]);
    hasher.update(view.query.sort_direction.as_str().as_bytes());
    hasher.update(&[0]);
    for entry in &view.entries {
        hasher.update(&entry.uid.as_u128().to_le_bytes());
        hasher.update(asset_kind_label(entry.kind).as_bytes());
        hasher.update(&[0]);
        hasher.update(entry.path.as_bytes());
        hasher.update(&[0]);
        hasher.update(&entry.size_bytes.to_le_bytes());
        hasher.update(&(entry.tags.len() as u64).to_le_bytes());
        for tag in &entry.tags {
            hasher.update(tag.as_bytes());
            hasher.update(&[0]);
        }
        hasher.update(&(entry.dependencies.len() as u64).to_le_bytes());
        for dep in &entry.dependencies {
            hasher.update(&dep.as_u128().to_le_bytes());
        }
    }
    hasher.update(&(view.orphan_uids.len() as u64).to_le_bytes());
    for uid in &view.orphan_uids {
        hasher.update(&uid.as_u128().to_le_bytes());
    }
    hasher.update(&(view.broken_references.len() as u64).to_le_bytes());
    for broken in &view.broken_references {
        hasher.update(&broken.source_uid.as_u128().to_le_bytes());
        hasher.update(&broken.missing_target_uid.as_u128().to_le_bytes());
    }
    let hash = hasher.finalize();
    encode_hex_bytes(hash.as_bytes())
}

fn split_asset_path(path: &str) -> (String, String) {
    match path.rsplit_once('/') {
        Some((dir, name)) => (dir.to_owned(), name.to_owned()),
        None => (String::new(), path.to_owned()),
    }
}

fn extract_tags_from_import_settings(settings: &BTreeMap<String, String>) -> BTreeSet<String> {
    let mut tags = BTreeSet::new();
    if let Some(raw_tags) = settings.get("tags") {
        for piece in raw_tags.split(',') {
            let trimmed = piece.trim();
            if !trimmed.is_empty() {
                tags.insert(trimmed.to_owned());
            }
        }
    }
    for (key, value) in settings {
        if let Some(tag_name) = key.strip_prefix("tag:") {
            let trimmed = tag_name.trim();
            let enabled = !value.eq_ignore_ascii_case("false") && value.trim() != "0";
            if !trimmed.is_empty() && enabled {
                tags.insert(trimmed.to_owned());
            }
        }
    }
    tags
}

fn encode_hex_bytes(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

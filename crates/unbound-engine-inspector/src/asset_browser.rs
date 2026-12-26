use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{AssetIndex, AssetKind, AssetRecord, AssetUid, normalize_asset_path};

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
}

impl AssetBrowserEntry {
    #[must_use]
    pub fn from_record(record: &AssetRecord) -> Self {
        let (directory, display_name) = split_asset_path(&record.path);
        let tags = extract_tags_from_import_settings(&record.meta.import_settings);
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

fn sort_entries_deterministically(entries: &mut [AssetBrowserEntry]) {
    entries.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));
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
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

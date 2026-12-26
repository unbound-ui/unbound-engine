use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::vfs::{AssetSource, ShipVfsSource};

pub const MOUNT_PRIORITY_BASE: i32 = 0;

pub const MOUNT_PRIORITY_DLC: i32 = 50;

pub const MOUNT_PRIORITY_MOD: i32 = 100;

pub const MOUNT_PRIORITY_PATCH: i32 = 200;

const MAX_VIRTUAL_PATH_BYTES: usize = 4096;

const MAX_MOUNT_ID_BYTES: usize = 256;

fn validate_mount_id(mount_id: &str) -> Result<(), AssetError> {
    if mount_id.is_empty() || mount_id.trim().is_empty() {
        return Err(AssetError::InvalidPath {
            path: mount_id.to_owned(),
            message: String::from("mount id must not be empty or whitespace-only"),
        });
    }
    if mount_id.len() > MAX_MOUNT_ID_BYTES {
        return Err(AssetError::InvalidPath {
            path: mount_id.to_owned(),
            message: format!("mount id exceeds maximum length of {MAX_MOUNT_ID_BYTES} bytes"),
        });
    }
    if mount_id.contains('\0') {
        return Err(AssetError::InvalidPath {
            path: mount_id.to_owned(),
            message: String::from("mount id must not contain NUL bytes"),
        });
    }
    if mount_id.chars().any(char::is_control) {
        return Err(AssetError::InvalidPath {
            path: mount_id.to_owned(),
            message: String::from("mount id must not contain control characters"),
        });
    }
    Ok(())
}

fn validate_raw_virtual_path(raw: &str) -> Result<(), AssetError> {
    if raw.len() > MAX_VIRTUAL_PATH_BYTES {
        return Err(AssetError::InvalidPath {
            path: raw.chars().take(128).collect(),
            message: format!(
                "virtual path exceeds maximum length of {MAX_VIRTUAL_PATH_BYTES} bytes"
            ),
        });
    }
    if raw.contains('\0') {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("virtual path must not contain NUL bytes"),
        });
    }
    if raw.chars().any(char::is_control) {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("virtual path must not contain control characters"),
        });
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("absolute or UNC virtual paths are not allowed"),
        });
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("Windows drive-prefixed paths are not allowed"),
        });
    }
    Ok(())
}

fn validate_segment(raw: &str, segment: &str) -> Result<(), AssetError> {
    if segment == ".." {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("parent directory traversal `..` is not allowed"),
        });
    }
    if segment.trim().is_empty() || segment != segment.trim() {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from(
                "path segments must not be whitespace-only or have leading/trailing whitespace",
            ),
        });
    }
    if segment
        .chars()
        .any(|c| matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from(
                "path segment contains forbidden characters (`:`, `*`, `?`, `\"`, `<`, `>`, `|`)",
            ),
        });
    }
    if segment.ends_with('.') && segment != "." {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("path segment must not end with a trailing dot"),
        });
    }
    Ok(())
}

pub(crate) fn normalize_virtual_path_cow(raw: &str) -> Result<Cow<'_, str>, AssetError> {
    validate_raw_virtual_path(raw)?;
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("virtual file path must not be empty"),
        });
    }
    if raw.ends_with('/') || raw.ends_with('\\') {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("virtual file path must not end with a directory separator"),
        });
    }

    if !raw.contains('\\') {
        let mut needs_alloc = false;
        let mut has_segment = false;
        for segment in raw.split('/') {
            if segment.is_empty() || segment == "." {
                needs_alloc = true;
                continue;
            }
            validate_segment(raw, segment)?;
            has_segment = true;
        }
        if !has_segment {
            return Err(AssetError::InvalidPath {
                path: raw.to_owned(),
                message: String::from("virtual file path resolves to empty path"),
            });
        }
        if !needs_alloc {
            return Ok(Cow::Borrowed(raw));
        }
    }

    let mut normalized = String::with_capacity(raw.len());
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        validate_segment(raw, segment)?;
        if !normalized.is_empty() {
            normalized.push('/');
        }
        normalized.push_str(segment);
    }

    if normalized.is_empty() {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("virtual file path resolves to empty path"),
        });
    }

    Ok(Cow::Owned(normalized))
}

pub fn normalize_virtual_path(raw: &str) -> Result<String, AssetError> {
    normalize_virtual_path_cow(raw).map(Cow::into_owned)
}

pub(crate) fn normalize_virtual_dir_path_cow(raw: &str) -> Result<Cow<'_, str>, AssetError> {
    if raw.is_empty() {
        return Ok(Cow::Borrowed(""));
    }
    validate_raw_virtual_path(raw)?;
    if raw.trim().is_empty() {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("virtual directory path must not be whitespace-only"),
        });
    }

    if !raw.contains('\\') {
        let mut needs_alloc = false;
        for segment in raw.split('/') {
            if segment.is_empty() || segment == "." {
                needs_alloc = true;
                continue;
            }
            validate_segment(raw, segment)?;
        }
        if !needs_alloc {
            return Ok(Cow::Borrowed(raw));
        }
    }

    let mut normalized = String::with_capacity(raw.len());
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        validate_segment(raw, segment)?;
        if !normalized.is_empty() {
            normalized.push('/');
        }
        normalized.push_str(segment);
    }

    Ok(Cow::Owned(normalized))
}

pub fn normalize_virtual_dir_path(raw: &str) -> Result<String, AssetError> {
    normalize_virtual_dir_path_cow(raw).map(Cow::into_owned)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MountLayerTier {
    Base,
    Dlc(i32),
    Mod(i32),
    Patch(i32),
}

impl MountLayerTier {
    #[must_use]
    pub const fn effective_priority(self) -> i32 {
        match self {
            Self::Base => MOUNT_PRIORITY_BASE,
            Self::Dlc(priority) => MOUNT_PRIORITY_DLC.saturating_add(priority),
            Self::Mod(priority) => MOUNT_PRIORITY_MOD.saturating_add(priority),
            Self::Patch(priority) => MOUNT_PRIORITY_PATCH.saturating_add(priority),
        }
    }

    #[must_use]
    pub const fn from_raw_priority(priority: i32) -> Self {
        if priority >= MOUNT_PRIORITY_PATCH {
            Self::Patch(priority.saturating_sub(MOUNT_PRIORITY_PATCH))
        } else if priority >= MOUNT_PRIORITY_MOD {
            Self::Mod(priority.saturating_sub(MOUNT_PRIORITY_MOD))
        } else if priority >= MOUNT_PRIORITY_DLC {
            Self::Dlc(priority.saturating_sub(MOUNT_PRIORITY_DLC))
        } else {
            Self::Base
        }
    }

    #[must_use]
    pub const fn is_mod(self) -> bool {
        matches!(self, Self::Mod(_))
    }

    const fn sort_rank(self, raw_priority: i32) -> LayerSortRank {
        match self {
            Self::Base => (0, raw_priority),
            Self::Dlc(priority) => (1, priority),
            Self::Mod(priority) => (2, priority),
            Self::Patch(priority) => (3, priority),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MountDescriptor {
    pub mount_id: String,
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MountLayerOrigin {
    pub mount_id: String,
    pub tier: MountLayerTier,
    pub priority: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AssetConflictKind {
    DlcOverridesBase,
    DlcOverridesDlc,
    ModOverridesBase,
    ModOverridesDlc,
    ModOverridesMod,
    SamePriorityModConflict,
    PatchOverridesLayer,
    SamePriorityLayerConflict,
    LayerOverride,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetConflictRecord {
    pub path: String,
    pub kind: AssetConflictKind,
    pub winner: MountLayerOrigin,
    pub shadowed: Vec<MountLayerOrigin>,
    pub same_priority_contenders: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountConflictReport {
    pub conflicts: Vec<AssetConflictRecord>,
    pub same_priority_conflict_count: usize,
    pub mod_override_count: usize,
    pub mod_vs_mod_conflict_count: usize,
}

impl MountConflictReport {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.conflicts.is_empty()
    }

    #[must_use]
    pub const fn has_same_priority_conflicts(&self) -> bool {
        self.same_priority_conflict_count > 0
    }

    #[must_use]
    pub fn conflicts_for_path(&self, raw_path: &str) -> Option<&AssetConflictRecord> {
        let clean = normalize_virtual_path_cow(raw_path).ok()?;
        self.conflicts
            .iter()
            .find(|entry| entry.path == clean.as_ref())
    }

    #[must_use]
    pub fn conflicts_involving_mount(&self, mount_id: &str) -> Vec<&AssetConflictRecord> {
        self.conflicts
            .iter()
            .filter(|entry| {
                entry.winner.mount_id == mount_id
                    || entry
                        .shadowed
                        .iter()
                        .any(|layer| layer.mount_id == mount_id)
            })
            .collect()
    }

    #[must_use]
    pub fn mod_conflicts(&self) -> Vec<&AssetConflictRecord> {
        self.conflicts
            .iter()
            .filter(|entry| {
                entry.winner.tier.is_mod() || entry.shadowed.iter().any(|layer| layer.tier.is_mod())
            })
            .collect()
    }

    pub fn to_deterministic_ron(&self) -> Result<String, AssetError> {
        ron::ser::to_string_pretty(self, ron::ser::PrettyConfig::default()).map_err(|err| {
            AssetError::Serialize {
                message: err.to_string(),
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VirtualFileEntry {
    pub path: String,
    pub mount_id: String,
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedVirtualFile {
    pub path: String,
    pub mount_id: String,
    pub priority: i32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VirtualDirEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub winning_mount_id: String,
    pub winning_priority: i32,
}

pub trait VirtualMountBackend: Send + Sync {
    fn contains_file(&self, normalized_path: &str) -> bool;

    fn read_file(&self, normalized_path: &str) -> Result<Option<Vec<u8>>, AssetError>;

    fn list_files(&self) -> Vec<String>;
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MemoryMount {
    files: BTreeMap<String, Vec<u8>>,
}

impl MemoryMount {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &mut self,
        raw_path: &str,
        bytes: impl Into<Vec<u8>>,
    ) -> Result<String, AssetError> {
        let clean = normalize_virtual_path(raw_path)?;
        self.files.insert(clean.clone(), bytes.into());
        Ok(clean)
    }

    pub fn remove(&mut self, raw_path: &str) -> Result<Option<Vec<u8>>, AssetError> {
        let clean = normalize_virtual_path(raw_path)?;
        Ok(self.files.remove(&clean))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

impl VirtualMountBackend for MemoryMount {
    fn contains_file(&self, normalized_path: &str) -> bool {
        self.files.contains_key(normalized_path)
    }

    fn read_file(&self, normalized_path: &str) -> Result<Option<Vec<u8>>, AssetError> {
        Ok(self.files.get(normalized_path).cloned())
    }

    fn list_files(&self) -> Vec<String> {
        self.files.keys().cloned().collect()
    }
}

#[derive(Debug, Clone)]
pub struct DirectoryMount {
    root: PathBuf,
    files: BTreeSet<String>,
}

impl DirectoryMount {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, AssetError> {
        let root_buf = root.as_ref().to_path_buf();
        if !root_buf.is_dir() {
            return Err(AssetError::NotFound {
                reference: root_buf.display().to_string(),
            });
        }
        let mut files = BTreeSet::new();
        scan_dir_recursive(&root_buf, &root_buf, &mut files)?;
        Ok(Self {
            root: root_buf,
            files,
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

fn scan_dir_recursive(
    root: &Path,
    current: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), AssetError> {
    let mut entries = Vec::new();
    for entry in
        fs::read_dir(current).map_err(|err| AssetError::io(current.display().to_string(), &err))?
    {
        let entry = entry.map_err(|err| AssetError::io(current.display().to_string(), &err))?;
        entries.push(entry.path());
    }
    entries.sort_unstable();

    for path in entries {
        if path.is_dir() {
            scan_dir_recursive(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|err| AssetError::InvalidPath {
                    path: path.display().to_string(),
                    message: err.to_string(),
                })?;
            let rel_str = rel.to_str().ok_or_else(|| AssetError::InvalidPath {
                path: path.display().to_string(),
                message: String::from("directory mount contains non-UTF-8 relative path"),
            })?;
            let clean = normalize_virtual_path(rel_str)?;
            out.insert(clean);
        }
    }
    Ok(())
}

impl VirtualMountBackend for DirectoryMount {
    fn contains_file(&self, normalized_path: &str) -> bool {
        self.files.contains(normalized_path)
    }

    fn read_file(&self, normalized_path: &str) -> Result<Option<Vec<u8>>, AssetError> {
        if !self.files.contains(normalized_path) {
            return Ok(None);
        }
        let full = self.root.join(normalized_path);
        let bytes = fs::read(&full).map_err(|err| AssetError::io(normalized_path, &err))?;
        Ok(Some(bytes))
    }

    fn list_files(&self) -> Vec<String> {
        self.files.iter().cloned().collect()
    }
}

#[derive(Debug)]
pub struct ShipVfsMount {
    source: ShipVfsSource,
    files: BTreeSet<String>,
}

impl ShipVfsMount {
    pub fn from_ship_vfs(source: ShipVfsSource) -> Result<Self, AssetError> {
        let mut files = BTreeSet::new();
        for record in source.index().iter() {
            let clean = normalize_virtual_path(&record.path)?;
            files.insert(clean);
        }
        Ok(Self { source, files })
    }
}

impl VirtualMountBackend for ShipVfsMount {
    fn contains_file(&self, normalized_path: &str) -> bool {
        self.files.contains(normalized_path)
    }

    fn read_file(&self, normalized_path: &str) -> Result<Option<Vec<u8>>, AssetError> {
        if !self.files.contains(normalized_path) {
            return Ok(None);
        }
        let bytes = self.source.read_bytes(normalized_path)?;
        Ok(Some(bytes))
    }

    fn list_files(&self) -> Vec<String> {
        self.files.iter().cloned().collect()
    }
}

type LayerMapKey = (u8, i32, String);

type LayerSortRank = (u8, i32);

type RankedLayerOrigin = (MountLayerOrigin, LayerSortRank);

struct MountedLayer {
    mount_id: String,
    tier: MountLayerTier,
    priority: i32,
    sort_rank: LayerSortRank,
    backend: Box<dyn VirtualMountBackend>,
}

impl MountedLayer {
    fn origin(&self) -> MountLayerOrigin {
        MountLayerOrigin {
            mount_id: self.mount_id.clone(),
            tier: self.tier,
            priority: self.priority,
        }
    }
}

#[derive(Default)]
pub struct VirtualMountStack {
    layers: BTreeMap<LayerMapKey, MountedLayer>,
    key_by_id: BTreeMap<String, LayerMapKey>,
}

impl std::fmt::Debug for VirtualMountStack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualMountStack")
            .field("mounts", &self.mounts())
            .finish()
    }
}

fn classify_conflict(
    winner_rank: LayerSortRank,
    winner: &MountLayerOrigin,
    shadowed: &[RankedLayerOrigin],
) -> (AssetConflictKind, Vec<String>) {
    let mut same_priority_contenders = Vec::new();
    for (origin, rank) in shadowed {
        if *rank == winner_rank {
            same_priority_contenders.push(origin.mount_id.clone());
        }
    }
    if !same_priority_contenders.is_empty() {
        let mut contenders = Vec::with_capacity(same_priority_contenders.len() + 1);
        contenders.push(winner.mount_id.clone());
        contenders.extend(same_priority_contenders);
        let kind = if winner.tier.is_mod() {
            AssetConflictKind::SamePriorityModConflict
        } else {
            AssetConflictKind::SamePriorityLayerConflict
        };
        return (kind, contenders);
    }

    let top_shadowed_tier = shadowed[0].0.tier;
    let kind = match (winner.tier, top_shadowed_tier) {
        (MountLayerTier::Patch(_), _) => AssetConflictKind::PatchOverridesLayer,
        (MountLayerTier::Mod(_), MountLayerTier::Mod(_)) => AssetConflictKind::ModOverridesMod,
        (MountLayerTier::Mod(_), MountLayerTier::Dlc(_)) => AssetConflictKind::ModOverridesDlc,
        (MountLayerTier::Mod(_), MountLayerTier::Base) => AssetConflictKind::ModOverridesBase,
        (MountLayerTier::Dlc(_), MountLayerTier::Dlc(_)) => AssetConflictKind::DlcOverridesDlc,
        (MountLayerTier::Dlc(_), MountLayerTier::Base) => AssetConflictKind::DlcOverridesBase,
        _ => AssetConflictKind::LayerOverride,
    };
    (kind, Vec::new())
}

impl VirtualMountStack {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_layer(
        &mut self,
        mount_id: impl Into<String>,
        tier: MountLayerTier,
        priority: i32,
        backend: Box<dyn VirtualMountBackend>,
    ) -> Result<Option<MountDescriptor>, AssetError> {
        let id = mount_id.into();
        validate_mount_id(&id)?;

        let previous = self.unmount(&id);
        let sort_rank = tier.sort_rank(priority);
        let key = (sort_rank.0, sort_rank.1, id.clone());
        self.key_by_id.insert(id.clone(), key.clone());
        self.layers.insert(
            key,
            MountedLayer {
                mount_id: id,
                tier,
                priority,
                sort_rank,
                backend,
            },
        );
        Ok(previous)
    }

    pub fn mount(
        &mut self,
        mount_id: impl Into<String>,
        priority: i32,
        backend: Box<dyn VirtualMountBackend>,
    ) -> Result<Option<MountDescriptor>, AssetError> {
        let tier = MountLayerTier::from_raw_priority(priority);
        self.insert_layer(mount_id, tier, priority, backend)
    }

    pub fn mount_memory(
        &mut self,
        mount_id: impl Into<String>,
        priority: i32,
        mount: MemoryMount,
    ) -> Result<Option<MountDescriptor>, AssetError> {
        self.mount(mount_id, priority, Box::new(mount))
    }

    pub fn mount_tier(
        &mut self,
        mount_id: impl Into<String>,
        tier: MountLayerTier,
        backend: Box<dyn VirtualMountBackend>,
    ) -> Result<Option<MountDescriptor>, AssetError> {
        let priority = tier.effective_priority();
        self.insert_layer(mount_id, tier, priority, backend)
    }

    pub fn mount_memory_tier(
        &mut self,
        mount_id: impl Into<String>,
        tier: MountLayerTier,
        mount: MemoryMount,
    ) -> Result<Option<MountDescriptor>, AssetError> {
        self.mount_tier(mount_id, tier, Box::new(mount))
    }

    pub fn unmount(&mut self, mount_id: &str) -> Option<MountDescriptor> {
        let key = self.key_by_id.remove(mount_id)?;
        let removed = self.layers.remove(&key)?;
        Some(MountDescriptor {
            mount_id: removed.mount_id,
            priority: removed.priority,
        })
    }

    #[must_use]
    pub fn mount_count(&self) -> usize {
        self.layers.len()
    }

    #[must_use]
    pub fn mount_tier_of(&self, mount_id: &str) -> Option<MountLayerTier> {
        let key = self.key_by_id.get(mount_id)?;
        self.layers.get(key).map(|layer| layer.tier)
    }

    #[must_use]
    pub fn mounts(&self) -> Vec<MountDescriptor> {
        self.layers
            .values()
            .rev()
            .map(|layer| MountDescriptor {
                mount_id: layer.mount_id.clone(),
                priority: layer.priority,
            })
            .collect()
    }

    #[must_use]
    pub fn mount_origins(&self) -> Vec<MountLayerOrigin> {
        self.layers
            .values()
            .rev()
            .map(MountedLayer::origin)
            .collect()
    }

    pub fn contains(&self, raw_path: &str) -> Result<bool, AssetError> {
        let clean = normalize_virtual_path_cow(raw_path)?;
        Ok(self
            .layers
            .values()
            .rev()
            .any(|layer| layer.backend.contains_file(clean.as_ref())))
    }

    pub fn resolve_metadata(&self, raw_path: &str) -> Result<VirtualFileEntry, AssetError> {
        let clean = normalize_virtual_path_cow(raw_path)?;
        for layer in self.layers.values().rev() {
            if layer.backend.contains_file(clean.as_ref()) {
                return Ok(VirtualFileEntry {
                    path: clean.into_owned(),
                    mount_id: layer.mount_id.clone(),
                    priority: layer.priority,
                });
            }
        }
        Err(AssetError::NotFound {
            reference: clean.into_owned(),
        })
    }

    pub fn resolve_layer_chain(&self, raw_path: &str) -> Result<Vec<MountLayerOrigin>, AssetError> {
        let clean = normalize_virtual_path_cow(raw_path)?;
        let mut chain = Vec::new();
        for layer in self.layers.values().rev() {
            if layer.backend.contains_file(clean.as_ref()) {
                chain.push(layer.origin());
            }
        }
        if chain.is_empty() {
            return Err(AssetError::NotFound {
                reference: clean.into_owned(),
            });
        }
        Ok(chain)
    }

    pub fn read_bytes(&self, raw_path: &str) -> Result<Vec<u8>, AssetError> {
        let clean = normalize_virtual_path_cow(raw_path)?;
        for layer in self.layers.values().rev() {
            if let Some(bytes) = layer.backend.read_file(clean.as_ref())? {
                return Ok(bytes);
            }
        }
        Err(AssetError::NotFound {
            reference: clean.into_owned(),
        })
    }

    pub fn read_resolved(&self, raw_path: &str) -> Result<ResolvedVirtualFile, AssetError> {
        let clean = normalize_virtual_path_cow(raw_path)?;
        for layer in self.layers.values().rev() {
            if let Some(bytes) = layer.backend.read_file(clean.as_ref())? {
                return Ok(ResolvedVirtualFile {
                    path: clean.into_owned(),
                    mount_id: layer.mount_id.clone(),
                    priority: layer.priority,
                    bytes,
                });
            }
        }
        Err(AssetError::NotFound {
            reference: clean.into_owned(),
        })
    }

    #[must_use]
    pub fn detect_conflicts(&self) -> MountConflictReport {
        let mut providers_by_path: BTreeMap<String, Vec<RankedLayerOrigin>> = BTreeMap::new();
        for layer in self.layers.values().rev() {
            let origin = layer.origin();
            let rank = layer.sort_rank;
            for raw_path in layer.backend.list_files() {
                let clean = match normalize_virtual_path_cow(&raw_path) {
                    Ok(Cow::Borrowed(_)) => raw_path,
                    Ok(Cow::Owned(owned)) => owned,
                    Err(_) => continue,
                };
                providers_by_path
                    .entry(clean)
                    .or_default()
                    .push((origin.clone(), rank));
            }
        }

        let mut report = MountConflictReport::default();
        for (path, providers) in providers_by_path {
            if providers.len() < 2 {
                continue;
            }
            let (winner, winner_rank) = providers[0].clone();
            let shadowed_with_rank = &providers[1..];
            let (kind, same_priority_contenders) =
                classify_conflict(winner_rank, &winner, shadowed_with_rank);
            let shadowed: Vec<MountLayerOrigin> = shadowed_with_rank
                .iter()
                .map(|(origin, _)| origin.clone())
                .collect();

            if !same_priority_contenders.is_empty() {
                report.same_priority_conflict_count += 1;
            }
            if winner.tier.is_mod() {
                report.mod_override_count += 1;
            }
            if matches!(
                kind,
                AssetConflictKind::ModOverridesMod | AssetConflictKind::SamePriorityModConflict
            ) {
                report.mod_vs_mod_conflict_count += 1;
            }

            report.conflicts.push(AssetConflictRecord {
                path,
                kind,
                winner,
                shadowed,
                same_priority_contenders,
            });
        }
        report
    }

    #[must_use]
    pub fn detect_mod_conflicts(&self) -> MountConflictReport {
        let full = self.detect_conflicts();
        let mut filtered = MountConflictReport::default();
        for record in full.conflicts {
            let involves_mod = record.winner.tier.is_mod()
                || record.shadowed.iter().any(|layer| layer.tier.is_mod());
            if !involves_mod {
                continue;
            }
            if !record.same_priority_contenders.is_empty() {
                filtered.same_priority_conflict_count += 1;
            }
            if record.winner.tier.is_mod() {
                filtered.mod_override_count += 1;
            }
            if matches!(
                record.kind,
                AssetConflictKind::ModOverridesMod | AssetConflictKind::SamePriorityModConflict
            ) {
                filtered.mod_vs_mod_conflict_count += 1;
            }
            filtered.conflicts.push(record);
        }
        filtered
    }

    #[must_use]
    pub fn list_all_files(&self) -> Vec<VirtualFileEntry> {
        let mut resolved: BTreeMap<String, VirtualFileEntry> = BTreeMap::new();
        for layer in self.layers.values().rev() {
            for path in layer.backend.list_files() {
                let clean = match normalize_virtual_path_cow(&path) {
                    Ok(Cow::Borrowed(_)) => path,
                    Ok(Cow::Owned(owned)) => owned,
                    Err(_) => continue,
                };
                if !resolved.contains_key(&clean) {
                    resolved.insert(
                        clean.clone(),
                        VirtualFileEntry {
                            path: clean,
                            mount_id: layer.mount_id.clone(),
                            priority: layer.priority,
                        },
                    );
                }
            }
        }
        resolved.into_values().collect()
    }

    pub fn list_files_under(&self, raw_dir: &str) -> Result<Vec<VirtualFileEntry>, AssetError> {
        let dir = normalize_virtual_dir_path_cow(raw_dir)?;
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        Ok(self
            .list_all_files()
            .into_iter()
            .filter(|entry| prefix.is_empty() || entry.path.starts_with(&prefix))
            .collect())
    }

    pub fn list_directory(&self, raw_dir: &str) -> Result<Vec<VirtualDirEntry>, AssetError> {
        let dir = normalize_virtual_dir_path_cow(raw_dir)?;
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };

        let mut entries: BTreeMap<(String, bool), VirtualDirEntry> = BTreeMap::new();
        for file in self.list_all_files() {
            let remainder = if prefix.is_empty() {
                file.path.as_str()
            } else if let Some(rest) = file.path.strip_prefix(&prefix) {
                rest
            } else {
                continue;
            };

            if let Some((subdir, _)) = remainder.split_once('/') {
                let full_dir_path = if dir.is_empty() {
                    subdir.to_owned()
                } else {
                    format!("{dir}/{subdir}")
                };
                let key = (subdir.to_owned(), true);
                match entries.get_mut(&key) {
                    Some(existing) => {
                        let existing_rank = (existing.winning_priority, &existing.winning_mount_id);
                        let candidate_rank = (file.priority, &file.mount_id);
                        if candidate_rank > existing_rank {
                            existing.winning_priority = file.priority;
                            existing.winning_mount_id = file.mount_id;
                        }
                    }
                    None => {
                        entries.insert(
                            key,
                            VirtualDirEntry {
                                name: subdir.to_owned(),
                                path: full_dir_path,
                                is_dir: true,
                                winning_mount_id: file.mount_id,
                                winning_priority: file.priority,
                            },
                        );
                    }
                }
            } else {
                let key = (remainder.to_owned(), false);
                entries.insert(
                    key,
                    VirtualDirEntry {
                        name: remainder.to_owned(),
                        path: file.path,
                        is_dir: false,
                        winning_mount_id: file.mount_id,
                        winning_priority: file.priority,
                    },
                );
            }
        }

        Ok(entries.into_values().collect())
    }

    pub fn snapshot_blake3(&self) -> Result<[u8; 32], AssetError> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"unbound-virtual-mount-snapshot-v1:");
        for entry in self.list_all_files() {
            let bytes = if let Some(key) = self.key_by_id.get(&entry.mount_id)
                && let Some(layer) = self.layers.get(key)
                && let Some(data) = layer.backend.read_file(&entry.path)?
            {
                data
            } else {
                self.read_resolved(&entry.path)?.bytes
            };
            hasher.update(&(entry.path.len() as u64).to_le_bytes());
            hasher.update(entry.path.as_bytes());
            hasher.update(&(entry.mount_id.len() as u64).to_le_bytes());
            hasher.update(entry.mount_id.as_bytes());
            hasher.update(&entry.priority.to_le_bytes());
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
        Ok(*hasher.finalize().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AssetConflictKind, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH,
        MemoryMount, MountLayerTier, VirtualMountStack, normalize_virtual_dir_path,
        normalize_virtual_path,
    };
    use crate::error::AssetError;

    #[test]
    fn normalize_virtual_path_handles_cross_platform_and_rejects_malformed() {
        assert_eq!(
            normalize_virtual_path("./textures\\ui//icon.png").ok(),
            Some(String::from("textures/ui/icon.png"))
        );
        assert_eq!(normalize_virtual_dir_path("").ok(), Some(String::new()));
        assert_eq!(normalize_virtual_dir_path("./").ok(), Some(String::new()));
        assert_eq!(
            normalize_virtual_dir_path("textures\\ui/").ok(),
            Some(String::from("textures/ui"))
        );

        for bad in [
            "",
            "../secret.ron",
            "/etc/passwd",
            "\\Windows\\win.ini",
            "C:/game/data.ron",
            "textures/bad\0.png",
            "textures/bad\n.png",
            "textures/trailing/",
        ] {
            assert!(
                matches!(
                    normalize_virtual_path(bad),
                    Err(AssetError::InvalidPath { .. })
                ),
                "expected InvalidPath for `{bad:?}`"
            );
        }
    }

    #[test]
    fn three_layer_override_and_unmount_fallback() {
        let mut base = MemoryMount::new();
        base.insert("config/game.ron", b"base".to_vec())
            .expect("base");
        base.insert("textures/sky.png", b"sky-base".to_vec())
            .expect("sky");

        let mut mod_layer = MemoryMount::new();
        mod_layer
            .insert("config/game.ron", b"mod".to_vec())
            .expect("mod");

        let mut patch = MemoryMount::new();
        patch
            .insert("config/game.ron", b"patch".to_vec())
            .expect("patch");

        let mut stack = VirtualMountStack::new();
        stack
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");
        stack
            .mount_memory("mod_hd", MOUNT_PRIORITY_MOD, mod_layer)
            .expect("mount mod");
        stack
            .mount_memory("patch_01", MOUNT_PRIORITY_PATCH, patch)
            .expect("mount patch");

        let resolved = stack.read_resolved("config\\game.ron").expect("read");
        assert_eq!(resolved.mount_id, "patch_01");
        assert_eq!(resolved.bytes, b"patch");

        assert!(stack.unmount("patch_01").is_some());
        let after_patch = stack.read_resolved("config/game.ron").expect("read mod");
        assert_eq!(after_patch.mount_id, "mod_hd");
        assert_eq!(after_patch.bytes, b"mod");

        assert!(stack.unmount("mod_hd").is_some());
        let after_mod = stack.read_resolved("config/game.ron").expect("read base");
        assert_eq!(after_mod.mount_id, "base");
        assert_eq!(after_mod.bytes, b"base");
    }

    #[test]
    fn tiered_base_dlc_mod_ordering_and_conflict_report() {
        let mut base = MemoryMount::new();
        base.insert("config/balance.ron", b"base".to_vec())
            .expect("base balance");
        base.insert("shaders/pbr.slang", b"base-slang".to_vec())
            .expect("base slang");

        let mut dlc = MemoryMount::new();
        dlc.insert("config/balance.ron", b"dlc".to_vec())
            .expect("dlc balance");

        let mut mod_low = MemoryMount::new();
        mod_low
            .insert("config/balance.ron", b"mod-low".to_vec())
            .expect("mod low");

        let mut mod_high_a = MemoryMount::new();
        mod_high_a
            .insert("config/balance.ron", b"mod-high-a".to_vec())
            .expect("mod high a");

        let mut mod_high_b = MemoryMount::new();
        mod_high_b
            .insert("config/balance.ron", b"mod-high-b".to_vec())
            .expect("mod high b");

        let mut stack = VirtualMountStack::new();
        stack
            .mount_memory_tier("base", MountLayerTier::Base, base)
            .expect("mount base");
        stack
            .mount_memory_tier("dlc_expansion", MountLayerTier::Dlc(500), dlc)
            .expect("mount dlc");
        stack
            .mount_memory_tier("mod_low", MountLayerTier::Mod(1), mod_low)
            .expect("mount mod_low");
        stack
            .mount_memory_tier("mod_high_a", MountLayerTier::Mod(10), mod_high_a)
            .expect("mount mod_high_a");
        stack
            .mount_memory_tier("mod_high_b", MountLayerTier::Mod(10), mod_high_b)
            .expect("mount mod_high_b");

        assert!(MountLayerTier::Base < MountLayerTier::Dlc(0));
        assert!(MountLayerTier::Dlc(500) < MountLayerTier::Mod(1));
        assert!(MountLayerTier::Mod(1) < MountLayerTier::Mod(10));

        let resolved = stack.read_resolved("config/balance.ron").expect("resolved");
        assert_eq!(resolved.mount_id, "mod_high_b");
        assert_eq!(resolved.bytes, b"mod-high-b");

        let report = stack.detect_conflicts();
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.same_priority_conflict_count, 1);
        assert_eq!(report.mod_vs_mod_conflict_count, 1);
        let conflict = report
            .conflicts_for_path("config/balance.ron")
            .expect("balance conflict");
        assert_eq!(conflict.kind, AssetConflictKind::SamePriorityModConflict);
        assert_eq!(conflict.winner.mount_id, "mod_high_b");
        assert_eq!(
            conflict.same_priority_contenders,
            vec![String::from("mod_high_b"), String::from("mod_high_a")]
        );
        assert_eq!(conflict.shadowed.len(), 4);

        assert!(stack.unmount("mod_high_b").is_some());
        let after_unmount = stack.detect_conflicts();
        assert!(!after_unmount.has_same_priority_conflicts());
        let next_conflict = after_unmount
            .conflicts_for_path("config/balance.ron")
            .expect("balance conflict after unmount");
        assert_eq!(next_conflict.kind, AssetConflictKind::ModOverridesMod);
        assert_eq!(next_conflict.winner.mount_id, "mod_high_a");
    }
}

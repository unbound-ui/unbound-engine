use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::AssetError;
use crate::vfs::{AssetSource, ShipVfsSource};

pub const MOUNT_PRIORITY_BASE: i32 = 0;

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

pub fn normalize_virtual_path(raw: &str) -> Result<String, AssetError> {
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

    let replaced = raw.replace('\\', "/");
    let mut segments = Vec::new();
    for segment in replaced.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        validate_segment(raw, segment)?;
        segments.push(segment);
    }

    if segments.is_empty() {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("virtual file path resolves to empty path"),
        });
    }

    Ok(segments.join("/"))
}

pub fn normalize_virtual_dir_path(raw: &str) -> Result<String, AssetError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    validate_raw_virtual_path(raw)?;
    if raw.trim().is_empty() {
        return Err(AssetError::InvalidPath {
            path: raw.to_owned(),
            message: String::from("virtual directory path must not be whitespace-only"),
        });
    }

    let replaced = raw.replace('\\', "/");
    let mut segments = Vec::new();
    for segment in replaced.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        validate_segment(raw, segment)?;
        segments.push(segment);
    }

    Ok(segments.join("/"))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MountDescriptor {
    pub mount_id: String,
    pub priority: i32,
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
    entries.sort();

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

struct MountedLayer {
    mount_id: String,
    priority: i32,
    backend: Box<dyn VirtualMountBackend>,
}

#[derive(Default)]
pub struct VirtualMountStack {
    layers: BTreeMap<(i32, String), MountedLayer>,
    priority_by_id: BTreeMap<String, i32>,
}

impl std::fmt::Debug for VirtualMountStack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualMountStack")
            .field("mounts", &self.mounts())
            .finish()
    }
}

impl VirtualMountStack {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mount(
        &mut self,
        mount_id: impl Into<String>,
        priority: i32,
        backend: Box<dyn VirtualMountBackend>,
    ) -> Result<Option<MountDescriptor>, AssetError> {
        let id = mount_id.into();
        validate_mount_id(&id)?;

        let previous = self.unmount(&id);
        self.priority_by_id.insert(id.clone(), priority);
        self.layers.insert(
            (priority, id.clone()),
            MountedLayer {
                mount_id: id,
                priority,
                backend,
            },
        );
        Ok(previous)
    }

    pub fn mount_memory(
        &mut self,
        mount_id: impl Into<String>,
        priority: i32,
        mount: MemoryMount,
    ) -> Result<Option<MountDescriptor>, AssetError> {
        self.mount(mount_id, priority, Box::new(mount))
    }

    pub fn unmount(&mut self, mount_id: &str) -> Option<MountDescriptor> {
        let priority = self.priority_by_id.remove(mount_id)?;
        let removed = self.layers.remove(&(priority, mount_id.to_owned()))?;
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

    pub fn contains(&self, raw_path: &str) -> Result<bool, AssetError> {
        let clean = normalize_virtual_path(raw_path)?;
        Ok(self
            .layers
            .values()
            .rev()
            .any(|layer| layer.backend.contains_file(&clean)))
    }

    pub fn resolve_metadata(&self, raw_path: &str) -> Result<VirtualFileEntry, AssetError> {
        let clean = normalize_virtual_path(raw_path)?;
        for layer in self.layers.values().rev() {
            if layer.backend.contains_file(&clean) {
                return Ok(VirtualFileEntry {
                    path: clean,
                    mount_id: layer.mount_id.clone(),
                    priority: layer.priority,
                });
            }
        }
        Err(AssetError::NotFound { reference: clean })
    }

    pub fn read_bytes(&self, raw_path: &str) -> Result<Vec<u8>, AssetError> {
        self.read_resolved(raw_path).map(|resolved| resolved.bytes)
    }

    pub fn read_resolved(&self, raw_path: &str) -> Result<ResolvedVirtualFile, AssetError> {
        let clean = normalize_virtual_path(raw_path)?;
        for layer in self.layers.values().rev() {
            if let Some(bytes) = layer.backend.read_file(&clean)? {
                return Ok(ResolvedVirtualFile {
                    path: clean,
                    mount_id: layer.mount_id.clone(),
                    priority: layer.priority,
                    bytes,
                });
            }
        }
        Err(AssetError::NotFound { reference: clean })
    }

    #[must_use]
    pub fn list_all_files(&self) -> Vec<VirtualFileEntry> {
        let mut resolved: BTreeMap<String, VirtualFileEntry> = BTreeMap::new();
        for layer in self.layers.values() {
            for path in layer.backend.list_files() {
                if let Ok(clean) = normalize_virtual_path(&path) {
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
        let dir = normalize_virtual_dir_path(raw_dir)?;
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
        let dir = normalize_virtual_dir_path(raw_dir)?;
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
            let resolved = self.read_resolved(&entry.path)?;
            hasher.update(&(resolved.path.len() as u64).to_le_bytes());
            hasher.update(resolved.path.as_bytes());
            hasher.update(&(resolved.mount_id.len() as u64).to_le_bytes());
            hasher.update(resolved.mount_id.as_bytes());
            hasher.update(&resolved.priority.to_le_bytes());
            hasher.update(&(resolved.bytes.len() as u64).to_le_bytes());
            hasher.update(&resolved.bytes);
        }
        Ok(*hasher.finalize().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, MemoryMount,
        VirtualMountStack, normalize_virtual_dir_path, normalize_virtual_path,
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
}

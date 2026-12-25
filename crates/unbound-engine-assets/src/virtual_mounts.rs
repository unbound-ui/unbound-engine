//! Deterministic multi-mount virtual filesystem with strict path normalization.
//!
//! Pure CPU, headless, and 100% deterministic (`BTreeMap` / `BTreeSet` only; no `HashMap`,
//! `HashSet`, or wall-clock time):
//! - Layered mounts resolve by `(priority, mount_id)` descending (higher priority wins; ties are
//!   broken deterministically by lexicographically larger `mount_id`, e.g. Patch > Mod > Base).
//! - Strict path normalization unifies cross-platform separators (`\` -> `/`) and rejects path
//!   traversal (`..`), absolute paths, UNC/drive prefixes, NUL bytes, control characters, and
//!   malformed segments without panicking.
//! - Directory and file enumeration deduplicates overlaid entries and yields a total deterministic
//!   order.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::AssetError;
use crate::vfs::{AssetSource, ShipVfsSource};

/// Conventional priority for the base game asset layer.
pub const MOUNT_PRIORITY_BASE: i32 = 0;

/// Conventional priority for mod override layers.
pub const MOUNT_PRIORITY_MOD: i32 = 100;

/// Conventional priority for hotfix / patch override layers.
pub const MOUNT_PRIORITY_PATCH: i32 = 200;

/// Maximum accepted byte length of a raw virtual path.
const MAX_VIRTUAL_PATH_BYTES: usize = 4096;

/// Maximum accepted byte length of a mount identifier.
const MAX_MOUNT_ID_BYTES: usize = 256;

/// Validates a mount identifier, rejecting empty strings, control characters, and oversized IDs.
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

/// Validates raw path invariants common to both virtual file paths and virtual directory paths.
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

/// Validates a single normalized path segment.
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

/// Strictly normalizes a virtual asset file path into canonical POSIX `/` form.
///
/// Rejects:
/// - empty or whitespace-only paths,
/// - NUL bytes and any ASCII/Unicode control characters,
/// - POSIX absolute paths (`/foo`), Windows root/UNC paths (`\foo`, `\\srv\share`, `//srv/share`),
///   and Windows drive prefixes (`C:/foo`, `C:foo`),
/// - parent directory traversal (`..`),
/// - trailing slashes (directories are not valid file paths),
/// - forbidden characters (`:`, `*`, `?`, `"`, `<`, `>`, `|`) and trailing dots on segments,
/// - oversized paths (> 4096 bytes).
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

/// Strictly normalizes a virtual directory path into canonical POSIX `/` form without trailing `/`.
///
/// Empty string `""`, `"."`, and `"./"` normalize to `""` (the virtual filesystem root).
/// All traversal, absolute path, NUL, control character, and forbidden-character checks still apply.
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

/// Metadata identifying a mounted virtual layer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MountDescriptor {
    /// Stable unique mount identifier.
    pub mount_id: String,
    /// Layer resolution priority (larger values override smaller values).
    pub priority: i32,
}

/// Resolved virtual file metadata without copying file bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VirtualFileEntry {
    /// Canonical POSIX relative path.
    pub path: String,
    /// Identifier of the winning mount layer.
    pub mount_id: String,
    /// Priority of the winning mount layer.
    pub priority: i32,
}

/// Resolved virtual file payload along with winning mount provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedVirtualFile {
    /// Canonical POSIX relative path.
    pub path: String,
    /// Identifier of the winning mount layer.
    pub mount_id: String,
    /// Priority of the winning mount layer.
    pub priority: i32,
    /// Raw file payload bytes.
    pub bytes: Vec<u8>,
}

/// Deterministic direct child entry returned by [`VirtualMountStack::list_directory`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VirtualDirEntry {
    /// Immediate entry name within the listed directory.
    pub name: String,
    /// Full canonical POSIX path from the virtual root.
    pub path: String,
    /// `true` for a virtual subdirectory, `false` for a file.
    pub is_dir: bool,
    /// Winning mount ID for files (or highest-priority contributing mount for directories).
    pub winning_mount_id: String,
    /// Winning mount priority.
    pub winning_priority: i32,
}

/// Read-only backend mounted into a [`VirtualMountStack`].
///
/// Implementors receive already-normalized canonical POSIX relative paths from the stack and
/// must return deterministic results.
pub trait VirtualMountBackend: Send + Sync {
    /// Returns `true` if `normalized_path` exists in this mount layer.
    fn contains_file(&self, normalized_path: &str) -> bool;

    /// Reads raw bytes for `normalized_path`, returning `Ok(None)` if absent in this layer.
    fn read_file(&self, normalized_path: &str) -> Result<Option<Vec<u8>>, AssetError>;

    /// Lists all canonical relative file paths present in this mount layer in ascending order.
    fn list_files(&self) -> Vec<String>;
}

/// In-memory deterministic mount backend backed by `BTreeMap`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MemoryMount {
    files: BTreeMap<String, Vec<u8>>,
}

impl MemoryMount {
    /// Creates an empty in-memory mount.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces a virtual file after strictly normalizing its path.
    pub fn insert(
        &mut self,
        raw_path: &str,
        bytes: impl Into<Vec<u8>>,
    ) -> Result<String, AssetError> {
        let clean = normalize_virtual_path(raw_path)?;
        self.files.insert(clean.clone(), bytes.into());
        Ok(clean)
    }

    /// Removes a file by path after strict normalization, returning its bytes if present.
    pub fn remove(&mut self, raw_path: &str) -> Result<Option<Vec<u8>>, AssetError> {
        let clean = normalize_virtual_path(raw_path)?;
        Ok(self.files.remove(&clean))
    }

    /// Returns the number of files stored in this memory mount.
    #[must_use]
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Returns `true` when this memory mount contains no files.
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

/// Read-only filesystem directory mount backend.
#[derive(Debug, Clone)]
pub struct DirectoryMount {
    root: PathBuf,
    files: BTreeSet<String>,
}

impl DirectoryMount {
    /// Scans `root` deterministically and indexes all valid relative file paths.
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

    /// Returns the underlying host root directory.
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

/// Read-only `.ubpk` Ship VFS mount backend wrapping [`ShipVfsSource`].
#[derive(Debug)]
pub struct ShipVfsMount {
    source: ShipVfsSource,
    files: BTreeSet<String>,
}

impl ShipVfsMount {
    /// Wraps an already opened [`ShipVfsSource`] as a virtual mount layer.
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

/// Deterministic multi-mount virtual filesystem stack.
///
/// Layers are ordered strictly by `(priority, mount_id)` so higher priority always overrides lower
/// priority (e.g. `Patch (200) > Mod (100) > Base (0)`), and equal-priority ties resolve
/// deterministically by lexicographically larger `mount_id` regardless of mount insertion order.
#[derive(Default)]
pub struct VirtualMountStack {
    /// Indexed by `(priority, mount_id)` so `.iter().rev()` yields highest-precedence layer first.
    layers: BTreeMap<(i32, String), MountedLayer>,
    /// Lookup table enforcing unique `mount_id` across the stack.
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
    /// Creates an empty virtual mount stack.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mounts a backend under `(priority, mount_id)`.
    ///
    /// If `mount_id` is already mounted, the previous layer is replaced and its descriptor is
    /// returned.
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

    /// Convenience helper to mount an in-memory [`MemoryMount`] layer.
    pub fn mount_memory(
        &mut self,
        mount_id: impl Into<String>,
        priority: i32,
        mount: MemoryMount,
    ) -> Result<Option<MountDescriptor>, AssetError> {
        self.mount(mount_id, priority, Box::new(mount))
    }

    /// Unmounts the layer identified by `mount_id`, returning its descriptor if it was mounted.
    ///
    /// Subsequent reads immediately fall back to the next highest-priority layer containing the
    /// requested path.
    pub fn unmount(&mut self, mount_id: &str) -> Option<MountDescriptor> {
        let priority = self.priority_by_id.remove(mount_id)?;
        let removed = self.layers.remove(&(priority, mount_id.to_owned()))?;
        Some(MountDescriptor {
            mount_id: removed.mount_id,
            priority: removed.priority,
        })
    }

    /// Returns the number of currently mounted layers.
    #[must_use]
    pub fn mount_count(&self) -> usize {
        self.layers.len()
    }

    /// Returns mounted layers ordered from highest precedence to lowest precedence.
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

    /// Returns `true` if any mounted layer contains `raw_path` after strict normalization.
    pub fn contains(&self, raw_path: &str) -> Result<bool, AssetError> {
        let clean = normalize_virtual_path(raw_path)?;
        Ok(self
            .layers
            .values()
            .rev()
            .any(|layer| layer.backend.contains_file(&clean)))
    }

    /// Resolves which mount layer wins for `raw_path` without reading payload bytes.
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

    /// Reads the raw bytes of `raw_path` from the highest-priority layer containing it.
    pub fn read_bytes(&self, raw_path: &str) -> Result<Vec<u8>, AssetError> {
        self.read_resolved(raw_path).map(|resolved| resolved.bytes)
    }

    /// Reads `raw_path` from the highest-priority layer and returns both bytes and provenance.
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

    /// Enumerates all unique virtual files across all layers in canonical ascending path order.
    #[must_use]
    pub fn list_all_files(&self) -> Vec<VirtualFileEntry> {
        let mut resolved: BTreeMap<String, VirtualFileEntry> = BTreeMap::new();
        // Iterate from lowest precedence to highest precedence so higher layers overwrite lower.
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

    /// Recursively enumerates all unique virtual files under `raw_dir` in ascending path order.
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

    /// Deterministically enumerates direct child directories and files under `raw_dir`.
    ///
    /// Overlaid files and directories are deduplicated and returned in strict lexicographical
    /// ascending order by `(name, is_dir, path)`.
    pub fn list_directory(&self, raw_dir: &str) -> Result<Vec<VirtualDirEntry>, AssetError> {
        let dir = normalize_virtual_dir_path(raw_dir)?;
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };

        // Keyed by (name, is_dir) to deduplicate overlaid entries deterministically.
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

    /// Computes a deterministic BLAKE3 digest over the resolved virtual view (paths, winning
    /// mount provenance, and payload bytes).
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

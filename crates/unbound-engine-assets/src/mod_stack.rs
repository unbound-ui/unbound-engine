use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::mod_manifest::{
    MOD_MANIFEST_FILE_NAME, ModCapability, ModDiagnostic, ModDiagnosticCode, ModId, ModManifest,
    ModSemVer, ModValidationOptions, is_reserved_mod_path, resolve_mod_load_order,
    verify_mod_directory,
};
use crate::virtual_mounts::{
    DirectoryMount, MOUNT_PRIORITY_MOD, VirtualMountBackend, VirtualMountStack,
    normalize_virtual_path,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveModRecord {
    pub id: ModId,
    pub version: ModSemVer,
    pub manifest_sha256: String,
    pub mount_id: String,
    pub priority: i32,
    pub capabilities: BTreeSet<ModCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModStackSnapshot {
    pub active_mods: Vec<ActiveModRecord>,
    pub vfs_snapshot_blake3: [u8; 32],
}

impl ModStackSnapshot {
    #[must_use]
    pub fn matches_snapshot(&self, other: &Self) -> bool {
        self.active_mods == other.active_mods
            && self.vfs_snapshot_blake3 == other.vfs_snapshot_blake3
    }
}

pub struct ModMountInput {
    pub manifest: ModManifest,
    pub manifest_sha256: String,
    pub backend: Box<dyn VirtualMountBackend>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModStackError {
    pub diagnostics: Vec<ModDiagnostic>,
}

impl ModStackError {
    #[must_use]
    pub fn has_tamper_error(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|diag| diag.code.is_tamper_code())
    }
}

impl fmt::Display for ModStackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.diagnostics.is_empty() {
            return write!(f, "mod stack operation failed");
        }
        for (idx, diag) in self.diagnostics.iter().enumerate() {
            if idx > 0 {
                writeln!(f)?;
            }
            write!(f, "{diag}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ModStackError {}

#[derive(Debug, Default, Clone)]
pub struct ModStackController {
    active_mods: Vec<ActiveModRecord>,
}

impl ModStackController {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn active_mods(&self) -> &[ActiveModRecord] {
        &self.active_mods
    }

    pub fn unmount_all_mods(&mut self, stack: &mut VirtualMountStack) -> Vec<ActiveModRecord> {
        let removed = std::mem::take(&mut self.active_mods);
        for record in &removed {
            let _ = stack.unmount(&record.mount_id);
        }
        removed
    }

    pub fn mount_mods(
        &mut self,
        stack: &mut VirtualMountStack,
        inputs: Vec<ModMountInput>,
        options: &ModValidationOptions,
    ) -> Result<ModStackSnapshot, ModStackError> {
        let manifests: Vec<ModManifest> = inputs.iter().map(|item| item.manifest.clone()).collect();
        let resolution = resolve_mod_load_order(&manifests, options);
        let mut diagnostics = resolution.diagnostics;

        for item in &inputs {
            let mod_id = item.manifest.id.as_str().to_owned();
            let has_script_cap = item
                .manifest
                .capabilities
                .iter()
                .any(|cap| cap.is_script_capability());
            for raw_path in item.backend.list_files() {
                match normalize_virtual_path(&raw_path) {
                    Ok(clean) => {
                        if clean == MOD_MANIFEST_FILE_NAME {
                            continue;
                        }
                        if is_reserved_mod_path(&clean) {
                            diagnostics.push(ModDiagnostic::new(
                                ModDiagnosticCode::ReservedNamespaceViolation,
                                Some(mod_id.clone()),
                                Some(clean.clone()),
                                format!(
                                    "mod `{mod_id}` attempts to overwrite reserved path `{clean}`"
                                ),
                            ));
                        }
                        if !has_script_cap && is_script_extension(&clean) {
                            diagnostics.push(ModDiagnostic::new(
                                ModDiagnosticCode::ScriptFileWithoutCapability,
                                Some(mod_id.clone()),
                                Some(clean.clone()),
                                format!(
                                    "mod `{mod_id}` contains script file `{clean}` without script capability"
                                ),
                            ));
                        }
                    }
                    Err(err) => {
                        diagnostics.push(ModDiagnostic::new(
                            ModDiagnosticCode::InvalidFilePath,
                            Some(mod_id.clone()),
                            Some(raw_path.clone()),
                            format!("mod `{mod_id}` contains invalid path `{raw_path}`: {err}"),
                        ));
                    }
                }
            }
        }

        if !diagnostics.is_empty() {
            diagnostics.sort();
            diagnostics.dedup();
            return Err(ModStackError { diagnostics });
        }

        let mut inputs_by_id: BTreeMap<ModId, ModMountInput> = BTreeMap::new();
        for item in inputs {
            inputs_by_id.insert(item.manifest.id.clone(), item);
        }

        let _ = self.unmount_all_mods(stack);

        let mut mounted_records: Vec<ActiveModRecord> =
            Vec::with_capacity(resolution.load_order.len());
        for (rank, mod_id) in resolution.load_order.into_iter().enumerate() {
            let Some(item) = inputs_by_id.remove(&mod_id) else {
                continue;
            };
            let priority = MOUNT_PRIORITY_MOD + (rank as i32);
            let mount_id = item.manifest.id.mount_id();
            if let Err(err) = stack.mount(&mount_id, priority, item.backend) {
                for rec in &mounted_records {
                    let _ = stack.unmount(&rec.mount_id);
                }
                return Err(ModStackError {
                    diagnostics: vec![ModDiagnostic::new(
                        ModDiagnosticCode::InvalidFilePath,
                        Some(item.manifest.id.as_str().to_owned()),
                        None,
                        format!("failed to mount `{mount_id}`: {err}"),
                    )],
                });
            }
            mounted_records.push(ActiveModRecord {
                id: item.manifest.id,
                version: item.manifest.version,
                manifest_sha256: item.manifest_sha256,
                mount_id,
                priority,
                capabilities: item.manifest.capabilities,
            });
        }

        let vfs_snapshot_blake3 = match stack.snapshot_blake3() {
            Ok(hash) => hash,
            Err(err) => {
                for rec in &mounted_records {
                    let _ = stack.unmount(&rec.mount_id);
                }
                return Err(ModStackError {
                    diagnostics: vec![ModDiagnostic::new(
                        ModDiagnosticCode::InvalidFilePath,
                        None,
                        None,
                        format!("failed to compute virtual mount stack snapshot: {err}"),
                    )],
                });
            }
        };

        self.active_mods = mounted_records.clone();
        Ok(ModStackSnapshot {
            active_mods: mounted_records,
            vfs_snapshot_blake3,
        })
    }

    pub fn mount_mod_directories(
        &mut self,
        stack: &mut VirtualMountStack,
        mod_dirs: &[PathBuf],
        options: &ModValidationOptions,
    ) -> Result<ModStackSnapshot, ModStackError> {
        let mut diagnostics = Vec::new();
        let mut inputs = Vec::with_capacity(mod_dirs.len());

        for dir in mod_dirs {
            let (manifest, manifest_sha256) = match ModManifest::load_from_dir(dir) {
                Ok(loaded) => loaded,
                Err(err) => {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::InvalidFilePath,
                        None,
                        Some(dir.display().to_string()),
                        format!("failed to load mod manifest: {err}"),
                    ));
                    continue;
                }
            };

            match verify_mod_directory(dir, &manifest, manifest_sha256.clone()) {
                Ok(report) => {
                    if !report.is_ok() {
                        diagnostics.extend(report.diagnostics);
                        continue;
                    }
                }
                Err(err) => {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::InvalidFilePath,
                        Some(manifest.id.as_str().to_owned()),
                        Some(dir.display().to_string()),
                        format!("failed to verify mod directory: {err}"),
                    ));
                    continue;
                }
            }

            let backend = match DirectoryMount::open(dir) {
                Ok(mount) => Box::new(mount),
                Err(err) => {
                    diagnostics.push(ModDiagnostic::new(
                        ModDiagnosticCode::InvalidFilePath,
                        Some(manifest.id.as_str().to_owned()),
                        Some(dir.display().to_string()),
                        format!("failed to open mod directory mount: {err}"),
                    ));
                    continue;
                }
            };

            inputs.push(ModMountInput {
                manifest,
                manifest_sha256,
                backend,
            });
        }

        if !diagnostics.is_empty() {
            diagnostics.sort();
            diagnostics.dedup();
            return Err(ModStackError { diagnostics });
        }

        self.mount_mods(stack, inputs, options)
    }
}

fn is_script_extension(normalized_path: &str) -> bool {
    let lower = normalized_path.to_ascii_lowercase();
    [".cha", ".wasm", ".dll", ".so", ".dylib"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mod_manifest::{
        MOD_MANIFEST_SCHEMA_VERSION, ModDependency, ModFileDigest, ModIntegrityAlgorithm,
        ModIntegrityManifest, ModLoadOrder, sha256_hex,
    };
    use crate::virtual_mounts::{MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_PATCH, MemoryMount};

    fn make_memory_mod(
        id: &str,
        files: &[(&str, &[u8])],
        deps: &[(&str, ModLoadOrder)],
    ) -> ModMountInput {
        let mut mount = MemoryMount::new();
        let mut integrity_files = BTreeMap::new();
        for (path, bytes) in files {
            mount.insert(*path, bytes.to_vec()).expect("insert");
            integrity_files.insert(
                (*path).to_owned(),
                ModFileDigest {
                    bytes: bytes.len() as u64,
                    sha256: sha256_hex(bytes),
                    blake3: None,
                },
            );
        }
        let mut dependencies = BTreeMap::new();
        for (dep_id, order) in deps {
            dependencies.insert(
                ModId::parse(*dep_id).expect("dep id"),
                ModDependency {
                    version_req: String::from(">=1.0.0, <2.0.0"),
                    optional: false,
                    order: *order,
                },
            );
        }
        let mut capabilities = BTreeSet::new();
        capabilities.insert(ModCapability::AssetsOverlay);
        let manifest = ModManifest {
            schema_version: MOD_MANIFEST_SCHEMA_VERSION,
            id: ModId::parse(id).expect("mod id"),
            name: format!("Mod {id}"),
            version: ModSemVer::new(1, 0, 0),
            engine_compat: String::from(">=0.1.0, <0.2.0"),
            game_compat: None,
            dependencies,
            conflicts: BTreeSet::new(),
            capabilities,
            entry_scripts: Vec::new(),
            integrity: ModIntegrityManifest {
                algorithm: ModIntegrityAlgorithm::Sha256,
                files: integrity_files,
                bundle_sha256: None,
            },
        };
        let manifest_sha256 = sha256_hex(manifest.to_ron_pretty().expect("ron").as_bytes());
        ModMountInput {
            manifest,
            manifest_sha256,
            backend: Box::new(mount),
        }
    }

    #[test]
    fn mount_order_priority_and_patch_dominance() {
        let mut stack = VirtualMountStack::new();
        let mut base = MemoryMount::new();
        base.insert("data/item.ron", b"base".to_vec())
            .expect("base");
        base.insert("data/hotfix.ron", b"base-hotfix".to_vec())
            .expect("hotfix");
        stack
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");

        let mut patch = MemoryMount::new();
        patch
            .insert("data/hotfix.ron", b"official-patch".to_vec())
            .expect("patch");
        stack
            .mount_memory("patch", MOUNT_PRIORITY_PATCH, patch)
            .expect("mount patch");

        let mod_a = make_memory_mod(
            "community.base_pack",
            &[("data/item.ron", b"mod-a"), ("data/hotfix.ron", b"mod-a")],
            &[],
        );
        let mod_b = make_memory_mod(
            "community.overhaul",
            &[("data/item.ron", b"mod-b")],
            &[("community.base_pack", ModLoadOrder::LoadAfter)],
        );

        let mut controller = ModStackController::new();
        let snapshot = controller
            .mount_mods(
                &mut stack,
                vec![mod_b, mod_a],
                &ModValidationOptions::default(),
            )
            .expect("mount mods");

        assert_eq!(snapshot.active_mods.len(), 2);
        assert_eq!(snapshot.active_mods[0].id.as_str(), "community.base_pack");
        assert_eq!(snapshot.active_mods[0].priority, MOUNT_PRIORITY_MOD);
        assert_eq!(snapshot.active_mods[1].id.as_str(), "community.overhaul");
        assert_eq!(snapshot.active_mods[1].priority, MOUNT_PRIORITY_MOD + 1);
        assert_eq!(
            stack.read_bytes("data/item.ron").expect("read item"),
            b"mod-b"
        );
        assert_eq!(
            stack.read_bytes("data/hotfix.ron").expect("read hotfix"),
            b"official-patch"
        );

        let removed = controller.unmount_all_mods(&mut stack);
        assert_eq!(removed.len(), 2);
        assert_eq!(
            stack.read_bytes("data/item.ron").expect("fallback to base"),
            b"base"
        );
    }

    #[test]
    fn reserved_namespace_rejected_atomically() {
        let mut stack = VirtualMountStack::new();
        let mut base = MemoryMount::new();
        base.insert("data/safe.ron", b"safe".to_vec())
            .expect("base");
        stack
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");
        let before_hash = stack.snapshot_blake3().expect("before");

        let bad_mod = make_memory_mod("evil.mod", &[("engine/internal/boot.ron", b"pwned")], &[]);
        let mut controller = ModStackController::new();
        let err = controller
            .mount_mods(&mut stack, vec![bad_mod], &ModValidationOptions::default())
            .expect_err("reserved path must fail");

        assert!(
            err.diagnostics
                .iter()
                .any(|diag| diag.code == ModDiagnosticCode::ReservedNamespaceViolation)
        );
        assert!(controller.active_mods().is_empty());
        assert_eq!(stack.snapshot_blake3().expect("after"), before_hash);
    }
}

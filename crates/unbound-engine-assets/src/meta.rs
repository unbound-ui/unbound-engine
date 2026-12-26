use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::{AssetError, ValidationIssue, ValidationMode, ValidationSeverity};
use crate::uid::{AssetKind, AssetRef, AssetUid, normalize_asset_path};

pub const META_SCHEMA_VERSION: u32 = 1;

pub const META_EXTENSION: &str = ".meta";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetMeta {
    pub version: u32,
    pub uid: AssetUid,
    pub kind: AssetKind,
    pub source_path: String,
    #[serde(default)]
    pub import_settings: BTreeMap<String, String>,
}

impl AssetMeta {
    #[must_use]
    pub fn deterministic_for_path(normalized_path: &str) -> Self {
        Self {
            version: META_SCHEMA_VERSION,
            uid: AssetUid::from_path(normalized_path),
            kind: AssetKind::from_path(normalized_path),
            source_path: normalized_path.to_owned(),
            import_settings: BTreeMap::new(),
        }
    }

    pub fn to_ron_pretty(&self) -> Result<String, AssetError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }

    pub fn from_ron_str(path: &str, text: &str) -> Result<Self, AssetError> {
        let parsed: Self = ron::from_str(text).map_err(|err| AssetError::InvalidMeta {
            path: path.to_owned(),
            message: err.to_string(),
        })?;
        if parsed.version != META_SCHEMA_VERSION {
            return Err(AssetError::UnsupportedSchemaVersion {
                kind: "meta",
                expected: META_SCHEMA_VERSION,
                found: parsed.version,
            });
        }
        if parsed.uid.is_nil() {
            return Err(AssetError::InvalidMeta {
                path: path.to_owned(),
                message: String::from("meta uid must not be nil"),
            });
        }
        Ok(parsed)
    }
}

#[must_use]
pub fn is_meta_path(path: &str) -> bool {
    path.ends_with(META_EXTENSION)
}

#[must_use]
pub fn meta_path_for(asset_path: &Path) -> PathBuf {
    let mut os = asset_path.as_os_str().to_os_string();
    os.push(META_EXTENSION);
    PathBuf::from(os)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    pub generate_missing_meta: bool,
    pub validation_mode: ValidationMode,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            generate_missing_meta: false,
            validation_mode: ValidationMode::Dev,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetRecord {
    pub uid: AssetUid,
    pub kind: AssetKind,
    pub path: String,
    pub meta: AssetMeta,
    pub has_sidecar: bool,
    pub content_hash: [u8; 32],
}

#[derive(Debug, Default, Clone)]
pub struct AssetIndex {
    by_uid: BTreeMap<AssetUid, AssetRecord>,
    by_path: BTreeMap<String, AssetUid>,
    fallback_source_paths: BTreeMap<String, AssetUid>,
    diagnostics: Vec<ValidationIssue>,
}

impl AssetIndex {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn scan_directory(root: &Path, options: ScanOptions) -> Result<Self, AssetError> {
        if !root.exists() {
            return Err(AssetError::NotFound {
                reference: root.display().to_string(),
            });
        }

        let mut relative_files = Vec::new();
        collect_files_recursive(root, root, &mut relative_files)?;
        relative_files.sort();

        let mut index = Self::new();

        for rel_path in relative_files {
            if is_meta_path(&rel_path) {
                continue;
            }
            let full_path = root.join(&rel_path);
            let bytes = fs::read(&full_path).map_err(|err| AssetError::io(&rel_path, &err))?;
            let content_hash = *blake3::hash(&bytes).as_bytes();

            let sidecar_full = meta_path_for(&full_path);
            let sidecar_rel = format!("{rel_path}{META_EXTENSION}");

            let (meta, has_sidecar) = if sidecar_full.exists() {
                let raw_meta = fs::read_to_string(&sidecar_full)
                    .map_err(|err| AssetError::io(&sidecar_rel, &err))?;
                match AssetMeta::from_ron_str(&sidecar_rel, &raw_meta) {
                    Ok(meta) => (meta, true),
                    Err(err) => match options.validation_mode {
                        ValidationMode::ShipCook => return Err(err),
                        ValidationMode::Dev => {
                            index.diagnostics.push(ValidationIssue {
                                severity: ValidationSeverity::Warning,
                                uid: None,
                                path: sidecar_rel,
                                message: format!("corrupt meta sidecar, using fallback: {err}"),
                            });
                            (AssetMeta::deterministic_for_path(&rel_path), false)
                        }
                    },
                }
            } else if options.generate_missing_meta {
                let generated = AssetMeta::deterministic_for_path(&rel_path);
                let ron_text = generated.to_ron_pretty()?;
                fs::write(&sidecar_full, ron_text)
                    .map_err(|err| AssetError::io(&sidecar_rel, &err))?;
                (generated, true)
            } else {
                if options.validation_mode == ValidationMode::ShipCook {
                    index.diagnostics.push(ValidationIssue {
                        severity: ValidationSeverity::Error,
                        uid: None,
                        path: rel_path.clone(),
                        message: String::from("missing required .meta sidecar in ShipCook mode"),
                    });
                } else {
                    index.diagnostics.push(ValidationIssue {
                        severity: ValidationSeverity::Warning,
                        uid: None,
                        path: rel_path.clone(),
                        message: String::from(
                            "missing .meta sidecar, using deterministic fallback",
                        ),
                    });
                }
                (AssetMeta::deterministic_for_path(&rel_path), false)
            };

            let record = AssetRecord {
                uid: meta.uid,
                kind: meta.kind,
                path: rel_path,
                meta,
                has_sidecar,
                content_hash,
            };
            index.insert_record(record, options.validation_mode)?;
        }

        if options.validation_mode == ValidationMode::ShipCook {
            let errors: Vec<ValidationIssue> = index
                .diagnostics
                .iter()
                .filter(|issue| issue.severity == ValidationSeverity::Error)
                .cloned()
                .collect();
            if !errors.is_empty() {
                return Err(AssetError::ValidationFailed { issues: errors });
            }
        }

        Ok(index)
    }

    pub fn insert_record(
        &mut self,
        record: AssetRecord,
        mode: ValidationMode,
    ) -> Result<(), AssetError> {
        let normalized_path = normalize_asset_path(&record.path)?;
        if let Some(existing) = self.by_uid.get(&record.uid)
            && existing.path != normalized_path
        {
            let err = AssetError::DuplicateUid {
                uid: record.uid,
                first_path: existing.path.clone(),
                second_path: normalized_path.clone(),
            };
            match mode {
                ValidationMode::ShipCook => return Err(err),
                ValidationMode::Dev => {
                    self.diagnostics.push(ValidationIssue {
                        severity: ValidationSeverity::Error,
                        uid: Some(record.uid),
                        path: normalized_path,
                        message: err.to_string(),
                    });
                    return Ok(());
                }
            }
        }

        if let Ok(fallback_src) = normalize_asset_path(&record.meta.source_path)
            && fallback_src != normalized_path
        {
            self.fallback_source_paths
                .entry(fallback_src)
                .or_insert(record.uid);
        }

        self.by_path.insert(normalized_path.clone(), record.uid);
        let mut stored = record;
        stored.path = normalized_path;
        self.by_uid.insert(stored.uid, stored);
        Ok(())
    }

    #[must_use]
    pub fn get_by_uid(&self, uid: AssetUid) -> Option<&AssetRecord> {
        self.by_uid.get(&uid)
    }

    #[must_use]
    pub fn get_by_path(&self, raw_path: &str) -> Option<&AssetRecord> {
        let normalized = normalize_asset_path(raw_path).ok()?;
        if let Some(uid) = self.by_path.get(&normalized) {
            return self.by_uid.get(uid);
        }
        if let Some(uid) = self.fallback_source_paths.get(&normalized) {
            return self.by_uid.get(uid);
        }
        None
    }

    pub fn resolve(&self, reference: &AssetRef) -> Result<&AssetRecord, AssetError> {
        if let Some(uid) = reference.uid
            && let Some(record) = self.get_by_uid(uid)
        {
            return Ok(record);
        }
        if let Some(path) = &reference.path
            && let Some(record) = self.get_by_path(path)
        {
            return Ok(record);
        }
        Err(AssetError::NotFound {
            reference: reference.describe(),
        })
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_uid.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_uid.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &AssetRecord> {
        self.by_uid.values()
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[ValidationIssue] {
        &self.diagnostics
    }
}

fn collect_files_recursive(
    root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
) -> Result<(), AssetError> {
    let entries =
        fs::read_dir(dir).map_err(|err| AssetError::io(dir.display().to_string(), &err))?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| AssetError::io(dir.display().to_string(), &err))?;
        children.push(entry.path());
    }
    children.sort();

    for path in children {
        if path.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|err| AssetError::InvalidPath {
                    path: path.display().to_string(),
                    message: err.to_string(),
                })?;
            let normalized = normalize_asset_path(&rel.to_string_lossy())?;
            out.push(normalized);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{AssetIndex, AssetMeta, ScanOptions, meta_path_for};
    use crate::error::ValidationMode;
    use crate::uid::AssetRef;

    #[test]
    fn meta_roundtrip_and_unknown_field_rejection() {
        let mut meta = AssetMeta::deterministic_for_path("textures/hero.png");
        meta.import_settings
            .insert(String::from("srgb"), String::from("true"));
        let text = meta.to_ron_pretty().expect("meta should serialize");
        let parsed = AssetMeta::from_ron_str("textures/hero.png.meta", &text)
            .expect("meta should deserialize");
        assert_eq!(parsed, meta);

        let bad_ron = "(version: 1, uid: \"00000000000000000000000000000001\", kind: Texture, source_path: \"a.png\", extra_unknown: 123)";
        assert!(AssetMeta::from_ron_str("a.png.meta", bad_ron).is_err());
    }

    #[test]
    fn scan_resolves_renamed_asset_by_uid_and_generates_missing_meta() {
        let dir = tempfile::tempdir().expect("tempdir should create");
        let old_path = dir.path().join("textures/old_name.png");
        fs::create_dir_all(dir.path().join("textures")).expect("subdir should create");
        fs::write(&old_path, b"png-bytes").expect("write should succeed");

        let index1 = AssetIndex::scan_directory(
            dir.path(),
            ScanOptions {
                generate_missing_meta: true,
                validation_mode: ValidationMode::Dev,
            },
        )
        .expect("scan 1 should succeed");
        let record1 = index1
            .get_by_path("textures/old_name.png")
            .expect("old asset should exist");
        let stable_uid = record1.uid;
        assert!(meta_path_for(&old_path).exists());

        fs::create_dir_all(dir.path().join("art/renamed")).expect("new dir should create");
        let new_path = dir.path().join("art/renamed/new_name.png");
        fs::rename(&old_path, &new_path).expect("rename asset");
        fs::rename(meta_path_for(&old_path), meta_path_for(&new_path)).expect("rename meta");

        let index2 = AssetIndex::scan_directory(dir.path(), ScanOptions::default())
            .expect("scan 2 should succeed");
        let resolved = index2
            .resolve(&AssetRef::by_uid(stable_uid))
            .expect("uid must still resolve after move");
        assert_eq!(resolved.path, "art/renamed/new_name.png");
        let fallback = index2
            .resolve(&AssetRef::by_path("textures/old_name.png"))
            .expect("old source_path fallback should resolve");
        assert_eq!(fallback.uid, stable_uid);
    }
}

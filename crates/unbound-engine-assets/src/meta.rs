//! 分散式 `.meta` 文本边车序列化与启动期确定性内存索引。
//!
//! 每个源资产对应同目录 `<filename>.meta` RON 文本边车，记录稳定 [`AssetUid`]、
//! 导入参数与原路径兜底。改名或移动源资产并同步移动 `.meta` 时，内存索引自动
//! 将既有 `AssetUid` 绑定到新路径。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::{AssetError, ValidationIssue, ValidationMode, ValidationSeverity};
use crate::uid::{AssetKind, AssetRef, AssetUid, normalize_asset_path};

/// `.meta` 边车 Schema 当前版本号。
pub const META_SCHEMA_VERSION: u32 = 1;

/// `.meta` 边车文件后缀。
pub const META_EXTENSION: &str = ".meta";

/// 分散式 `.meta` 文本边车结构。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetMeta {
    /// Schema 版本号（必须等于 [`META_SCHEMA_VERSION`]）。
    pub version: u32,
    /// 资产全局唯一稳定标识。
    pub uid: AssetUid,
    /// 资产逻辑类型分类。
    pub kind: AssetKind,
    /// 生成或上次更新 `.meta` 时的规范化源路径（用于原路径兜底与移动检测）。
    pub source_path: String,
    /// 确定性有序的导入参数键值对（例如压缩模式、采样率等）。
    #[serde(default)]
    pub import_settings: BTreeMap<String, String>,
}

impl AssetMeta {
    /// 根据规范化相对路径确定性生成默认 [`AssetMeta`]。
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

    /// 将 `.meta` 序列化为可读的格式化 RON 文本。
    pub fn to_ron_pretty(&self) -> Result<String, AssetError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }

    /// 从 RON 文本严格解析 `.meta` 并校验版本号。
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

/// 判断给定相对路径是否为 `.meta` 边车文件。
#[must_use]
pub fn is_meta_path(path: &str) -> bool {
    path.ends_with(META_EXTENSION)
}

/// 返回指定源资产物理路径对应的 `.meta` 边车物理路径。
#[must_use]
pub fn meta_path_for(asset_path: &Path) -> PathBuf {
    let mut os = asset_path.as_os_str().to_os_string();
    os.push(META_EXTENSION);
    PathBuf::from(os)
}

/// 启动期扫描目录选项。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    /// 缺失 `.meta` 时是否自动确定性生成并写回磁盘。
    pub generate_missing_meta: bool,
    /// 校验模式（开发态降级或发布态严苛门禁）。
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

/// 内存索引中单条资产记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetRecord {
    /// 稳定 `AssetUid`。
    pub uid: AssetUid,
    /// 资产分类。
    pub kind: AssetKind,
    /// 当前物理相对路径（资产移动后更新为新路径）。
    pub path: String,
    /// 关联的 `.meta` 元数据。
    pub meta: AssetMeta,
    /// 是否存在实际 `.meta` 边车（`false` 表示缺失 `.meta` 走内存确定性兜底）。
    pub has_sidecar: bool,
    /// 当前文件字节的 `BLAKE3` 哈希值（用于热重载空保存跳过）。
    pub content_hash: [u8; 32],
}

/// 确定性内存资产索引（内部全部采用 `BTreeMap`）。
#[derive(Debug, Default, Clone)]
pub struct AssetIndex {
    by_uid: BTreeMap<AssetUid, AssetRecord>,
    by_path: BTreeMap<String, AssetUid>,
    fallback_source_paths: BTreeMap<String, AssetUid>,
    diagnostics: Vec<ValidationIssue>,
}

impl AssetIndex {
    /// 创建空索引。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 扫描源资产目录并确定性构建内存索引。
    ///
    /// 目录遍历结果先排序再处理，确保跨操作系统与文件系统顺序完全一致。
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

    /// 手动插入单条记录（供 Ship VFS 或内存测试构建索引使用）。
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

    /// 通过稳定 [`AssetUid`] 查询记录。
    #[must_use]
    pub fn get_by_uid(&self, uid: AssetUid) -> Option<&AssetRecord> {
        self.by_uid.get(&uid)
    }

    /// 通过规范化相对路径查询记录（支持当前路径或 `.meta` 登记的原路径兜底）。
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

    /// 解析 [`AssetRef`]：优先按 `uid` 命中，未命中时回退至 `path`。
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

    /// 返回索引内已登记的资产数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_uid.len()
    }

    /// 判断索引是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_uid.is_empty()
    }

    /// 按确定性 `AssetUid` 升序遍历所有资产记录。
    pub fn iter(&self) -> impl Iterator<Item = &AssetRecord> {
        self.by_uid.values()
    }

    /// 返回扫描或校验期间收集到的诊断信息。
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

        // 模拟资产改名并移动目录，边车随行。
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
        // 原路径兜底同样可定位到移动后的资产。
        let fallback = index2
            .resolve(&AssetRef::by_path("textures/old_name.png"))
            .expect("old source_path fallback should resolve");
        assert_eq!(fallback.uid, stable_uid);
    }
}

//! Dev / Ship 双模资产源抽象、离线 Cook 打包器、统一校验器与只读 VFS 实现。
//!
//! - **Dev 模式**（[`DevFsSource`]）：直读源目录，基于 `BLAKE3` 确定性快照检测文件变更。
//! - **Ship 模式**（[`ShipVfsSource`]）：读取离线 [`cook_directory`] 产出的 `.ubpk` 只读包，
//!   运行时零源路径硬编码，单条目 `CRC32` 完整性校验，且同一目录两次 Cook 逐字节一致。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use crate::error::{AssetError, ValidationIssue, ValidationMode, ValidationSeverity};
use crate::loader::{
    AssetLoader, AudioAssetLoader, GltfAssetLoader, ImageAssetLoader, TextAssetLoader,
};
use crate::meta::{AssetIndex, AssetMeta, AssetRecord, META_SCHEMA_VERSION, ScanOptions};
use crate::scene::{
    PrefabAsset, PrefabAssetLoader, PrefabResolver, SceneAsset, SceneAssetLoader, resolve_scene,
};
use crate::uid::{AssetKind, AssetRef, AssetUid, normalize_asset_path};

/// Ship Cook 二进制包魔数头。
pub const COOK_PACK_MAGIC: &[u8; 4] = b"UBPK";

/// Ship Cook 二进制包当前格式版本号。
pub const COOK_PACK_VERSION: u32 = 1;

/// 资产管线运行模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipelineMode {
    /// 开发期直读源目录并支持热重载。
    Dev,
    /// 发布期只读 VFS 打包模式。
    Ship,
}

/// 统一底层资产读取源抽象（Dev 直读与 Ship VFS 共用）。
pub trait AssetSource: Send + Sync {
    /// 返回当前运行模式。
    fn mode(&self) -> PipelineMode;

    /// 返回只读内存资产索引。
    fn index(&self) -> &AssetIndex;

    /// 按规范化相对路径读取原始资产字节。
    fn read_bytes(&self, normalized_path: &str) -> Result<Vec<u8>, AssetError>;

    /// 按稳定 [`AssetUid`] 读取原始资产字节（运行时零源路径硬编码）。
    fn read_bytes_by_uid(&self, uid: AssetUid) -> Result<Vec<u8>, AssetError> {
        let record = self
            .index()
            .get_by_uid(uid)
            .ok_or_else(|| AssetError::NotFound {
                reference: format!("uid:{uid}"),
            })?;
        self.read_bytes(&record.path)
    }

    /// 刷新底层索引并返回发生字节变更的规范化相对路径列表。
    ///
    /// Dev 模式通过 `BLAKE3` 内容哈希比对精确跳过空保存；Ship 模式固定返回空列表。
    fn refresh_changed_paths(&mut self) -> Result<Vec<String>, AssetError>;
}

/// 开发模式文件系统资产源。
#[derive(Debug)]
pub struct DevFsSource {
    root: PathBuf,
    scan_options: ScanOptions,
    index: AssetIndex,
    file_hashes: BTreeMap<String, [u8; 32]>,
}

impl DevFsSource {
    /// 打开源资产目录并执行初始扫描。
    pub fn open(root: impl AsRef<Path>, scan_options: ScanOptions) -> Result<Self, AssetError> {
        let root_buf = root.as_ref().to_path_buf();
        let index = AssetIndex::scan_directory(&root_buf, scan_options)?;
        let mut file_hashes = BTreeMap::new();
        for record in index.iter() {
            file_hashes.insert(record.path.clone(), record.content_hash);
        }
        Ok(Self {
            root: root_buf,
            scan_options,
            index,
            file_hashes,
        })
    }

    /// 返回当前源目录根路径。
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl AssetSource for DevFsSource {
    fn mode(&self) -> PipelineMode {
        PipelineMode::Dev
    }

    fn index(&self) -> &AssetIndex {
        &self.index
    }

    fn read_bytes(&self, normalized_path: &str) -> Result<Vec<u8>, AssetError> {
        let clean = normalize_asset_path(normalized_path)?;
        let full = self.root.join(&clean);
        if !full.exists() {
            return Err(AssetError::NotFound { reference: clean });
        }
        fs::read(&full).map_err(|err| AssetError::io(&clean, &err))
    }

    fn refresh_changed_paths(&mut self) -> Result<Vec<String>, AssetError> {
        let new_index = AssetIndex::scan_directory(&self.root, self.scan_options)?;
        let mut changed = Vec::new();
        let mut new_hashes = BTreeMap::new();

        for record in new_index.iter() {
            new_hashes.insert(record.path.clone(), record.content_hash);
            let old_hash = self.file_hashes.get(&record.path);
            if old_hash != Some(&record.content_hash) {
                changed.push(record.path.clone());
            }
        }

        changed.sort();
        changed.dedup();
        self.index = new_index;
        self.file_hashes = new_hashes;
        Ok(changed)
    }
}

/// 离线 Cook 打包选项。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CookOptions {
    /// 是否在缺失 `.meta` 时允许确定性生成（默认 `false`，`ShipCook` 严苛模式要求 `.meta` 齐全）。
    pub allow_missing_meta: bool,
}

/// 离线 Cook 打包结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookReport {
    /// 打包进 `.ubpk` 的资产总数。
    pub asset_count: usize,
    /// 生成包文件的总字节数。
    pub total_bytes: usize,
    /// 整个 `.ubpk` 文件的 `BLAKE3` 哈希（用于验证确定性构建）。
    pub archive_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CookManifest {
    version: u32,
    entries: Vec<CookEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CookEntry {
    uid: AssetUid,
    kind: AssetKind,
    path: String,
    source_path: String,
    offset: u64,
    length: u64,
    crc32: u32,
    blake3_hex: String,
    #[serde(default)]
    import_settings: BTreeMap<String, String>,
}

struct DirectoryPrefabResolver<'a> {
    root: &'a Path,
    index: &'a AssetIndex,
}

impl PrefabResolver for DirectoryPrefabResolver<'_> {
    fn resolve_prefab(
        &mut self,
        reference: &AssetRef,
    ) -> Result<(AssetUid, String, PrefabAsset), AssetError> {
        let record = self.index.resolve(reference)?;
        let full = self.root.join(&record.path);
        let bytes = fs::read(&full).map_err(|err| AssetError::io(&record.path, &err))?;
        let prefab = PrefabAssetLoader.load(&bytes, &record.meta)?;
        Ok((record.uid, record.path.clone(), prefab))
    }
}

fn validate_record_payload(record: &AssetRecord, bytes: &[u8]) -> Result<(), AssetError> {
    match record.kind {
        AssetKind::Scene => {
            SceneAssetLoader.load(bytes, &record.meta)?;
        }
        AssetKind::Prefab => {
            PrefabAssetLoader.load(bytes, &record.meta)?;
        }
        AssetKind::Texture => {
            ImageAssetLoader.load(bytes, &record.meta)?;
        }
        AssetKind::Audio => {
            AudioAssetLoader.load(bytes, &record.meta)?;
        }
        AssetKind::Gltf => {
            GltfAssetLoader.load(bytes, &record.meta)?;
        }
        AssetKind::RonData => {
            let text = TextAssetLoader.load(bytes, &record.meta)?;
            ron::from_str::<IgnoredAny>(&text.text).map_err(|err| AssetError::Deserialize {
                path: record.path.clone(),
                message: err.to_string(),
            })?;
        }
        AssetKind::Binary => {}
    }
    Ok(())
}

fn validate_indexed_assets(
    root: &Path,
    index: &AssetIndex,
    mode: ValidationMode,
    issues: &mut Vec<ValidationIssue>,
) {
    let mut parsed_scenes: Vec<(&AssetRecord, SceneAsset)> = Vec::new();

    for record in index.iter() {
        let full = root.join(&record.path);
        let bytes = match fs::read(&full) {
            Ok(data) => data,
            Err(err) => {
                issues.push(ValidationIssue {
                    severity: ValidationSeverity::Error,
                    uid: Some(record.uid),
                    path: record.path.clone(),
                    message: AssetError::io(&record.path, &err).to_string(),
                });
                continue;
            }
        };

        if record.kind == AssetKind::Scene {
            match SceneAssetLoader.load(&bytes, &record.meta) {
                Ok(scene) => parsed_scenes.push((record, scene)),
                Err(err) => issues.push(ValidationIssue {
                    severity: ValidationSeverity::Error,
                    uid: Some(record.uid),
                    path: record.path.clone(),
                    message: err.to_string(),
                }),
            }
        } else if let Err(err) = validate_record_payload(record, &bytes) {
            issues.push(ValidationIssue {
                severity: ValidationSeverity::Error,
                uid: Some(record.uid),
                path: record.path.clone(),
                message: err.to_string(),
            });
        }
    }

    for (record, scene) in parsed_scenes {
        let mut resolver = DirectoryPrefabResolver { root, index };
        match resolve_scene(&scene, &mut resolver, mode) {
            Ok(resolved) => issues.extend(resolved.warnings),
            Err(err) => issues.push(ValidationIssue {
                severity: ValidationSeverity::Error,
                uid: Some(record.uid),
                path: record.path.clone(),
                message: err.to_string(),
            }),
        }
    }
}

/// 对源资产目录执行一次性全量静态与引用校验（收集全部错误，不在首个问题处提前中止）。
///
/// - [`ValidationMode::Dev`]：返回全部告警与错误列表，不阻塞开发态运行；
/// - [`ValidationMode::ShipCook`]：将缺失/损坏 `.meta`、重复 `AssetUid`、损坏载荷、非法 UTF-8、
///   循环 Prefab、缺失引用及孤儿 `LocalId` 覆写全部汇总为 [`AssetError::ValidationFailed`]。
pub fn validate_asset_directory(
    root: &Path,
    mode: ValidationMode,
) -> Result<Vec<ValidationIssue>, AssetError> {
    let index = AssetIndex::scan_directory(
        root,
        ScanOptions {
            generate_missing_meta: false,
            validation_mode: ValidationMode::Dev,
        },
    )?;

    let mut issues: Vec<ValidationIssue> = index
        .diagnostics()
        .iter()
        .cloned()
        .map(|mut issue| {
            if mode == ValidationMode::ShipCook {
                issue.severity = ValidationSeverity::Error;
            }
            issue
        })
        .collect();

    validate_indexed_assets(root, &index, mode, &mut issues);

    if mode == ValidationMode::ShipCook {
        let errors: Vec<ValidationIssue> = issues
            .into_iter()
            .filter(|issue| issue.severity == ValidationSeverity::Error)
            .collect();
        if !errors.is_empty() {
            return Err(AssetError::ValidationFailed { issues: errors });
        }
        return Ok(Vec::new());
    }

    Ok(issues)
}

/// 将源资产目录离线 Cook 打包为确定性只读 `.ubpk` 归档文件。
pub fn cook_directory(
    source_root: &Path,
    output_pak: &Path,
    options: CookOptions,
) -> Result<CookReport, AssetError> {
    let bytes = cook_directory_to_bytes(source_root, options)?;
    if let Some(parent) = output_pak.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| AssetError::io(parent.display().to_string(), &err))?;
    }
    fs::write(output_pak, &bytes)
        .map_err(|err| AssetError::io(output_pak.display().to_string(), &err))?;
    let archive_blake3 = *blake3::hash(&bytes).as_bytes();
    let vfs = ShipVfsSource::from_bytes(bytes.clone())?;
    Ok(CookReport {
        asset_count: vfs.index().len(),
        total_bytes: bytes.len(),
        archive_blake3,
    })
}

/// 将源资产目录离线 Cook 打包为内存中的确定性 `.ubpk` 字节流。
pub fn cook_directory_to_bytes(
    source_root: &Path,
    options: CookOptions,
) -> Result<Vec<u8>, AssetError> {
    let validation_mode = if options.allow_missing_meta {
        ValidationMode::Dev
    } else {
        ValidationMode::ShipCook
    };
    let scan_options = ScanOptions {
        generate_missing_meta: false,
        validation_mode,
    };
    let index = AssetIndex::scan_directory(source_root, scan_options)?;

    if validation_mode == ValidationMode::ShipCook {
        let mut issues = Vec::new();
        validate_indexed_assets(source_root, &index, ValidationMode::ShipCook, &mut issues);
        let errors: Vec<ValidationIssue> = issues
            .into_iter()
            .filter(|issue| issue.severity == ValidationSeverity::Error)
            .collect();
        if !errors.is_empty() {
            return Err(AssetError::ValidationFailed { issues: errors });
        }
    }

    // 按稳定 UID 升序收集所有资产，确保打包结果 100% 确定性。
    let mut entries = Vec::with_capacity(index.len());
    let mut blob = Vec::new();

    for record in index.iter() {
        let full = source_root.join(&record.path);
        let payload = fs::read(&full).map_err(|err| AssetError::io(&record.path, &err))?;
        let offset = blob.len() as u64;
        let length = payload.len() as u64;
        let crc32 = crc32fast::hash(&payload);
        let blake3_hex = blake3::hash(&payload).to_hex().to_string();

        entries.push(CookEntry {
            uid: record.uid,
            kind: record.kind,
            path: record.path.clone(),
            source_path: record.meta.source_path.clone(),
            offset,
            length,
            crc32,
            blake3_hex,
            import_settings: record.meta.import_settings.clone(),
        });
        blob.extend_from_slice(&payload);
    }

    let manifest = CookManifest {
        version: COOK_PACK_VERSION,
        entries,
    };
    let manifest_ron = ron::to_string(&manifest).map_err(|err| AssetError::Serialize {
        message: err.to_string(),
    })?;
    let manifest_bytes = manifest_ron.as_bytes();
    let manifest_crc = crc32fast::hash(manifest_bytes);

    let mut archive = Vec::with_capacity(20 + manifest_bytes.len() + blob.len());
    archive.extend_from_slice(COOK_PACK_MAGIC);
    archive.extend_from_slice(&COOK_PACK_VERSION.to_le_bytes());
    archive.extend_from_slice(&(manifest_bytes.len() as u64).to_le_bytes());
    archive.extend_from_slice(&manifest_crc.to_le_bytes());
    archive.extend_from_slice(manifest_bytes);
    archive.extend_from_slice(&blob);
    Ok(archive)
}

#[derive(Debug, Clone)]
struct VfsSlice {
    offset: usize,
    length: usize,
    crc32: u32,
}

/// 发布模式只读 VFS 资产源。
#[derive(Debug)]
pub struct ShipVfsSource {
    index: AssetIndex,
    slices_by_uid: BTreeMap<AssetUid, VfsSlice>,
    blob: Vec<u8>,
}

impl ShipVfsSource {
    /// 从 `.ubpk` 文件路径加载只读 VFS。
    pub fn from_file(pak_path: impl AsRef<Path>) -> Result<Self, AssetError> {
        let path = pak_path.as_ref();
        let bytes =
            fs::read(path).map_err(|err| AssetError::io(path.display().to_string(), &err))?;
        Self::from_bytes(bytes)
    }

    /// 从内存中的 `.ubpk` 字节流加载并校验只读 VFS。
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, AssetError> {
        if bytes.len() < 20 {
            return Err(AssetError::InvalidCookArchive {
                message: String::from("archive shorter than 20-byte header"),
            });
        }
        if &bytes[0..4] != COOK_PACK_MAGIC {
            return Err(AssetError::InvalidCookArchive {
                message: String::from("invalid archive magic header"),
            });
        }

        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != COOK_PACK_VERSION {
            return Err(AssetError::UnsupportedSchemaVersion {
                kind: "cook-archive",
                expected: COOK_PACK_VERSION,
                found: version,
            });
        }

        let manifest_len_u64 = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let manifest_len =
            usize::try_from(manifest_len_u64).map_err(|_| AssetError::InvalidCookArchive {
                message: String::from("manifest length overflows usize"),
            })?;
        let manifest_crc = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);

        let manifest_end =
            20_usize
                .checked_add(manifest_len)
                .ok_or_else(|| AssetError::InvalidCookArchive {
                    message: String::from("manifest end offset overflow"),
                })?;
        if manifest_end > bytes.len() {
            return Err(AssetError::InvalidCookArchive {
                message: String::from("manifest extends beyond archive bounds"),
            });
        }

        let manifest_bytes = &bytes[20..manifest_end];
        let actual_manifest_crc = crc32fast::hash(manifest_bytes);
        if actual_manifest_crc != manifest_crc {
            return Err(AssetError::ChecksumMismatch {
                path: String::from("<manifest>"),
                expected: manifest_crc,
                actual: actual_manifest_crc,
            });
        }

        let manifest_str =
            std::str::from_utf8(manifest_bytes).map_err(|err| AssetError::InvalidCookArchive {
                message: format!("manifest is not valid UTF-8: {err}"),
            })?;
        let manifest: CookManifest =
            ron::from_str(manifest_str).map_err(|err| AssetError::InvalidCookArchive {
                message: format!("failed to parse cook manifest: {err}"),
            })?;
        if manifest.version != COOK_PACK_VERSION {
            return Err(AssetError::UnsupportedSchemaVersion {
                kind: "cook-manifest",
                expected: COOK_PACK_VERSION,
                found: manifest.version,
            });
        }

        let blob = bytes[manifest_end..].to_vec();
        let mut index = AssetIndex::new();
        let mut slices_by_uid = BTreeMap::new();

        for entry in manifest.entries {
            let offset =
                usize::try_from(entry.offset).map_err(|_| AssetError::InvalidCookArchive {
                    message: format!("entry `{}` offset overflows usize", entry.path),
                })?;
            let length =
                usize::try_from(entry.length).map_err(|_| AssetError::InvalidCookArchive {
                    message: format!("entry `{}` length overflows usize", entry.path),
                })?;
            let end = offset
                .checked_add(length)
                .ok_or_else(|| AssetError::InvalidCookArchive {
                    message: format!("entry `{}` range overflow", entry.path),
                })?;
            if end > blob.len() {
                return Err(AssetError::InvalidCookArchive {
                    message: format!("entry `{}` exceeds archive blob length", entry.path),
                });
            }

            let content_hash = decode_blake3_hex(&entry.blake3_hex, &entry.path)?;
            let meta = AssetMeta {
                version: META_SCHEMA_VERSION,
                uid: entry.uid,
                kind: entry.kind,
                source_path: entry.source_path,
                import_settings: entry.import_settings,
            };
            let record = AssetRecord {
                uid: entry.uid,
                kind: entry.kind,
                path: entry.path,
                meta,
                has_sidecar: true,
                content_hash,
            };
            index.insert_record(record, ValidationMode::ShipCook)?;
            slices_by_uid.insert(
                entry.uid,
                VfsSlice {
                    offset,
                    length,
                    crc32: entry.crc32,
                },
            );
        }

        Ok(Self {
            index,
            slices_by_uid,
            blob,
        })
    }

    fn read_slice(&self, uid: AssetUid, path: &str) -> Result<Vec<u8>, AssetError> {
        let slice = self
            .slices_by_uid
            .get(&uid)
            .ok_or_else(|| AssetError::NotFound {
                reference: format!("uid:{uid}"),
            })?;
        let end = slice.offset + slice.length;
        let data =
            self.blob
                .get(slice.offset..end)
                .ok_or_else(|| AssetError::InvalidCookArchive {
                    message: format!("corrupt slice bounds for `{path}`"),
                })?;
        let actual_crc = crc32fast::hash(data);
        if actual_crc != slice.crc32 {
            return Err(AssetError::ChecksumMismatch {
                path: path.to_owned(),
                expected: slice.crc32,
                actual: actual_crc,
            });
        }
        Ok(data.to_vec())
    }
}

impl AssetSource for ShipVfsSource {
    fn mode(&self) -> PipelineMode {
        PipelineMode::Ship
    }

    fn index(&self) -> &AssetIndex {
        &self.index
    }

    fn read_bytes(&self, normalized_path: &str) -> Result<Vec<u8>, AssetError> {
        let record =
            self.index
                .get_by_path(normalized_path)
                .ok_or_else(|| AssetError::NotFound {
                    reference: normalized_path.to_owned(),
                })?;
        self.read_slice(record.uid, &record.path)
    }

    fn read_bytes_by_uid(&self, uid: AssetUid) -> Result<Vec<u8>, AssetError> {
        let record = self
            .index
            .get_by_uid(uid)
            .ok_or_else(|| AssetError::NotFound {
                reference: format!("uid:{uid}"),
            })?;
        self.read_slice(uid, &record.path)
    }

    fn refresh_changed_paths(&mut self) -> Result<Vec<String>, AssetError> {
        Ok(Vec::new())
    }
}

fn decode_blake3_hex(hex: &str, path: &str) -> Result<[u8; 32], AssetError> {
    if !hex.is_ascii() || hex.len() != 64 {
        return Err(AssetError::InvalidCookArchive {
            message: format!("invalid blake3 hex length for `{path}`"),
        });
    }
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let pair = &hex[idx * 2..idx * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|err| AssetError::InvalidCookArchive {
            message: format!("invalid blake3 hex byte for `{path}`: {err}"),
        })?;
    }
    Ok(out)
}

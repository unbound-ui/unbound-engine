//! Dev / Ship 双模资产源抽象、离线 Cook 打包器、统一校验器与只读 VFS 实现。
//!
//! - **Dev 模式**（[`DevFsSource`]）：直读源目录，基于 `BLAKE3` 确定性快照检测文件变更。
//! - **Ship 模式**（[`ShipVfsSource`]）：读取离线 [`cook_directory`] 产出的 `.ubpk` 只读包，
//!   运行时零源路径硬编码，单条目 `CRC32` 完整性校验，且同一目录两次 Cook 逐字节一致。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use ron::ser::PrettyConfig;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use crate::dep_graph::AssetDependencyGraph;
use crate::error::{AssetError, ValidationIssue, ValidationMode, ValidationSeverity};
use crate::loader::{
    AssetLoader, AudioAssetLoader, EnvironmentImageAssetLoader, GltfAssetLoader, ImageAssetLoader,
    LightProbeVolumeBlobAssetLoader, TextAssetLoader,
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

const COOK_PACK_HEADER_LEN: usize = 20;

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

/// Deterministic per-asset decision status during incremental `ShipCook`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CookEntryStatus {
    /// Newly added asset requiring full validation and packing.
    Added,
    /// Asset whose BLAKE3 digest, path, kind, or import settings changed.
    Rebuilt,
    /// Asset whose own bytes are unchanged but was transitively invalidated by a dependency.
    DependencyInvalidated,
    /// Unchanged asset with matching BLAKE3/metadata and no upstream invalidation.
    SkippedUnchanged,
}

/// Deterministic per-asset entry summary in [`CookReport`] and [`IncrementalCookPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookReportEntry {
    /// Stable asset unique identifier.
    pub uid: AssetUid,
    /// Logical asset category.
    pub kind: AssetKind,
    /// Normalized relative asset path.
    pub path: String,
    /// 64-character lowercase hexadecimal BLAKE3 digest of the payload.
    pub blake3_hex: String,
    /// Payload size in bytes.
    pub byte_len: u64,
    /// Incremental cook status for this asset.
    pub status: CookEntryStatus,
}

/// Deterministic incremental `ShipCook` plan backed by BLAKE3 digests and reverse invalidation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncrementalCookPlan {
    /// Assets that must be validated and repacked, sorted by `(path, uid)`.
    pub to_cook: Vec<CookReportEntry>,
    /// Unchanged assets that can be reused directly from the baseline archive, sorted by `(path, uid)`.
    pub skipped_unchanged: Vec<CookReportEntry>,
    /// Asset UIDs present in the baseline `.ubpk` that have been removed, sorted ascending.
    pub removed: Vec<AssetUid>,
}

impl IncrementalCookPlan {
    /// Returns `true` when no assets need cooking and none were removed.
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.to_cook.is_empty() && self.removed.is_empty()
    }

    /// Serializes the plan into byte-deterministic pretty RON text.
    pub fn to_deterministic_ron(&self) -> Result<String, AssetError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }
}

/// Deterministic offline cook report (contains no wall-clock timing fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookReport {
    /// 打包进 `.ubpk` 的资产总数。
    pub asset_count: usize,
    /// 生成包文件的总字节数。
    pub total_bytes: usize,
    /// 整个 `.ubpk` 文件的 `BLAKE3` 哈希（用于验证确定性构建）。
    pub archive_blake3: [u8; 32],
    /// Number of assets validated and cooked (`Added` + `Rebuilt` + `DependencyInvalidated`).
    pub cooked_count: usize,
    /// Number of unchanged assets skipped via BLAKE3 digest match and reused from baseline.
    pub skipped_unchanged_count: usize,
    /// Number of baseline assets removed in this cook.
    pub removed_count: usize,
    /// Deterministic per-asset cook status entries sorted by `(path, uid)`.
    pub entries: Vec<CookReportEntry>,
}

impl CookReport {
    /// Serializes the report into byte-deterministic pretty RON text (no wall-clock jitter).
    pub fn to_deterministic_ron(&self) -> Result<String, AssetError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }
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
            if AssetKind::is_environment_map_path(&record.path) {
                EnvironmentImageAssetLoader.load(bytes, &record.meta)?;
            } else {
                ImageAssetLoader.load(bytes, &record.meta)?;
            }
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
        AssetKind::Binary => {
            if AssetKind::is_light_probe_volume_path(&record.path) {
                LightProbeVolumeBlobAssetLoader.load(bytes, &record.meta)?;
            }
        }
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
    let mut dep_graph = AssetDependencyGraph::new();

    for record in index.iter() {
        dep_graph.register_node(record.uid);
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
                Ok(scene) => {
                    for inst in &scene.prefab_instances {
                        if let Ok(target) = index.resolve(&inst.prefab) {
                            dep_graph.add_dependency(record.uid, target.uid);
                        }
                    }
                    parsed_scenes.push((record, scene));
                }
                Err(err) => issues.push(ValidationIssue {
                    severity: ValidationSeverity::Error,
                    uid: Some(record.uid),
                    path: record.path.clone(),
                    message: err.to_string(),
                }),
            }
        } else if record.kind == AssetKind::Prefab {
            match PrefabAssetLoader.load(&bytes, &record.meta) {
                Ok(prefab) => {
                    for nested in &prefab.nested_prefabs {
                        if let Ok(target) = index.resolve(&nested.prefab) {
                            dep_graph.add_dependency(record.uid, target.uid);
                        }
                    }
                }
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

    let mut scene_reported_cycle = false;
    for (record, scene) in parsed_scenes {
        let mut resolver = DirectoryPrefabResolver { root, index };
        match resolve_scene(&scene, &mut resolver, mode) {
            Ok(resolved) => issues.extend(resolved.warnings),
            Err(err) => {
                if matches!(err, AssetError::PrefabCycle { .. }) {
                    scene_reported_cycle = true;
                }
                issues.push(ValidationIssue {
                    severity: ValidationSeverity::Error,
                    uid: Some(record.uid),
                    path: record.path.clone(),
                    message: err.to_string(),
                });
            }
        }
    }

    // Also intercept isolated prefab dependency cycles not referenced by any scene.
    if !scene_reported_cycle && let Some(chain) = dep_graph.detect_cycle() {
        let head_uid = chain.first().copied();
        let head_path = head_uid
            .and_then(|uid| index.get_by_uid(uid))
            .map_or_else(|| String::from("<dependency-graph>"), |r| r.path.clone());
        issues.push(ValidationIssue {
            severity: ValidationSeverity::Error,
            uid: head_uid,
            path: head_path,
            message: AssetError::DependencyCycle { chain }.to_string(),
        });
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
    let parsed = parse_ubpk_archive(&bytes)?;
    let mut entries: Vec<CookReportEntry> = parsed
        .entries
        .iter()
        .map(|entry| CookReportEntry {
            uid: entry.uid,
            kind: entry.kind,
            path: entry.path.clone(),
            blake3_hex: encode_blake3_hex(&entry.content_hash),
            byte_len: entry.length as u64,
            status: CookEntryStatus::Added,
        })
        .collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));
    let asset_count = entries.len();
    Ok(CookReport {
        asset_count,
        total_bytes: bytes.len(),
        archive_blake3: parsed.archive_blake3,
        cooked_count: asset_count,
        skipped_unchanged_count: 0,
        removed_count: 0,
        entries,
    })
}

/// Computes a deterministic incremental `ShipCook` plan using BLAKE3 digests and reverse invalidation.
///
/// - When `previous_ubpk` is provided, the baseline archive is fully validated first.
/// - Any direct change (added, content BLAKE3, path, kind, or import settings) transitively
///   invalidates downstream dependents; unaffected assets are marked [`CookEntryStatus::SkippedUnchanged`].
/// - Missing/corrupt `.meta`, duplicate `AssetUid`, or dependency cycles return a structured [`AssetError`].
pub fn plan_incremental_ship_cook(
    source_root: &Path,
    previous_ubpk: Option<&[u8]>,
    options: CookOptions,
) -> Result<IncrementalCookPlan, AssetError> {
    let prepared = prepare_incremental_cook(source_root, previous_ubpk, options)?;
    Ok(prepared.plan)
}

/// Executes an incremental `ShipCook`, reusing unchanged baseline entries and returning deterministic `.ubpk` bytes and [`CookReport`].
///
/// - Entries marked [`CookEntryStatus::SkippedUnchanged`] reuse validated baseline payload bytes and CRC32.
/// - Entries marked `Added`, `Rebuilt`, or `DependencyInvalidated` undergo full `ShipCook` validation.
/// - Output `.ubpk` bytes are byte-for-byte identical to full [`cook_directory_to_bytes`],
///   and [`CookReport`] omits wall-clock timing for byte-level determinism.
pub fn cook_directory_incremental_to_bytes(
    source_root: &Path,
    previous_ubpk: Option<&[u8]>,
    options: CookOptions,
) -> Result<(Vec<u8>, CookReport), AssetError> {
    let prepared = prepare_incremental_cook(source_root, previous_ubpk, options)?;
    let validation_mode = if options.allow_missing_meta {
        ValidationMode::Dev
    } else {
        ValidationMode::ShipCook
    };

    if validation_mode == ValidationMode::ShipCook {
        let mut issues = Vec::new();
        let mut scenes_to_validate: Vec<(&AssetRecord, SceneAsset)> = Vec::new();
        for record in prepared.index.iter() {
            let status = prepared
                .status_by_uid
                .get(&record.uid)
                .copied()
                .unwrap_or(CookEntryStatus::Added);
            if status == CookEntryStatus::SkippedUnchanged {
                continue;
            }
            let full = source_root.join(&record.path);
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
                    Ok(scene) => scenes_to_validate.push((record, scene)),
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

        for (record, scene) in scenes_to_validate {
            let mut resolver = DirectoryPrefabResolver {
                root: source_root,
                index: &prepared.index,
            };
            match resolve_scene(&scene, &mut resolver, ValidationMode::ShipCook) {
                Ok(resolved) => issues.extend(resolved.warnings),
                Err(err) => issues.push(ValidationIssue {
                    severity: ValidationSeverity::Error,
                    uid: Some(record.uid),
                    path: record.path.clone(),
                    message: err.to_string(),
                }),
            }
        }

        let errors: Vec<ValidationIssue> = issues
            .into_iter()
            .filter(|issue| issue.severity == ValidationSeverity::Error)
            .collect();
        if !errors.is_empty() {
            return Err(AssetError::ValidationFailed { issues: errors });
        }
    }

    let prev_blob = prepared
        .previous
        .as_ref()
        .and_then(|parsed| previous_ubpk.map(|raw| &raw[parsed.manifest_end..]));

    let mut prev_entries_by_uid: BTreeMap<AssetUid, &ValidatedCookEntry> = BTreeMap::new();
    if let Some(prev) = &prepared.previous {
        for entry in &prev.entries {
            prev_entries_by_uid.insert(entry.uid, entry);
        }
    }

    let mut entries = Vec::with_capacity(prepared.index.len());
    let mut blob = Vec::new();
    let mut report_entries = Vec::with_capacity(prepared.index.len());

    for record in prepared.index.iter() {
        let status = prepared
            .status_by_uid
            .get(&record.uid)
            .copied()
            .unwrap_or(CookEntryStatus::Added);

        let (payload, crc32, blake3_hex) = if status == CookEntryStatus::SkippedUnchanged
            && let Some(prev_entry) = prev_entries_by_uid.get(&record.uid)
            && let Some(prev_blob_slice) = prev_blob
            && let Some(reused) =
                prev_blob_slice.get(prev_entry.offset..prev_entry.offset + prev_entry.length)
        {
            (
                reused.to_vec(),
                prev_entry.crc32,
                encode_blake3_hex(&prev_entry.content_hash),
            )
        } else {
            let full = source_root.join(&record.path);
            let data = fs::read(&full).map_err(|err| AssetError::io(&record.path, &err))?;
            let crc = crc32fast::hash(&data);
            let digest_hex = blake3::hash(&data).to_hex().to_string();
            (data, crc, digest_hex)
        };

        let offset = blob.len() as u64;
        let length = payload.len() as u64;
        entries.push(CookEntry {
            uid: record.uid,
            kind: record.kind,
            path: record.path.clone(),
            source_path: record.meta.source_path.clone(),
            offset,
            length,
            crc32,
            blake3_hex: blake3_hex.clone(),
            import_settings: record.meta.import_settings.clone(),
        });
        report_entries.push(CookReportEntry {
            uid: record.uid,
            kind: record.kind,
            path: record.path.clone(),
            blake3_hex,
            byte_len: length,
            status,
        });
        blob.extend_from_slice(&payload);
    }

    let archive = encode_ubpk_archive(entries, &blob)?;
    let archive_blake3 = *blake3::hash(&archive).as_bytes();
    report_entries.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));
    let skipped_unchanged_count = report_entries
        .iter()
        .filter(|entry| entry.status == CookEntryStatus::SkippedUnchanged)
        .count();
    let cooked_count = report_entries.len().saturating_sub(skipped_unchanged_count);
    let report = CookReport {
        asset_count: report_entries.len(),
        total_bytes: archive.len(),
        archive_blake3,
        cooked_count,
        skipped_unchanged_count,
        removed_count: prepared.plan.removed.len(),
        entries: report_entries,
    };

    Ok((archive, report))
}

/// Executes an incremental `ShipCook` and writes the deterministic `.ubpk` archive to disk.
pub fn cook_directory_incremental(
    source_root: &Path,
    output_pak: &Path,
    previous_pak: Option<&Path>,
    options: CookOptions,
) -> Result<CookReport, AssetError> {
    let previous_bytes = match previous_pak {
        Some(path) if path.exists() => {
            Some(fs::read(path).map_err(|err| AssetError::io(path.display().to_string(), &err))?)
        }
        _ => None,
    };
    let (bytes, report) =
        cook_directory_incremental_to_bytes(source_root, previous_bytes.as_deref(), options)?;
    if let Some(parent) = output_pak.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| AssetError::io(parent.display().to_string(), &err))?;
    }
    fs::write(output_pak, &bytes)
        .map_err(|err| AssetError::io(output_pak.display().to_string(), &err))?;
    Ok(report)
}

struct PreparedIncrementalCook {
    index: AssetIndex,
    previous: Option<ParsedUbpk>,
    status_by_uid: BTreeMap<AssetUid, CookEntryStatus>,
    plan: IncrementalCookPlan,
}

fn prepare_incremental_cook(
    source_root: &Path,
    previous_ubpk: Option<&[u8]>,
    options: CookOptions,
) -> Result<PreparedIncrementalCook, AssetError> {
    let validation_mode = if options.allow_missing_meta {
        ValidationMode::Dev
    } else {
        ValidationMode::ShipCook
    };
    let index = AssetIndex::scan_directory(
        source_root,
        ScanOptions {
            generate_missing_meta: false,
            validation_mode,
        },
    )?;

    let previous = match previous_ubpk {
        Some(bytes) => Some(parse_ubpk_archive(bytes)?),
        None => None,
    };

    let mut prev_by_uid: BTreeMap<AssetUid, &ValidatedCookEntry> = BTreeMap::new();
    if let Some(prev) = &previous {
        for entry in &prev.entries {
            prev_by_uid.insert(entry.uid, entry);
        }
    }

    // Build the dependency graph and enforce O(V + E) acyclicity.
    let dep_graph = AssetDependencyGraph::from_directory(source_root, &index)?;
    dep_graph.validate_acyclic()?;

    let mut added_uids = BTreeSet::new();
    let mut rebuilt_uids = BTreeSet::new();
    let mut directly_changed = Vec::new();
    let mut current_uids = BTreeSet::new();

    for record in index.iter() {
        current_uids.insert(record.uid);
        match prev_by_uid.get(&record.uid) {
            None => {
                added_uids.insert(record.uid);
                directly_changed.push(record.uid);
            }
            Some(prev) => {
                let unchanged = prev.content_hash == record.content_hash
                    && prev.kind == record.kind
                    && prev.path == record.path
                    && prev.source_path == record.meta.source_path
                    && prev.import_settings == record.meta.import_settings;
                if !unchanged {
                    rebuilt_uids.insert(record.uid);
                    directly_changed.push(record.uid);
                }
            }
        }
    }

    let dep_invalidated: BTreeSet<AssetUid> = dep_graph
        .affected_dependents_batch(&directly_changed)?
        .into_iter()
        .collect();

    let mut status_by_uid = BTreeMap::new();
    let mut to_cook = Vec::new();
    let mut skipped_unchanged = Vec::new();

    for record in index.iter() {
        let status = if added_uids.contains(&record.uid) {
            CookEntryStatus::Added
        } else if rebuilt_uids.contains(&record.uid) {
            CookEntryStatus::Rebuilt
        } else if dep_invalidated.contains(&record.uid) {
            CookEntryStatus::DependencyInvalidated
        } else {
            CookEntryStatus::SkippedUnchanged
        };
        status_by_uid.insert(record.uid, status);

        let byte_len = if status == CookEntryStatus::SkippedUnchanged
            && let Some(prev) = prev_by_uid.get(&record.uid)
        {
            prev.length as u64
        } else {
            let full = source_root.join(&record.path);
            fs::metadata(&full)
                .map_err(|err| AssetError::io(&record.path, &err))?
                .len()
        };

        let entry = CookReportEntry {
            uid: record.uid,
            kind: record.kind,
            path: record.path.clone(),
            blake3_hex: encode_blake3_hex(&record.content_hash),
            byte_len,
            status,
        };
        if status == CookEntryStatus::SkippedUnchanged {
            skipped_unchanged.push(entry);
        } else {
            to_cook.push(entry);
        }
    }

    to_cook.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));
    skipped_unchanged.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));

    let removed: Vec<AssetUid> = prev_by_uid
        .keys()
        .copied()
        .filter(|uid| !current_uids.contains(uid))
        .collect();

    Ok(PreparedIncrementalCook {
        index,
        previous,
        status_by_uid,
        plan: IncrementalCookPlan {
            to_cook,
            skipped_unchanged,
            removed,
        },
    })
}

fn encode_ubpk_archive(entries: Vec<CookEntry>, blob: &[u8]) -> Result<Vec<u8>, AssetError> {
    let manifest = CookManifest {
        version: COOK_PACK_VERSION,
        entries,
    };
    let manifest_ron = ron::to_string(&manifest).map_err(|err| AssetError::Serialize {
        message: err.to_string(),
    })?;
    let manifest_bytes = manifest_ron.as_bytes();
    let manifest_crc = crc32fast::hash(manifest_bytes);

    let mut archive = Vec::with_capacity(COOK_PACK_HEADER_LEN + manifest_bytes.len() + blob.len());
    archive.extend_from_slice(COOK_PACK_MAGIC);
    archive.extend_from_slice(&COOK_PACK_VERSION.to_le_bytes());
    archive.extend_from_slice(&(manifest_bytes.len() as u64).to_le_bytes());
    archive.extend_from_slice(&manifest_crc.to_le_bytes());
    archive.extend_from_slice(manifest_bytes);
    archive.extend_from_slice(blob);
    Ok(archive)
}

fn encode_blake3_hex(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;

    let mut hex = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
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

/// Classification of a single asset entry across two `.ubpk` manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum UbpkEntryChangeKind {
    /// Entry exists only in the newer bundle.
    Added,
    /// Entry existed in the older bundle and was removed.
    Removed,
    /// Entry exists in both bundles with changed content, path, or asset kind.
    Modified,
    /// Entry is identical across both bundles.
    Unchanged,
}

/// Verified asset entry metadata returned by [`verify_ubpk_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbpkVerifiedEntry {
    /// Stable asset unique identifier.
    pub uid: AssetUid,
    /// Logical asset category.
    pub kind: AssetKind,
    /// Normalized relative asset path.
    pub path: String,
    /// Byte offset within the payload blob section.
    pub offset: u64,
    /// Payload length in bytes.
    pub byte_len: u64,
    /// Verified `CRC32` checksum of the payload slice.
    pub crc32: u32,
    /// Verified 64-character lowercase hexadecimal `BLAKE3` digest of the payload slice.
    pub blake3_hex: String,
}

/// Offline integrity verification report produced by [`verify_ubpk_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbpkVerificationReport {
    /// Verified `.ubpk` archive format version.
    pub version: u32,
    /// Total verified asset entries in the bundle.
    pub asset_count: usize,
    /// Total byte length of the `.ubpk` archive.
    pub total_bytes: u64,
    /// Byte length of the serialized RON manifest section.
    pub manifest_bytes: u64,
    /// Byte length of the payload blob section.
    pub payload_bytes: u64,
    /// Full-archive `BLAKE3` digest.
    pub archive_blake3: [u8; 32],
    /// Verified entries sorted deterministically by `(path, uid)`.
    pub entries: Vec<UbpkVerifiedEntry>,
}

impl UbpkVerificationReport {
    /// Serializes the verification report into byte-deterministic pretty RON text.
    pub fn to_deterministic_ron(&self) -> Result<String, AssetError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }
}

/// Single entry summary in a `.ubpk` manifest diff (`added`, `removed`, or `unchanged`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbpkDiffEntry {
    /// Stable asset unique identifier.
    pub uid: AssetUid,
    /// Logical asset category.
    pub kind: AssetKind,
    /// Normalized relative asset path.
    pub path: String,
    /// Raw 32-byte BLAKE3 digest of the asset payload.
    pub blake3: [u8; 32],
    /// Payload size in bytes.
    pub byte_len: u64,
}

/// Entry summary for an asset present in both `.ubpk` archives with content, path, or kind changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbpkModifiedEntry {
    /// Stable asset unique identifier.
    pub uid: AssetUid,
    /// Logical asset category in the new archive.
    pub kind: AssetKind,
    /// Normalized relative asset path in the old archive.
    pub old_path: String,
    /// Normalized relative asset path in the new archive.
    pub new_path: String,
    /// Raw 32-byte BLAKE3 digest of the old payload.
    pub old_blake3: [u8; 32],
    /// Raw 32-byte BLAKE3 digest of the new payload.
    pub new_blake3: [u8; 32],
    /// Payload size in bytes in the old archive.
    pub old_byte_len: u64,
    /// Payload size in bytes in the new archive.
    pub new_byte_len: u64,
    /// Signed payload size delta (`new_byte_len - old_byte_len`).
    pub byte_delta: i64,
}

/// Deterministic manifest diff between two `.ubpk` archives or [`ShipVfsSource`] instances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UbpkManifestDiff {
    /// BLAKE3 digest of the old `.ubpk` archive.
    pub old_archive_blake3: [u8; 32],
    /// BLAKE3 digest of the new `.ubpk` archive.
    pub new_archive_blake3: [u8; 32],
    /// Total byte length of the old `.ubpk` archive.
    pub old_total_bytes: u64,
    /// Total byte length of the new `.ubpk` archive.
    pub new_total_bytes: u64,
    /// Signed net archive size delta (`new_total_bytes - old_total_bytes`).
    pub net_byte_delta: i64,
    /// Total payload bytes required for an incremental patch (`added` + `modified` new payloads).
    pub patch_payload_bytes: u64,
    /// Entries present only in the new archive, sorted by `(path, uid)`.
    pub added: Vec<UbpkDiffEntry>,
    /// Entries present only in the old archive, sorted by `(path, uid)`.
    pub removed: Vec<UbpkDiffEntry>,
    /// Entries modified between the old and new archives, sorted by `(new_path, uid)`.
    pub modified: Vec<UbpkModifiedEntry>,
    /// Entries identical between both archives, sorted by `(path, uid)`.
    pub unchanged: Vec<UbpkDiffEntry>,
}

impl UbpkManifestDiff {
    /// Returns `true` when there are no added, removed, or modified entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }

    /// Returns the total number of added, removed, and modified entries.
    #[must_use]
    pub fn changed_count(&self) -> usize {
        self.added.len() + self.removed.len() + self.modified.len()
    }

    /// Returns the signed net payload byte delta across all asset entries.
    #[must_use]
    pub fn payload_byte_delta(&self) -> i64 {
        let mut old_sum: u64 = 0;
        let mut new_sum: u64 = 0;
        for entry in &self.added {
            new_sum = new_sum.saturating_add(entry.byte_len);
        }
        for entry in &self.removed {
            old_sum = old_sum.saturating_add(entry.byte_len);
        }
        for entry in &self.modified {
            old_sum = old_sum.saturating_add(entry.old_byte_len);
            new_sum = new_sum.saturating_add(entry.new_byte_len);
        }
        for entry in &self.unchanged {
            old_sum = old_sum.saturating_add(entry.byte_len);
            new_sum = new_sum.saturating_add(entry.byte_len);
        }
        signed_byte_delta(old_sum, new_sum)
    }

    /// Looks up the change classification of `uid` (`Added`, `Removed`, `Modified`, or `Unchanged`).
    #[must_use]
    pub fn entry_status(&self, uid: AssetUid) -> Option<UbpkEntryChangeKind> {
        if self.added.iter().any(|entry| entry.uid == uid) {
            return Some(UbpkEntryChangeKind::Added);
        }
        if self.removed.iter().any(|entry| entry.uid == uid) {
            return Some(UbpkEntryChangeKind::Removed);
        }
        if self.modified.iter().any(|entry| entry.uid == uid) {
            return Some(UbpkEntryChangeKind::Modified);
        }
        if self.unchanged.iter().any(|entry| entry.uid == uid) {
            return Some(UbpkEntryChangeKind::Unchanged);
        }
        None
    }

    /// Serializes the manifest diff into byte-deterministic pretty RON text.
    pub fn to_deterministic_ron(&self) -> Result<String, AssetError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(self, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }
}

/// Performs full offline integrity verification on a raw `.ubpk` byte stream.
///
/// Validates header length, magic bytes, archive & manifest versions, manifest bounds and `CRC32`,
/// UTF-8 / RON manifest schema, duplicate or nil `AssetUid`, duplicate paths, entry slice bounds,
/// trailing unreferenced blob bytes, and per-entry `CRC32` + `BLAKE3` content digests.
pub fn verify_ubpk_bundle(bytes: &[u8]) -> Result<UbpkVerificationReport, AssetError> {
    let parsed = parse_ubpk_archive(bytes)?;
    let blob_len = bytes.len().saturating_sub(parsed.manifest_end);
    let mut covered_end: usize = 0;
    for entry in &parsed.entries {
        let end = entry.offset.saturating_add(entry.length);
        if end > covered_end {
            covered_end = end;
        }
    }
    if covered_end != blob_len {
        return Err(AssetError::InvalidCookArchive {
            message: format!(
                "archive payload blob length mismatch: expected {covered_end} referenced bytes, found {blob_len}"
            ),
        });
    }

    let mut entries: Vec<UbpkVerifiedEntry> = parsed
        .entries
        .iter()
        .map(|entry| UbpkVerifiedEntry {
            uid: entry.uid,
            kind: entry.kind,
            path: entry.path.clone(),
            offset: entry.offset as u64,
            byte_len: entry.length as u64,
            crc32: entry.crc32,
            blake3_hex: encode_blake3_hex(&entry.content_hash),
        })
        .collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));

    Ok(UbpkVerificationReport {
        version: parsed.version,
        asset_count: entries.len(),
        total_bytes: parsed.archive_total_bytes,
        manifest_bytes: parsed.manifest_len as u64,
        payload_bytes: blob_len as u64,
        archive_blake3: parsed.archive_blake3,
        entries,
    })
}

/// Reads a `.ubpk` bundle file from disk and runs [`verify_ubpk_bundle`].
pub fn verify_ubpk_bundle_file(
    pak_path: impl AsRef<Path>,
) -> Result<UbpkVerificationReport, AssetError> {
    let path = pak_path.as_ref();
    let bytes = fs::read(path).map_err(|err| AssetError::io(path.display().to_string(), &err))?;
    verify_ubpk_bundle(&bytes)
}

/// Verifies two raw `.ubpk` bundles and computes their deterministic manifest diff.
///
/// Classifies every entry into `added`, `removed`, `modified`, or `unchanged` after running
/// full offline bundle integrity verification on both inputs.
pub fn diff_ubpk_manifests(
    old_bytes: &[u8],
    new_bytes: &[u8],
) -> Result<UbpkManifestDiff, AssetError> {
    let _ = verify_ubpk_bundle(old_bytes)?;
    let _ = verify_ubpk_bundle(new_bytes)?;
    diff_ubpk_bytes(old_bytes, new_bytes)
}

/// Computes a deterministic manifest diff between two raw `.ubpk` byte streams.
///
/// Both archives are fully validated (header, magic, version, manifest CRC32, entry bounds,
/// and per-entry payload CRC32/BLAKE3) before diffing, returning a structured [`AssetError`]
/// on any malformed or tampered input without panicking or over-allocating.
pub fn diff_ubpk_bytes(old_bytes: &[u8], new_bytes: &[u8]) -> Result<UbpkManifestDiff, AssetError> {
    let old_parsed = parse_ubpk_archive(old_bytes)?;
    let new_parsed = parse_ubpk_archive(new_bytes)?;

    let old_map = diff_entries_from_parsed(&old_parsed);
    let new_map = diff_entries_from_parsed(&new_parsed);

    Ok(compute_manifest_diff(
        old_parsed.archive_blake3,
        new_parsed.archive_blake3,
        old_parsed.archive_total_bytes,
        new_parsed.archive_total_bytes,
        &old_map,
        &new_map,
    ))
}

/// Computes a deterministic manifest diff between two loaded [`ShipVfsSource`] instances.
#[must_use]
pub fn diff_ship_vfs(old: &ShipVfsSource, new: &ShipVfsSource) -> UbpkManifestDiff {
    let old_map = old.diff_entries();
    let new_map = new.diff_entries();

    compute_manifest_diff(
        old.archive_blake3,
        new.archive_blake3,
        old.archive_total_bytes,
        new.archive_total_bytes,
        &old_map,
        &new_map,
    )
}

fn signed_byte_delta(old_bytes: u64, new_bytes: u64) -> i64 {
    if new_bytes >= old_bytes {
        i64::try_from(new_bytes - old_bytes).unwrap_or(i64::MAX)
    } else {
        let diff = old_bytes - new_bytes;
        i64::try_from(diff).map_or(i64::MIN, |value| -value)
    }
}

fn diff_entries_from_parsed(parsed: &ParsedUbpk) -> BTreeMap<AssetUid, UbpkDiffEntry> {
    let mut map = BTreeMap::new();
    for entry in &parsed.entries {
        map.insert(
            entry.uid,
            UbpkDiffEntry {
                uid: entry.uid,
                kind: entry.kind,
                path: entry.path.clone(),
                blake3: entry.content_hash,
                byte_len: entry.length as u64,
            },
        );
    }
    map
}

fn compute_manifest_diff(
    old_archive_blake3: [u8; 32],
    new_archive_blake3: [u8; 32],
    old_total_bytes: u64,
    new_total_bytes: u64,
    old_entries: &BTreeMap<AssetUid, UbpkDiffEntry>,
    new_entries: &BTreeMap<AssetUid, UbpkDiffEntry>,
) -> UbpkManifestDiff {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut unchanged = Vec::new();
    let mut patch_payload_bytes: u64 = 0;

    for (uid, new_entry) in new_entries {
        if let Some(old_entry) = old_entries.get(uid) {
            if old_entry == new_entry {
                unchanged.push(new_entry.clone());
            } else {
                patch_payload_bytes = patch_payload_bytes.saturating_add(new_entry.byte_len);
                modified.push(UbpkModifiedEntry {
                    uid: *uid,
                    kind: new_entry.kind,
                    old_path: old_entry.path.clone(),
                    new_path: new_entry.path.clone(),
                    old_blake3: old_entry.blake3,
                    new_blake3: new_entry.blake3,
                    old_byte_len: old_entry.byte_len,
                    new_byte_len: new_entry.byte_len,
                    byte_delta: signed_byte_delta(old_entry.byte_len, new_entry.byte_len),
                });
            }
        } else {
            patch_payload_bytes = patch_payload_bytes.saturating_add(new_entry.byte_len);
            added.push(new_entry.clone());
        }
    }

    for (uid, old_entry) in old_entries {
        if !new_entries.contains_key(uid) {
            removed.push(old_entry.clone());
        }
    }

    added.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));
    removed.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));
    modified.sort_by(|a, b| a.new_path.cmp(&b.new_path).then_with(|| a.uid.cmp(&b.uid)));
    unchanged.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));

    UbpkManifestDiff {
        old_archive_blake3,
        new_archive_blake3,
        old_total_bytes,
        new_total_bytes,
        net_byte_delta: signed_byte_delta(old_total_bytes, new_total_bytes),
        patch_payload_bytes,
        added,
        removed,
        modified,
        unchanged,
    }
}

struct ValidatedCookEntry {
    uid: AssetUid,
    kind: AssetKind,
    path: String,
    source_path: String,
    offset: usize,
    length: usize,
    crc32: u32,
    content_hash: [u8; 32],
    import_settings: BTreeMap<String, String>,
}

struct ParsedUbpk {
    version: u32,
    manifest_len: usize,
    manifest_end: usize,
    archive_blake3: [u8; 32],
    archive_total_bytes: u64,
    entries: Vec<ValidatedCookEntry>,
}

fn parse_ubpk_archive(bytes: &[u8]) -> Result<ParsedUbpk, AssetError> {
    if bytes.len() < COOK_PACK_HEADER_LEN {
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

    let manifest_end = COOK_PACK_HEADER_LEN
        .checked_add(manifest_len)
        .ok_or_else(|| AssetError::InvalidCookArchive {
            message: String::from("manifest end offset overflow"),
        })?;
    if manifest_end > bytes.len() {
        return Err(AssetError::InvalidCookArchive {
            message: String::from("manifest extends beyond archive bounds"),
        });
    }

    let manifest_bytes = &bytes[COOK_PACK_HEADER_LEN..manifest_end];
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

    let blob_slice = &bytes[manifest_end..];
    let mut seen_uids: BTreeMap<AssetUid, String> = BTreeMap::new();
    let mut seen_paths: BTreeMap<String, AssetUid> = BTreeMap::new();
    let mut entries = Vec::new();

    for entry in manifest.entries {
        if entry.uid.is_nil() {
            return Err(AssetError::InvalidCookArchive {
                message: format!("entry `{}` has nil asset uid", entry.path),
            });
        }
        let normalized_path = normalize_asset_path(&entry.path)?;
        if let Some(first_path) = seen_uids.get(&entry.uid) {
            return Err(AssetError::DuplicateUid {
                uid: entry.uid,
                first_path: first_path.clone(),
                second_path: normalized_path,
            });
        }
        if seen_paths.contains_key(&normalized_path) {
            return Err(AssetError::InvalidCookArchive {
                message: format!("duplicate normalized path `{normalized_path}` in cook manifest"),
            });
        }

        let offset = usize::try_from(entry.offset).map_err(|_| AssetError::InvalidCookArchive {
            message: format!("entry `{normalized_path}` offset overflows usize"),
        })?;
        let length = usize::try_from(entry.length).map_err(|_| AssetError::InvalidCookArchive {
            message: format!("entry `{normalized_path}` length overflows usize"),
        })?;
        let end = offset
            .checked_add(length)
            .ok_or_else(|| AssetError::InvalidCookArchive {
                message: format!("entry `{normalized_path}` range overflow"),
            })?;
        let payload =
            blob_slice
                .get(offset..end)
                .ok_or_else(|| AssetError::InvalidCookArchive {
                    message: format!("entry `{normalized_path}` exceeds archive blob length"),
                })?;

        let content_hash = decode_blake3_hex(&entry.blake3_hex, &normalized_path)?;
        let actual_crc = crc32fast::hash(payload);
        if actual_crc != entry.crc32 {
            return Err(AssetError::ChecksumMismatch {
                path: normalized_path,
                expected: entry.crc32,
                actual: actual_crc,
            });
        }
        let actual_blake3 = *blake3::hash(payload).as_bytes();
        if actual_blake3 != content_hash {
            return Err(AssetError::InvalidCookArchive {
                message: format!("blake3 digest mismatch for `{normalized_path}`"),
            });
        }

        seen_uids.insert(entry.uid, normalized_path.clone());
        seen_paths.insert(normalized_path.clone(), entry.uid);
        entries.push(ValidatedCookEntry {
            uid: entry.uid,
            kind: entry.kind,
            path: normalized_path,
            source_path: entry.source_path,
            offset,
            length,
            crc32: entry.crc32,
            content_hash,
            import_settings: entry.import_settings,
        });
    }

    Ok(ParsedUbpk {
        version,
        manifest_len,
        manifest_end,
        archive_blake3: *blake3::hash(bytes).as_bytes(),
        archive_total_bytes: bytes.len() as u64,
        entries,
    })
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
    archive_blake3: [u8; 32],
    archive_total_bytes: u64,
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
        let parsed = parse_ubpk_archive(&bytes)?;

        let mut index = AssetIndex::new();
        let mut slices_by_uid = BTreeMap::new();

        for entry in parsed.entries {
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
                content_hash: entry.content_hash,
            };
            index.insert_record(record, ValidationMode::ShipCook)?;
            slices_by_uid.insert(
                entry.uid,
                VfsSlice {
                    offset: entry.offset,
                    length: entry.length,
                    crc32: entry.crc32,
                },
            );
        }

        let blob = bytes[parsed.manifest_end..].to_vec();
        Ok(Self {
            index,
            slices_by_uid,
            blob,
            archive_blake3: parsed.archive_blake3,
            archive_total_bytes: parsed.archive_total_bytes,
        })
    }

    /// Computes a deterministic manifest diff against a newer [`ShipVfsSource`].
    #[must_use]
    pub fn diff(&self, newer: &Self) -> UbpkManifestDiff {
        diff_ship_vfs(self, newer)
    }

    fn diff_entries(&self) -> BTreeMap<AssetUid, UbpkDiffEntry> {
        let mut map = BTreeMap::new();
        for record in self.index.iter() {
            let byte_len = self
                .slices_by_uid
                .get(&record.uid)
                .map_or(0, |slice| slice.length as u64);
            map.insert(
                record.uid,
                UbpkDiffEntry {
                    uid: record.uid,
                    kind: record.kind,
                    path: record.path.clone(),
                    blake3: record.content_hash,
                    byte_len,
                },
            );
        }
        map
    }

    fn read_slice(&self, uid: AssetUid, path: &str) -> Result<Vec<u8>, AssetError> {
        let slice = self
            .slices_by_uid
            .get(&uid)
            .ok_or_else(|| AssetError::NotFound {
                reference: format!("uid:{uid}"),
            })?;
        let end = slice.offset.checked_add(slice.length).ok_or_else(|| {
            AssetError::InvalidCookArchive {
                message: format!("corrupt slice bounds for `{path}`"),
            }
        })?;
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

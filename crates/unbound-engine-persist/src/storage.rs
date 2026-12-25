//! 跨平台应用存储目录解析、同目录临时文件 `fsync` 原子落盘、`.bak` 校验晋升滚动备份与坏档自动回退。

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use directories::ProjectDirs;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::envelope::{
    EnvelopeHeader, SlotPreview, peek_header, verify_content_digest, verify_envelope_integrity,
};
use crate::error::{PersistError, PersistResult};
use crate::save::{LoadedSave, SaveCodec};

/// 主存档文件扩展名。
pub const SAVE_FILE_EXTENSION: &str = "ubnd";

/// 主存档文件后缀。
const PRIMARY_FILE_SUFFIX: &str = ".ubnd";

/// 滚动备份文件后缀。
pub const BACKUP_FILE_SUFFIX: &str = ".ubnd.bak";

/// 同目录原子落盘临时文件后缀。
pub const TEMP_FILE_SUFFIX: &str = ".tmp";

/// Windows 杀软短时锁定文件句柄时的有界退避重试次数。
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 5;

/// 跨平台应用持久化目录配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppStoragePaths {
    data_dir: PathBuf,
    config_dir: PathBuf,
}

impl AppStoragePaths {
    /// 通过 `directories::ProjectDirs` 解析当前操作系统的标准用户数据与配置目录。
    ///
    /// # Errors
    ///
    /// 当运行环境无法定位用户主目录时返回 [`PersistError::AppDirUnavailable`]。
    pub fn from_project_dirs(
        qualifier: &str,
        organization: &str,
        application: &str,
    ) -> PersistResult<Self> {
        let dirs = ProjectDirs::from(qualifier, organization, application)
            .ok_or(PersistError::AppDirUnavailable)?;
        Ok(Self {
            data_dir: dirs.data_dir().to_path_buf(),
            config_dir: dirs.config_dir().to_path_buf(),
        })
    }

    /// 基于指定根目录构造存储路径，供纯 CPU 无头测试或便携目录模式使用。
    #[must_use]
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            data_dir: root.join("data"),
            config_dir: root.join("config"),
        }
    }

    /// 返回用户数据根目录。
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// 返回用户配置根目录。
    #[must_use]
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// 返回存档槽位目录路径。
    #[must_use]
    pub fn saves_dir(&self) -> PathBuf {
        self.data_dir.join("saves")
    }

    /// 返回 TOML 用户偏好设置文件路径。
    #[must_use]
    pub fn preferences_path(&self) -> PathBuf {
        self.config_dir.join("preferences.toml")
    }
}

/// 标记本次读档数据来源于主存档还是 `.bak` 滚动备份自动回退。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadSource {
    /// 直接从主存档 `<slot>.ubnd` 加载成功。
    Primary,
    /// 主存档缺失或校验失败，已无缝回退至 `<slot>.ubnd.bak` 加载成功。
    BackupFallback,
}

/// 原子落盘执行摘要，记录内容摘要与 `.bak` 滚动备份晋升状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicWriteReport {
    /// 目标主存档路径。
    pub path: PathBuf,
    /// 对应 `.bak` 滚动备份路径。
    pub backup_path: PathBuf,
    /// 本次写入字节流的 32 字节 `BLAKE3` 内容摘要（经临时文件回读核验一致）。
    pub content_digest: [u8; 32],
    /// 本次落盘字节总数。
    pub bytes_written: usize,
    /// 本次写入前是否已将原有健康主档晋升为 `.bak` 备份。
    pub backup_updated: bool,
    /// 若原有健康主档已晋升为 `.bak`，记录其 32 字节 `BLAKE3` 内容摘要。
    pub previous_primary_digest: Option<[u8; 32]>,
}

impl AtomicWriteReport {
    /// 返回本次落盘字节流的小写十六进制 `BLAKE3` 内容摘要。
    #[must_use]
    pub fn content_digest_hex(&self) -> String {
        encode_digest_hex(&self.content_digest)
    }
}

/// 原子读档与 `.bak` 回退恢复状态枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryStatus {
    /// 主存档完整且校验通过，无需回退。
    PrimaryHealthy,
    /// 主存档缺失、截断或校验失败，已自动回退至 `.bak` 滚动备份恢复。
    RecoveredFromBackup,
}

/// 原子读档与备份回退的结构化恢复报告。
#[derive(Debug)]
pub struct LoadRecoveryOutcome<T> {
    /// 成功解码（含必要 Schema 迁移）后的存档内容与信封头。
    pub loaded: LoadedSave<T>,
    /// 本次读取的数据来源（主存档或 `.bak` 回退）。
    pub source: ReadSource,
    /// 结构化恢复状态。
    pub status: RecoveryStatus,
    /// 实际加载生效的文件路径（主存档或 `.bak`）。
    pub loaded_path: PathBuf,
    /// 实际加载字节流的 32 字节 `BLAKE3` 内容摘要。
    pub content_digest: [u8; 32],
    /// 实际加载字节长度。
    pub bytes_read: usize,
    /// 若发生 `.bak` 回退，保留主存档失败的原始错误供诊断与遥测。
    pub primary_error: Option<PersistError>,
    /// 若发生 `.bak` 回退，提供主存档失败原因的稳定可读摘要。
    pub primary_error_summary: Option<String>,
}

impl<T> LoadRecoveryOutcome<T> {
    /// 返回本次读档是否触发了 `.bak` 自动回退恢复。
    #[must_use]
    pub const fn recovered_from_backup(&self) -> bool {
        matches!(self.status, RecoveryStatus::RecoveredFromBackup)
    }

    /// 返回实际加载字节流的小写十六进制 `BLAKE3` 内容摘要。
    #[must_use]
    pub fn content_digest_hex(&self) -> String {
        encode_digest_hex(&self.content_digest)
    }
}

/// 计算任意存档文件路径对应的 `.bak` 滚动备份路径（在原文件名后追加 `.bak`）。
#[must_use]
pub fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

/// 计算任意存档文件路径对应的同目录半写临时文件路径（在原文件名后追加 `.tmp`）。
#[must_use]
pub fn temp_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(TEMP_FILE_SUFFIX);
    PathBuf::from(os)
}

/// 确定性清理指定目录中残留的 `.tmp` 半写临时文件（仅清理常规文件，按路径字典序执行）。
///
/// 当目录不存在时直接返回空列表；绝不触碰 `.ubnd` 主档、`.ubnd.bak` 滚动备份或其他子目录。
///
/// # Errors
///
/// 当目录读取或删除残留临时文件失败时返回 [`PersistError::Io`]。
pub fn cleanup_stale_temp_files(dir: &Path) -> PersistResult<Vec<PathBuf>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(dir).map_err(|err| PersistError::io("read_dir", dir, err))?;
    let mut stale_paths = BTreeSet::new();
    for entry in entries {
        let entry = entry.map_err(|err| PersistError::io("read_dir_entry", dir, err))?;
        let file_type = entry
            .file_type()
            .map_err(|err| PersistError::io("read_dir_file_type", entry.path(), err))?;
        if !file_type.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if name_str.ends_with(TEMP_FILE_SUFFIX) {
            stale_paths.insert(entry.path());
        }
    }

    let mut removed = Vec::with_capacity(stale_paths.len());
    for stale in stale_paths {
        remove_if_exists(&stale)?;
        removed.push(stale);
    }
    if !removed.is_empty() {
        sync_dir_best_effort(dir);
    }
    Ok(removed)
}

/// 执行工业级原子落盘并维护 `.bak` 滚动备份：
/// 1. 落盘前先完整校验待写二进制信封并计算 `BLAKE3` 摘要，拒绝坏数据覆盖磁盘；
/// 2. 若现有主档存在且自身通过完整信封校验，先以“写临时文件 -> 核验摘要 -> 原子替换”晋升为 `.bak`
///    （绝不用损坏主档覆盖完好的 `.bak`）；
/// 3. 在目标同目录创建临时文件写入并 `sync_all()`，回读临时文件核验 `BLAKE3` 摘要无误后再执行原子替换并尝试同步目录项。
///
/// # Errors
///
/// 当待写字节不是合法信封、临时文件回读摘要不一致或底层文件系统操作失败时返回 [`PersistError`]。
pub fn atomic_write_with_backup(
    path: &Path,
    envelope_bytes: &[u8],
) -> PersistResult<AtomicWriteReport> {
    let incoming_report = verify_envelope_integrity(envelope_bytes)?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|err| PersistError::io("create_dir_all", parent, err))?;

    let backup_path = backup_path_for(path);
    let mut backup_updated = false;
    let mut previous_primary_digest = None;

    if path.exists()
        && let Ok(existing_bytes) = fs::read(path)
        && let Ok(existing_report) = verify_envelope_integrity(&existing_bytes)
    {
        write_file_atomic_verified_in_dir(
            parent,
            &backup_path,
            &existing_bytes,
            &existing_report.content_digest,
        )?;
        sync_dir_best_effort(parent);
        backup_updated = true;
        previous_primary_digest = Some(existing_report.content_digest);
    }

    write_file_atomic_verified_in_dir(
        parent,
        path,
        envelope_bytes,
        &incoming_report.content_digest,
    )?;
    remove_if_exists(&temp_path_for(&backup_path))?;
    remove_if_exists(&temp_path_for(path))?;
    sync_dir_best_effort(parent);

    Ok(AtomicWriteReport {
        path: path.to_path_buf(),
        backup_path,
        content_digest: incoming_report.content_digest,
        bytes_written: envelope_bytes.len(),
        backup_updated,
        previous_primary_digest,
    })
}

/// 读取并解码指定主存档路径；当主存档缺失、截断、半写或校验失败时自动回退至 `.bak` 并返回结构化 [`LoadRecoveryOutcome`]。
///
/// # Errors
///
/// - 当主存档失败且不存在 `.bak` 文件时，返回主存档原始 [`PersistError`]；
/// - 当主存档与 `.bak` 滚动备份均损坏或解码失败时，返回 [`PersistError::BackupFallbackFailed`]，同时保留双侧精准错误。
pub fn load_with_backup_fallback<T>(
    path: &Path,
    codec: &SaveCodec<T>,
) -> PersistResult<LoadRecoveryOutcome<T>>
where
    T: Serialize + DeserializeOwned,
{
    let primary_err = match read_verified_and_decode_file(path, codec) {
        Ok((loaded, content_digest, bytes_read)) => {
            return Ok(LoadRecoveryOutcome {
                loaded,
                source: ReadSource::Primary,
                status: RecoveryStatus::PrimaryHealthy,
                loaded_path: path.to_path_buf(),
                content_digest,
                bytes_read,
                primary_error: None,
                primary_error_summary: None,
            });
        }
        Err(err) => err,
    };

    let backup = backup_path_for(path);
    if !backup.exists() {
        return Err(primary_err);
    }

    match read_verified_and_decode_file(&backup, codec) {
        Ok((loaded, content_digest, bytes_read)) => {
            let summary = primary_err.to_string();
            Ok(LoadRecoveryOutcome {
                loaded,
                source: ReadSource::BackupFallback,
                status: RecoveryStatus::RecoveredFromBackup,
                loaded_path: backup,
                content_digest,
                bytes_read,
                primary_error: Some(primary_err),
                primary_error_summary: Some(summary),
            })
        }
        Err(backup_err) => Err(PersistError::BackupFallbackFailed {
            primary: Box::new(primary_err),
            backup: Box::new(backup_err),
        }),
    }
}

/// 带回退诊断信息的读档结果。
#[derive(Debug)]
pub struct SlotReadOutcome<T> {
    /// 成功解码后的存档内容与信封头。
    pub loaded: LoadedSave<T>,
    /// 本次读取的数据来源。
    pub source: ReadSource,
    /// 若发生回退，保留主档失败的原始错误供日志上报。
    pub primary_error: Option<PersistError>,
}

/// 带回退诊断信息的槽位预览头读取结果。
#[derive(Debug)]
pub struct SlotPeekOutcome {
    /// 验证通过的信封头。
    pub header: EnvelopeHeader,
    /// 本次读取的数据来源。
    pub source: ReadSource,
    /// 若发生回退，保留主档失败的原始错误。
    pub primary_error: Option<PersistError>,
}

/// 原子化存档槽位管理器，负责同目录临时文件 `fsync` 替换、`.bak` 校验晋升与坏档回退。
#[derive(Debug, Clone)]
pub struct SaveSlotStore {
    root: PathBuf,
}

impl SaveSlotStore {
    /// 创建指向指定槽位目录的管理器（目录在首次写入时自动创建）。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// 返回当前管理的存档目录路径。
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 计算合法槽位的主存档文件路径 `<root>/<slot>.ubnd`。
    ///
    /// # Errors
    ///
    /// 当槽位名包含非法字符或路径分隔符时返回 [`PersistError::InvalidSlotName`]。
    pub fn primary_path(&self, slot: &str) -> PersistResult<PathBuf> {
        validate_slot_name(slot)?;
        Ok(self.root.join(format!("{slot}.{SAVE_FILE_EXTENSION}")))
    }

    /// 计算合法槽位的滚动备份路径 `<root>/<slot>.ubnd.bak`。
    ///
    /// # Errors
    ///
    /// 当槽位名包含非法字符或路径分隔符时返回 [`PersistError::InvalidSlotName`]。
    pub fn backup_path(&self, slot: &str) -> PersistResult<PathBuf> {
        validate_slot_name(slot)?;
        Ok(self.root.join(format!("{slot}{BACKUP_FILE_SUFFIX}")))
    }

    /// 将已封装的合法二进制信封原子写入指定槽位：
    /// 1. 写入前先校验待写字节本身是完整合法信封，避免损坏数据覆盖磁盘；
    /// 2. 若现有主档存在且通过信封校验，先将其原子晋升为 `.bak` 滚动备份（绝不用坏主档覆盖好 `.bak`）；
    /// 3. 在同一目录创建临时文件写入并 `sync_all()` 落盘，再原子替换主档并尝试同步目录项。
    ///
    /// # Errors
    ///
    /// 当槽位名非法、待写字节不是合法信封或文件系统操作失败时返回错误。
    pub fn write_atomic(&self, slot: &str, envelope_bytes: &[u8]) -> PersistResult<()> {
        let primary = self.primary_path(slot)?;
        let _ = atomic_write_with_backup(&primary, envelope_bytes)?;
        Ok(())
    }

    /// 使用 [`SaveCodec`] 编码并原子写入指定槽位。
    ///
    /// # Errors
    ///
    /// 当编码或原子写入失败时返回错误。
    pub fn write_save<T>(
        &self,
        slot: &str,
        codec: &SaveCodec<T>,
        data: &T,
        preview: &SlotPreview,
    ) -> PersistResult<()>
    where
        T: Serialize + DeserializeOwned,
    {
        let bytes = codec.encode(data, preview)?;
        self.write_atomic(slot, &bytes)
    }

    /// 读取并解码指定槽位；若主档损坏、被篡改、被截断或版本异常，自动无缝回退读取 `.bak`。
    ///
    /// # Errors
    ///
    /// 当主档失败且不存在可用 `.bak` 时返回主档错误；当主档与 `.bak` 均失败时返回
    /// [`PersistError::BackupFallbackFailed`]。
    pub fn read_with_fallback<T>(
        &self,
        slot: &str,
        codec: &SaveCodec<T>,
    ) -> PersistResult<SlotReadOutcome<T>>
    where
        T: Serialize + DeserializeOwned,
    {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;

        let primary_err = match read_and_decode_file(&primary, codec) {
            Ok(loaded) => {
                return Ok(SlotReadOutcome {
                    loaded,
                    source: ReadSource::Primary,
                    primary_error: None,
                });
            }
            Err(err) => err,
        };

        if !backup.exists() {
            return Err(primary_err);
        }

        match read_and_decode_file(&backup, codec) {
            Ok(loaded) => Ok(SlotReadOutcome {
                loaded,
                source: ReadSource::BackupFallback,
                primary_error: Some(primary_err),
            }),
            Err(backup_err) => Err(PersistError::BackupFallbackFailed {
                primary: Box::new(primary_err),
                backup: Box::new(backup_err),
            }),
        }
    }

    /// 读取并校验槽位预览头（同样在主档损坏时自动回退 `.bak`）。
    ///
    /// # Errors
    ///
    /// 当主档与备份均不可用或校验失败时返回错误。
    pub fn peek_slot_header(&self, slot: &str) -> PersistResult<SlotPeekOutcome> {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;

        let primary_err = match read_and_peek_file(&primary) {
            Ok(header) => {
                return Ok(SlotPeekOutcome {
                    header,
                    source: ReadSource::Primary,
                    primary_error: None,
                });
            }
            Err(err) => err,
        };

        if !backup.exists() {
            return Err(primary_err);
        }

        match read_and_peek_file(&backup) {
            Ok(header) => Ok(SlotPeekOutcome {
                header,
                source: ReadSource::BackupFallback,
                primary_error: Some(primary_err),
            }),
            Err(backup_err) => Err(PersistError::BackupFallbackFailed {
                primary: Box::new(primary_err),
                backup: Box::new(backup_err),
            }),
        }
    }

    /// 列出目录中所有可用存档槽位名，按字典序确定性排列（去重 `.ubnd` 与 `.ubnd.bak`）。
    ///
    /// # Errors
    ///
    /// 当目录存在但读取失败时返回 I/O 错误；目录尚不存在时返回空列表。
    pub fn list_slots(&self) -> PersistResult<Vec<String>> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&self.root)
            .map_err(|err| PersistError::io("read_dir", &self.root, err))?;

        let mut names = BTreeSet::new();
        for entry in entries {
            let entry = entry.map_err(|err| PersistError::io("read_dir_entry", &self.root, err))?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if let Some(stem) = name_str.strip_suffix(BACKUP_FILE_SUFFIX) {
                if validate_slot_name(stem).is_ok() {
                    names.insert(stem.to_owned());
                }
            } else if let Some(stem) = name_str.strip_suffix(PRIMARY_FILE_SUFFIX)
                && validate_slot_name(stem).is_ok()
            {
                names.insert(stem.to_owned());
            }
        }
        Ok(names.into_iter().collect())
    }

    /// 删除指定槽位的主档与 `.bak` 滚动备份（文件不存在时静默忽略）。
    ///
    /// # Errors
    ///
    /// 当槽位名非法或删除文件失败时返回错误。
    pub fn delete_slot(&self, slot: &str) -> PersistResult<()> {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;
        remove_if_exists(&primary)?;
        remove_if_exists(&backup)?;
        remove_if_exists(&temp_path_for(&primary))?;
        remove_if_exists(&temp_path_for(&backup))?;
        Ok(())
    }

    /// 确定性清理存档根目录中残留的 `.tmp` 半写临时文件，返回已删除路径列表（按字典序排列）。
    ///
    /// # Errors
    ///
    /// 当目录扫描或删除文件失败时返回 [`PersistError::Io`]。
    pub fn cleanup_stale_temp_files(&self) -> PersistResult<Vec<PathBuf>> {
        cleanup_stale_temp_files(&self.root)
    }
}

/// 校验存档槽位名称是否合法，阻断空名、`..`、路径分隔符与 Windows 保留设备名。
///
/// # Errors
///
/// 当槽位名不满足安全白名单约束时返回 [`PersistError::InvalidSlotName`]。
pub fn validate_slot_name(slot: &str) -> PersistResult<()> {
    let valid_chars = !slot.is_empty()
        && slot.len() <= 64
        && slot
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let reserved_windows = is_windows_reserved_device_name(slot);
    if valid_chars && !reserved_windows {
        Ok(())
    } else {
        Err(PersistError::InvalidSlotName(slot.to_owned()))
    }
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn read_and_decode_file<T>(path: &Path, codec: &SaveCodec<T>) -> PersistResult<LoadedSave<T>>
where
    T: Serialize + DeserializeOwned,
{
    let bytes = fs::read(path).map_err(|err| PersistError::io("read", path, err))?;
    codec.decode(&bytes)
}

fn read_verified_and_decode_file<T>(
    path: &Path,
    codec: &SaveCodec<T>,
) -> PersistResult<(LoadedSave<T>, [u8; 32], usize)>
where
    T: Serialize + DeserializeOwned,
{
    let bytes = fs::read(path).map_err(|err| PersistError::io("read", path, err))?;
    let report = verify_envelope_integrity(&bytes)?;
    let loaded = codec.decode(&bytes)?;
    Ok((loaded, report.content_digest, bytes.len()))
}

fn encode_digest_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn read_and_peek_file(path: &Path) -> PersistResult<EnvelopeHeader> {
    let bytes = fs::read(path).map_err(|err| PersistError::io("read", path, err))?;
    peek_header(&bytes)
}

fn remove_if_exists(path: &Path) -> PersistResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(PersistError::io("remove_file", path, err)),
    }
}

/// 在目标同目录创建临时文件、`write_all` + `sync_all` 落盘并回读核验 `BLAKE3` 摘要后执行带退避重试的原子替换。
fn write_file_atomic_verified_in_dir(
    dir: &Path,
    target: &Path,
    data: &[u8],
    expected_digest: &[u8; 32],
) -> PersistResult<()> {
    let mut temp = Builder::new()
        .prefix(".ubnd-")
        .suffix(TEMP_FILE_SUFFIX)
        .tempfile_in(dir)
        .map_err(|err| PersistError::io("create_temp_file", dir, err))?;
    temp.write_all(data)
        .map_err(|err| PersistError::io("write_temp_file", target, err))?;
    temp.flush()
        .map_err(|err| PersistError::io("flush_temp_file", target, err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| PersistError::io("fsync_temp_file", target, err))?;

    // 回读临时文件并核验 BLAKE3 摘要，确认磁盘缓冲写入无损后再执行原子替换。
    let mut verify_buf = Vec::with_capacity(data.len());
    temp.as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(|err| PersistError::io("seek_temp_file", target, err))?;
    temp.as_file_mut()
        .read_to_end(&mut verify_buf)
        .map_err(|err| PersistError::io("verify_read_temp_file", target, err))?;
    verify_content_digest(&verify_buf, expected_digest)?;

    persist_with_retry(temp, target)
}

fn persist_with_retry(mut temp: NamedTempFile, target: &Path) -> PersistResult<()> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(_) => return Ok(()),
            Err(persist_err) => {
                let kind = persist_err.error.kind();
                let retryable = matches!(
                    kind,
                    std::io::ErrorKind::PermissionDenied
                        | std::io::ErrorKind::AlreadyExists
                        | std::io::ErrorKind::Interrupted
                );
                if retryable && attempt + 1 < ATOMIC_PERSIST_MAX_ATTEMPTS {
                    temp = persist_err.file;
                    let backoff_ms = 5_u64.saturating_mul(u64::try_from(attempt + 1).unwrap_or(1));
                    thread::sleep(Duration::from_millis(backoff_ms));
                } else {
                    return Err(PersistError::io(
                        "atomic_persist",
                        target,
                        persist_err.error,
                    ));
                }
            }
        }
    }
    Err(PersistError::io(
        "atomic_persist",
        target,
        std::io::Error::other("exhausted atomic persist retries"),
    ))
}

#[cfg(unix)]
fn sync_dir_best_effort(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir_best_effort(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde::{Deserialize, Serialize};
    use tempfile::TempDir;

    use super::{AppStoragePaths, ReadSource, SaveSlotStore};
    use crate::envelope::{ChecksumKind, PayloadEncoding, SlotPreview};
    use crate::error::PersistError;
    use crate::save::SaveCodec;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DummyState {
        step: u64,
        name: String,
    }

    fn make_codec() -> SaveCodec<DummyState> {
        SaveCodec::new(1, PayloadEncoding::MsgPackNamed, ChecksumKind::Blake3)
    }

    fn make_preview(label: &str, ticks: u64) -> SlotPreview {
        SlotPreview {
            label: label.to_owned(),
            playtime_ticks: ticks,
            saved_epoch_secs: 0,
            tags: Default::default(),
        }
    }

    #[test]
    fn atomic_write_rolls_backup_and_falls_back_on_corrupted_primary() {
        let Ok(temp_dir) = TempDir::new() else {
            panic!("failed to create TempDir");
        };
        let paths = AppStoragePaths::from_root(temp_dir.path());
        let store = SaveSlotStore::new(paths.saves_dir());
        let codec = make_codec();

        let state_1 = DummyState {
            step: 100,
            name: String::from("first_save"),
        };
        let state_2 = DummyState {
            step: 200,
            name: String::from("second_save"),
        };

        assert!(
            store
                .write_save("slot_01", &codec, &state_1, &make_preview("first", 100))
                .is_ok()
        );
        let Ok(primary_path) = store.primary_path("slot_01") else {
            return;
        };
        let Ok(backup_path) = store.backup_path("slot_01") else {
            return;
        };
        assert!(primary_path.exists());
        assert!(!backup_path.exists());

        // 第二次写入应将第一次有效主档晋升为 .bak。
        assert!(
            store
                .write_save("slot_01", &codec, &state_2, &make_preview("second", 200))
                .is_ok()
        );
        assert!(primary_path.exists());
        assert!(backup_path.exists());

        let Ok(outcome) = store.read_with_fallback("slot_01", &codec) else {
            panic!("primary read failed");
        };
        assert_eq!(outcome.source, ReadSource::Primary);
        assert_eq!(outcome.loaded.data, state_2);
        assert!(outcome.primary_error.is_none());

        // 篡改主存档中的一个字节，读取时应无缝回退至 .bak（即 state_1）。
        let Ok(mut corrupted) = fs::read(&primary_path) else {
            panic!("read primary failed");
        };
        if let Some(last) = corrupted.last_mut() {
            *last ^= 0xff;
        }
        assert!(fs::write(&primary_path, &corrupted).is_ok());

        let Ok(fallback) = store.read_with_fallback("slot_01", &codec) else {
            panic!("backup fallback failed");
        };
        assert_eq!(fallback.source, ReadSource::BackupFallback);
        assert_eq!(fallback.loaded.data, state_1);
        assert!(matches!(
            fallback.primary_error,
            Some(PersistError::ChecksumMismatch { .. })
        ));

        // 此时再次写入新存档，已损坏的主档绝不能覆盖完好的 .bak；写完后主档为新档、.bak 仍为 state_1。
        let state_3 = DummyState {
            step: 300,
            name: String::from("third_save"),
        };
        assert!(
            store
                .write_save("slot_01", &codec, &state_3, &make_preview("third", 300))
                .is_ok()
        );
        let Ok(backup_bytes) = fs::read(&backup_path) else {
            panic!("read backup failed");
        };
        let Ok(decoded_bak) = codec.decode(&backup_bytes) else {
            panic!("backup must remain valid state_1");
        };
        assert_eq!(decoded_bak.data, state_1);
    }

    #[test]
    fn invalid_slot_names_are_rejected_and_listing_is_sorted() {
        let Ok(temp_dir) = TempDir::new() else {
            panic!("failed to create TempDir");
        };
        let store = SaveSlotStore::new(temp_dir.path());
        let codec = make_codec();

        for bad in ["", "../escape", "sub/dir", "bad name", "dot.name"] {
            assert!(matches!(
                store.primary_path(bad),
                Err(PersistError::InvalidSlotName(_))
            ));
        }

        let state = DummyState {
            step: 1,
            name: String::from("ok"),
        };
        assert!(
            store
                .write_save("slot_z", &codec, &state, &make_preview("z", 1))
                .is_ok()
        );
        assert!(
            store
                .write_save("slot_a", &codec, &state, &make_preview("a", 1))
                .is_ok()
        );
        let Ok(slots) = store.list_slots() else {
            panic!("list_slots failed");
        };
        assert_eq!(slots, vec![String::from("slot_a"), String::from("slot_z")]);
    }
}

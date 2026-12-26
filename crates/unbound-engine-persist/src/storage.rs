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
    EnvelopeHeader, SlotPreview, compute_content_digest, peek_header, verify_content_digest,
    verify_envelope_integrity,
};
use crate::error::{PersistError, PersistResult};
use crate::save::{LoadedSave, SaveCodec};

pub const SAVE_FILE_EXTENSION: &str = "ubnd";

const PRIMARY_FILE_SUFFIX: &str = ".ubnd";

pub const BACKUP_FILE_SUFFIX: &str = ".ubnd.bak";

pub const PRIMARY_BACKUP_FILE_SUFFIX: &str = ".ubnd.bak1";

pub const SECONDARY_BACKUP_FILE_SUFFIX: &str = ".ubnd.bak2";

pub const TEMP_FILE_SUFFIX: &str = ".tmp";

pub const SAVE_DIR_LOCK_FILE_NAME: &str = ".save.lock";

pub const DEFAULT_DIR_LOCK_MAX_ATTEMPTS: usize = 20;

pub const DEFAULT_DIR_LOCK_RETRY_BACKOFF_MS: u64 = 5;

const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 5;
const DIR_LOCK_MARKER_BYTES: &[u8] = b"unbound-persist-dir-lock-v1\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppStoragePaths {
    data_dir: PathBuf,
    config_dir: PathBuf,
}

impl AppStoragePaths {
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

    #[must_use]
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            data_dir: root.join("data"),
            config_dir: root.join("config"),
        }
    }

    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    #[must_use]
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    #[must_use]
    pub fn saves_dir(&self) -> PathBuf {
        self.data_dir.join("saves")
    }

    #[must_use]
    pub fn preferences_path(&self) -> PathBuf {
        self.config_dir.join("preferences.toml")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadSource {
    Primary,
    BackupFallback,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicWriteReport {
    pub path: PathBuf,
    pub backup_path: PathBuf,
    pub content_digest: [u8; 32],
    pub bytes_written: usize,
    pub backup_updated: bool,
    pub previous_primary_digest: Option<[u8; 32]>,
}

impl AtomicWriteReport {
    #[must_use]
    pub fn content_digest_hex(&self) -> String {
        encode_digest_hex(&self.content_digest)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryStatus {
    PrimaryHealthy,
    RecoveredFromBackup,
}

#[derive(Debug)]
pub struct LoadRecoveryOutcome<T> {
    pub loaded: LoadedSave<T>,
    pub source: ReadSource,
    pub status: RecoveryStatus,
    pub loaded_path: PathBuf,
    pub content_digest: [u8; 32],
    pub bytes_read: usize,
    pub primary_error: Option<PersistError>,
    pub primary_error_summary: Option<String>,
}

impl<T> LoadRecoveryOutcome<T> {
    #[must_use]
    pub const fn recovered_from_backup(&self) -> bool {
        matches!(self.status, RecoveryStatus::RecoveredFromBackup)
    }

    #[must_use]
    pub fn backup_generation(&self) -> Option<u8> {
        if !self.recovered_from_backup() {
            return None;
        }
        let name = self.loaded_path.file_name().and_then(|raw| raw.to_str())?;
        if name.ends_with(".bak2") {
            Some(2)
        } else {
            Some(1)
        }
    }

    #[must_use]
    pub fn content_digest_hex(&self) -> String {
        encode_digest_hex(&self.content_digest)
    }
}

#[must_use]
pub fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

#[must_use]
pub fn primary_backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak1");
    PathBuf::from(os)
}

#[must_use]
pub fn secondary_backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak2");
    PathBuf::from(os)
}

#[must_use]
pub fn lock_path_for(dir: &Path) -> PathBuf {
    dir.join(SAVE_DIR_LOCK_FILE_NAME)
}

#[derive(Debug)]
pub struct SaveDirLock {
    lock_path: PathBuf,
}

impl SaveDirLock {
    pub fn try_acquire(dir: &Path) -> PersistResult<Self> {
        Self::acquire_with_retry(dir, 1, 0)
    }

    pub fn acquire(dir: &Path) -> PersistResult<Self> {
        Self::acquire_with_retry(
            dir,
            DEFAULT_DIR_LOCK_MAX_ATTEMPTS,
            DEFAULT_DIR_LOCK_RETRY_BACKOFF_MS,
        )
    }

    pub fn acquire_with_retry(
        dir: &Path,
        max_attempts: usize,
        backoff_ms: u64,
    ) -> PersistResult<Self> {
        fs::create_dir_all(dir).map_err(|err| PersistError::io("create_dir_all", dir, err))?;
        let lock_path = lock_path_for(dir);
        let attempts = max_attempts.max(1);

        for attempt in 0..attempts {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut file) => {
                    file.write_all(DIR_LOCK_MARKER_BYTES).map_err(|err| {
                        let _ = fs::remove_file(&lock_path);
                        PersistError::io("write_dir_lock", &lock_path, err)
                    })?;
                    file.sync_all().map_err(|err| {
                        let _ = fs::remove_file(&lock_path);
                        PersistError::io("sync_dir_lock", &lock_path, err)
                    })?;
                    sync_dir_best_effort(dir);
                    return Ok(Self { lock_path });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if attempt + 1 < attempts {
                        if backoff_ms > 0 {
                            let sleep_ms =
                                backoff_ms.saturating_mul(u64::try_from(attempt + 1).unwrap_or(1));
                            thread::sleep(Duration::from_millis(sleep_ms));
                        }
                    } else {
                        return Err(PersistError::DirectoryLockBusy {
                            path: lock_path,
                            attempts,
                        });
                    }
                }
                Err(err) => {
                    return Err(PersistError::io("acquire_dir_lock", &lock_path, err));
                }
            }
        }

        Err(PersistError::DirectoryLockBusy {
            path: lock_path,
            attempts,
        })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for SaveDirLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
        if let Some(parent) = self.lock_path.parent() {
            sync_dir_best_effort(parent);
        }
    }
}

#[must_use]
pub fn temp_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(TEMP_FILE_SUFFIX);
    PathBuf::from(os)
}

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
    let secondary_backup_path = secondary_backup_path_for(path);
    let mut backup_updated = false;
    let mut previous_primary_digest = None;

    if path.exists()
        && let Ok(existing_bytes) = fs::read(path)
        && let Ok(existing_report) = verify_envelope_integrity(&existing_bytes)
    {
        if backup_path.exists()
            && let Ok(existing_backup_bytes) = fs::read(&backup_path)
            && let Ok(existing_backup_report) = verify_envelope_integrity(&existing_backup_bytes)
        {
            write_file_atomic_verified_in_dir(
                parent,
                &secondary_backup_path,
                &existing_backup_bytes,
                &existing_backup_report.content_digest,
            )?;
            sync_dir_best_effort(parent);
        }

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
    remove_if_exists(&temp_path_for(&secondary_backup_path))?;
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
        Err(err @ PersistError::VersionTooNew { .. }) => return Err(err),
        Err(err) => err,
    };

    let candidates = [
        backup_path_for(path),
        primary_backup_path_for(path),
        secondary_backup_path_for(path),
    ];
    let mut last_backup_err = None;

    for candidate in candidates {
        if !candidate.exists() {
            continue;
        }
        match read_verified_and_decode_file(&candidate, codec) {
            Ok((loaded, content_digest, bytes_read)) => {
                let summary = primary_err.to_string();
                return Ok(LoadRecoveryOutcome {
                    loaded,
                    source: ReadSource::BackupFallback,
                    status: RecoveryStatus::RecoveredFromBackup,
                    loaded_path: candidate,
                    content_digest,
                    bytes_read,
                    primary_error: Some(primary_err),
                    primary_error_summary: Some(summary),
                });
            }
            Err(err @ PersistError::VersionTooNew { .. }) => return Err(err),
            Err(backup_err) => {
                last_backup_err = Some(backup_err);
            }
        }
    }

    match last_backup_err {
        Some(backup_err) => Err(PersistError::BackupFallbackFailed {
            primary: Box::new(primary_err),
            backup: Box::new(backup_err),
        }),
        None => Err(primary_err),
    }
}

#[derive(Debug)]
pub struct SlotReadOutcome<T> {
    pub loaded: LoadedSave<T>,
    pub source: ReadSource,
    pub primary_error: Option<PersistError>,
}

#[derive(Debug)]
pub struct SlotPeekOutcome {
    pub header: EnvelopeHeader,
    pub source: ReadSource,
    pub primary_error: Option<PersistError>,
}

#[derive(Debug, Clone)]
pub struct SaveSlotStore {
    root: PathBuf,
}

impl SaveSlotStore {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn primary_path(&self, slot: &str) -> PersistResult<PathBuf> {
        validate_slot_name(slot)?;
        Ok(self.root.join(format!("{slot}.{SAVE_FILE_EXTENSION}")))
    }

    pub fn backup_path(&self, slot: &str) -> PersistResult<PathBuf> {
        validate_slot_name(slot)?;
        Ok(self.root.join(format!("{slot}{BACKUP_FILE_SUFFIX}")))
    }

    pub fn primary_backup_alias_path(&self, slot: &str) -> PersistResult<PathBuf> {
        validate_slot_name(slot)?;
        Ok(self
            .root
            .join(format!("{slot}{PRIMARY_BACKUP_FILE_SUFFIX}")))
    }

    pub fn secondary_backup_path(&self, slot: &str) -> PersistResult<PathBuf> {
        validate_slot_name(slot)?;
        Ok(self
            .root
            .join(format!("{slot}{SECONDARY_BACKUP_FILE_SUFFIX}")))
    }

    pub fn write_atomic(&self, slot: &str, envelope_bytes: &[u8]) -> PersistResult<()> {
        let primary = self.primary_path(slot)?;
        let _ = atomic_write_with_backup(&primary, envelope_bytes)?;
        Ok(())
    }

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
        let primary_backup_alias = self.primary_backup_alias_path(slot)?;
        let secondary_backup = self.secondary_backup_path(slot)?;

        let primary_err = match read_and_decode_file(&primary, codec) {
            Ok(loaded) => {
                return Ok(SlotReadOutcome {
                    loaded,
                    source: ReadSource::Primary,
                    primary_error: None,
                });
            }
            Err(err @ PersistError::VersionTooNew { .. }) => return Err(err),
            Err(err) => err,
        };

        let mut last_backup_err = None;
        for candidate in [backup, primary_backup_alias, secondary_backup] {
            if !candidate.exists() {
                continue;
            }
            match read_and_decode_file(&candidate, codec) {
                Ok(loaded) => {
                    return Ok(SlotReadOutcome {
                        loaded,
                        source: ReadSource::BackupFallback,
                        primary_error: Some(primary_err),
                    });
                }
                Err(err @ PersistError::VersionTooNew { .. }) => return Err(err),
                Err(backup_err) => {
                    last_backup_err = Some(backup_err);
                }
            }
        }

        match last_backup_err {
            Some(backup_err) => Err(PersistError::BackupFallbackFailed {
                primary: Box::new(primary_err),
                backup: Box::new(backup_err),
            }),
            None => Err(primary_err),
        }
    }

    pub fn peek_slot_header(&self, slot: &str) -> PersistResult<SlotPeekOutcome> {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;
        let primary_backup_alias = self.primary_backup_alias_path(slot)?;
        let secondary_backup = self.secondary_backup_path(slot)?;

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

        let mut last_backup_err = None;
        for candidate in [backup, primary_backup_alias, secondary_backup] {
            if !candidate.exists() {
                continue;
            }
            match read_and_peek_file(&candidate) {
                Ok(header) => {
                    return Ok(SlotPeekOutcome {
                        header,
                        source: ReadSource::BackupFallback,
                        primary_error: Some(primary_err),
                    });
                }
                Err(backup_err) => {
                    last_backup_err = Some(backup_err);
                }
            }
        }

        match last_backup_err {
            Some(backup_err) => Err(PersistError::BackupFallbackFailed {
                primary: Box::new(primary_err),
                backup: Box::new(backup_err),
            }),
            None => Err(primary_err),
        }
    }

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
            if let Some(stem) = name_str.strip_suffix(SECONDARY_BACKUP_FILE_SUFFIX) {
                if validate_slot_name(stem).is_ok() {
                    names.insert(stem.to_owned());
                }
            } else if let Some(stem) = name_str.strip_suffix(PRIMARY_BACKUP_FILE_SUFFIX) {
                if validate_slot_name(stem).is_ok() {
                    names.insert(stem.to_owned());
                }
            } else if let Some(stem) = name_str.strip_suffix(BACKUP_FILE_SUFFIX) {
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

    pub fn delete_slot(&self, slot: &str) -> PersistResult<()> {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;
        let primary_backup_alias = self.primary_backup_alias_path(slot)?;
        let secondary_backup = self.secondary_backup_path(slot)?;
        remove_if_exists(&primary)?;
        remove_if_exists(&backup)?;
        remove_if_exists(&primary_backup_alias)?;
        remove_if_exists(&secondary_backup)?;
        remove_if_exists(&temp_path_for(&primary))?;
        remove_if_exists(&temp_path_for(&backup))?;
        remove_if_exists(&temp_path_for(&primary_backup_alias))?;
        remove_if_exists(&temp_path_for(&secondary_backup))?;
        Ok(())
    }

    pub fn cleanup_stale_temp_files(&self) -> PersistResult<Vec<PathBuf>> {
        cleanup_stale_temp_files(&self.root)
    }
}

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

pub(crate) fn write_verified_bytes_atomic(path: &Path, bytes: &[u8]) -> PersistResult<[u8; 32]> {
    let digest = compute_content_digest(bytes);
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|err| PersistError::io("create_dir_all", parent, err))?;
    write_file_atomic_verified_in_dir(parent, path, bytes, &digest)?;
    remove_if_exists(&temp_path_for(path))?;
    sync_dir_best_effort(parent);
    Ok(digest)
}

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

    #[test]
    fn dir_lock_enforces_exclusivity_and_releases_on_drop() {
        let Ok(temp_dir) = TempDir::new() else {
            panic!("failed to create TempDir");
        };
        let Ok(lock) = super::SaveDirLock::try_acquire(temp_dir.path()) else {
            panic!("initial lock acquire failed");
        };
        assert!(lock.path().exists());

        let second = super::SaveDirLock::acquire_with_retry(temp_dir.path(), 2, 1);
        assert!(matches!(
            second,
            Err(PersistError::DirectoryLockBusy { attempts: 2, .. })
        ));

        let lock_path = lock.path().to_path_buf();
        drop(lock);
        assert!(!lock_path.exists());

        let reacquired = super::SaveDirLock::try_acquire(temp_dir.path());
        assert!(reacquired.is_ok());
    }

    #[test]
    fn bak1_alias_is_recognized_by_fallback_and_listing() {
        let Ok(temp_dir) = TempDir::new() else {
            panic!("failed to create TempDir");
        };
        let store = SaveSlotStore::new(temp_dir.path());
        let codec = make_codec();
        let state = DummyState {
            step: 42,
            name: String::from("bak1_only"),
        };
        let Ok(encoded) = codec.encode(&state, &make_preview("bak1", 42)) else {
            panic!("encode failed");
        };
        let Ok(bak1_path) = store.primary_backup_alias_path("slot_bak1") else {
            panic!("bak1 path failed");
        };
        assert!(fs::write(&bak1_path, &encoded).is_ok());

        let Ok(slots) = store.list_slots() else {
            panic!("list_slots failed");
        };
        assert_eq!(slots, vec![String::from("slot_bak1")]);

        let Ok(primary) = store.primary_path("slot_bak1") else {
            panic!("primary path failed");
        };
        let Ok(outcome) = super::load_with_backup_fallback(&primary, &codec) else {
            panic!("fallback to bak1 failed");
        };
        assert_eq!(outcome.loaded.data, state);
        assert_eq!(outcome.backup_generation(), Some(1));
    }
}

//! 确定性多槽位存档管理器（`SaveSlotManager`）、槽位元数据（`SaveSlotMeta`）与自动存档轮转环（`AutosaveRing`）。
//!
//! 100% 纯 CPU 无头确定性设计：
//! - 零 `HashMap` / `HashSet` / `Instant::now` / `SystemTime` 依赖；
//! - 所有槽位按单调逻辑版本号（`logical_version`）与槽位名（`slot_name`）全序排列；
//! - 严格拦截空名、`..`、`/`、`\`、控制字符与 Windows 保留设备名，并校验解析路径严格位于根目录内；
//! - 支持全槽位批量完整性校验（`verify_all_slots`）与最大自动存档配额上限的确定性轮转清理。

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::envelope::{EnvelopeIntegrityReport, SlotPreview, verify_envelope_integrity};
use crate::error::{PersistError, PersistResult};
use crate::save::SaveCodec;
use crate::storage::{
    AtomicWriteReport, BACKUP_FILE_SUFFIX, LoadRecoveryOutcome, ReadSource,
    atomic_write_with_backup, cleanup_stale_temp_files, load_with_backup_fallback, temp_path_for,
    validate_slot_name,
};

/// 存储在 `SlotPreview.tags` 中的逻辑版本号元数据键。
pub const SLOT_LOGICAL_VERSION_TAG: &str = "unbound.logical_version";

/// 存储在 `SlotPreview.tags` 中的槽位类型元数据键（`manual` / `autosave`）。
pub const SLOT_KIND_TAG: &str = "unbound.slot_kind";

/// 默认自动存档槽位前缀。
pub const DEFAULT_AUTOSAVE_PREFIX: &str = "autosave";

const PRIMARY_FILE_SUFFIX: &str = ".ubnd";
const SLOT_KIND_MANUAL_VALUE: &str = "manual";
const SLOT_KIND_AUTOSAVE_VALUE: &str = "autosave";
const MAX_AUTOSAVE_PREFIX_LEN: usize = 48;

/// 存档槽位分类（手动命名槽位或自动存档轮转环槽位）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SaveSlotKind {
    /// 手动命名存档槽位。
    Manual,
    /// 由 [`AutosaveRing`] 管理的自动存档槽位。
    Autosave,
}

impl SaveSlotKind {
    const fn as_tag_value(self) -> &'static str {
        match self {
            Self::Manual => SLOT_KIND_MANUAL_VALUE,
            Self::Autosave => SLOT_KIND_AUTOSAVE_VALUE,
        }
    }

    fn from_tag_value(value: Option<&str>) -> Self {
        match value {
            Some(SLOT_KIND_AUTOSAVE_VALUE) => Self::Autosave,
            _ => Self::Manual,
        }
    }
}

/// 单个存档槽位的确定性元数据摘要（零系统时钟依赖）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveSlotMeta {
    /// 合法槽位名称。
    pub slot_name: String,
    /// 槽位类型（手动或自动存档）。
    pub kind: SaveSlotKind,
    /// 单调逻辑版本号，用于无时钟全序排列。
    pub logical_version: u64,
    /// 业务存档 Schema 版本号。
    pub schema_version: u32,
    /// 槽位预览元数据。
    pub preview: SlotPreview,
    /// 当前生效数据的来源（主存档或 `.bak` 回退）。
    pub active_source: ReadSource,
    /// 生效文件的 32 字节 `BLAKE3` 内容摘要。
    pub content_digest: [u8; 32],
    /// 生效文件的字节长度。
    pub byte_len: usize,
    /// 磁盘上是否存在对应的 `.bak` 滚动备份文件。
    pub has_backup: bool,
}

impl SaveSlotMeta {
    /// “最新优先”确定性全序比较：先按 `logical_version` 降序，再按 `slot_name` 字典序升序。
    #[must_use]
    pub fn cmp_newest_first(&self, other: &Self) -> Ordering {
        other
            .logical_version
            .cmp(&self.logical_version)
            .then_with(|| self.slot_name.cmp(&other.slot_name))
    }

    /// “从旧到新”确定性全序比较：先按 `logical_version` 升序，再按 `slot_name` 字典序升序。
    #[must_use]
    pub fn cmp_oldest_first(&self, other: &Self) -> Ordering {
        self.logical_version
            .cmp(&other.logical_version)
            .then_with(|| self.slot_name.cmp(&other.slot_name))
    }

    /// 返回生效文件的小写十六进制 `BLAKE3` 内容摘要。
    #[must_use]
    pub fn content_digest_hex(&self) -> String {
        encode_digest_hex(&self.content_digest)
    }
}

/// 单个槽位完整性批量巡检的健康状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotHealth {
    /// 主存档完整且通过信封校验。
    Healthy,
    /// 主存档缺失或损坏，但 `.bak` 滚动备份完整可恢复。
    RecoveredViaBackup {
        /// 主存档校验失败的可读原因摘要。
        primary_error: String,
    },
    /// 主存档不可用，且不存在可用 `.bak`（或 `.bak` 同样损坏）。
    Corrupted {
        /// 主存档校验失败的可读原因摘要。
        primary_error: String,
        /// 若 `.bak` 文件存在但同样损坏，记录其校验失败摘要。
        backup_error: Option<String>,
    },
}

/// 单个槽位的完整性校验条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotVerificationEntry {
    /// 槽位名称。
    pub slot_name: String,
    /// 槽位健康状态。
    pub health: SlotHealth,
    /// 若主存档校验通过，记录其 32 字节 `BLAKE3` 摘要。
    pub primary_digest: Option<[u8; 32]>,
    /// 若 `.bak` 备份校验通过，记录其 32 字节 `BLAKE3` 摘要。
    pub backup_digest: Option<[u8; 32]>,
    /// 若槽位整体可用（健康或可从 `.bak` 恢复），附带解析出的 [`SaveSlotMeta`]。
    pub meta: Option<SaveSlotMeta>,
}

/// 全目录槽位完整性批量校验汇总报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotVerificationSummary {
    /// 按槽位名确定性排序的全部校验条目。
    pub entries: Vec<SlotVerificationEntry>,
    /// 扫描到的总槽位数。
    pub total_slots: usize,
    /// 主存档健康的槽位数。
    pub healthy_count: usize,
    /// 需通过 `.bak` 回退恢复的槽位数。
    pub recovered_count: usize,
    /// 主/备均不可用的损坏槽位数。
    pub corrupted_count: usize,
}

impl SlotVerificationSummary {
    /// 当全部槽位均处于健康或可从 `.bak` 恢复状态（无彻底损坏槽位）时返回 `true`。
    #[must_use]
    pub const fn all_valid(&self) -> bool {
        self.corrupted_count == 0
    }

    /// 当全部槽位主存档均完好且无需 `.bak` 回退时返回 `true`。
    #[must_use]
    pub const fn all_primary_healthy(&self) -> bool {
        self.recovered_count == 0 && self.corrupted_count == 0
    }
}

/// 自动存档轮转写入后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutosaveRotationReport {
    /// 本次新写入的自动存档槽位名。
    pub written_slot: String,
    /// 本次写入分配的单调逻辑版本号。
    pub logical_version: u64,
    /// 本次写入分配的自动存档序号。
    pub sequence: u64,
    /// 本次原子落盘报告。
    pub write_report: AtomicWriteReport,
    /// 超出最大配额而被确定性清理的旧自动存档槽位名列表（按清理顺序排列）。
    pub evicted_slots: Vec<String>,
    /// 轮转完成后当前保留的自动存档槽位名列表（按最新优先排序）。
    pub retained_slots: Vec<String>,
}

/// 确定性多槽位存档管理器，负责路径穿越防护、逻辑版本全序排列、原子落盘与批量完整性校验。
#[derive(Debug, Clone)]
pub struct SaveSlotManager {
    root: PathBuf,
    next_logical_version: u64,
}

impl SaveSlotManager {
    /// 初始化指向指定存档根目录的槽位管理器，并从已有健康槽位中确定性恢复下一个逻辑版本号（零系统时钟依赖）。
    ///
    /// # Errors
    ///
    /// 当根目录已存在但无法读取目录项时返回 I/O 错误。
    pub fn new(root: impl Into<PathBuf>) -> PersistResult<Self> {
        let root = root.into();
        let mut manager = Self {
            root,
            next_logical_version: 1,
        };
        let summary = manager.verify_all_slots()?;
        let max_version = summary
            .entries
            .iter()
            .filter_map(|entry| entry.meta.as_ref().map(|meta| meta.logical_version))
            .max()
            .unwrap_or(0);
        manager.next_logical_version = max_version.saturating_add(1).max(1);
        Ok(manager)
    }

    /// 返回当前管理的存档根目录。
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 返回下一次自动分配的逻辑版本号。
    #[must_use]
    pub const fn next_logical_version(&self) -> u64 {
        self.next_logical_version
    }

    /// 重新扫描目录中全部可用槽位，确定性同步单调逻辑版本号水位线（不回退、不溢出回绕）。
    ///
    /// # Errors
    ///
    /// 当目录读取失败时返回 I/O 错误。
    pub fn sync_logical_version(&mut self) -> PersistResult<u64> {
        let summary = self.verify_all_slots()?;
        let max_version = summary
            .entries
            .iter()
            .filter_map(|entry| entry.meta.as_ref().map(|meta| meta.logical_version))
            .max()
            .unwrap_or(0);
        let candidate = max_version.saturating_add(1).max(1);
        if candidate > self.next_logical_version {
            self.next_logical_version = candidate;
        }
        Ok(self.next_logical_version)
    }

    /// 确定性清理存档根目录中残留的 `.tmp` 半写临时文件，返回已删除路径列表（按字典序排列）。
    ///
    /// # Errors
    ///
    /// 当目录读取或删除残留临时文件失败时返回 [`PersistError::Io`]。
    pub fn cleanup_stale_temp_files(&self) -> PersistResult<Vec<PathBuf>> {
        cleanup_stale_temp_files(&self.root)
    }

    /// 计算经过路径穿越防护校验的主存档文件路径 `<root>/<slot>.ubnd`。
    ///
    /// # Errors
    ///
    /// 当槽位名包含 `..`、`/`、`\`、空名、非法字符或越界路径时返回 [`PersistError::InvalidSlotName`]。
    pub fn primary_path(&self, slot: &str) -> PersistResult<PathBuf> {
        self.resolve_safe_file(slot, PRIMARY_FILE_SUFFIX)
    }

    /// 计算经过路径穿越防护校验的 `.bak` 滚动备份路径 `<root>/<slot>.ubnd.bak`。
    ///
    /// # Errors
    ///
    /// 当槽位名包含 `..`、`/`、`\`、空名、非法字符或越界路径时返回 [`PersistError::InvalidSlotName`]。
    pub fn backup_path(&self, slot: &str) -> PersistResult<PathBuf> {
        self.resolve_safe_file(slot, BACKUP_FILE_SUFFIX)
    }

    /// 分配新的单调逻辑版本号并原子写入手动存档槽位。
    ///
    /// # Errors
    ///
    /// 当槽位名非法、编码失败或原子落盘失败时返回 [`PersistError`]。
    pub fn save_slot<T>(
        &mut self,
        slot: &str,
        codec: &SaveCodec<T>,
        data: &T,
        preview: &SlotPreview,
    ) -> PersistResult<AtomicWriteReport>
    where
        T: Serialize + DeserializeOwned,
    {
        let version = self.next_logical_version;
        self.save_slot_with_kind(slot, SaveSlotKind::Manual, version, codec, data, preview)
    }

    /// 使用调用方指定的逻辑版本号原子写入手动存档槽位，并同步推进内部版本号水位线。
    ///
    /// # Errors
    ///
    /// 当槽位名非法、编码失败或原子落盘失败时返回 [`PersistError`]。
    pub fn save_slot_at_version<T>(
        &mut self,
        slot: &str,
        logical_version: u64,
        codec: &SaveCodec<T>,
        data: &T,
        preview: &SlotPreview,
    ) -> PersistResult<AtomicWriteReport>
    where
        T: Serialize + DeserializeOwned,
    {
        self.save_slot_with_kind(
            slot,
            SaveSlotKind::Manual,
            logical_version,
            codec,
            data,
            preview,
        )
    }

    /// 按显式槽位类型与逻辑版本号原子写入指定槽位。
    ///
    /// # Errors
    ///
    /// 当槽位名非法、编码失败或原子落盘失败时返回 [`PersistError`]。
    pub fn save_slot_with_kind<T>(
        &mut self,
        slot: &str,
        kind: SaveSlotKind,
        logical_version: u64,
        codec: &SaveCodec<T>,
        data: &T,
        preview: &SlotPreview,
    ) -> PersistResult<AtomicWriteReport>
    where
        T: Serialize + DeserializeOwned,
    {
        let primary = self.primary_path(slot)?;
        let mut stamped_preview = preview.clone();
        stamped_preview.tags.insert(
            String::from(SLOT_LOGICAL_VERSION_TAG),
            logical_version.to_string(),
        );
        stamped_preview.tags.insert(
            String::from(SLOT_KIND_TAG),
            String::from(kind.as_tag_value()),
        );

        let envelope_bytes = codec.encode(data, &stamped_preview)?;
        let report = atomic_write_with_backup(&primary, &envelope_bytes)?;
        let candidate_next = logical_version.saturating_add(1).max(1);
        if candidate_next > self.next_logical_version {
            self.next_logical_version = candidate_next;
        }
        Ok(report)
    }

    /// 加载指定槽位存档，主档损坏或半写时自动回退至 `.bak` 并返回结构化 [`LoadRecoveryOutcome`]。
    ///
    /// # Errors
    ///
    /// 当槽位名非法、主档不存在且无备份、或主/备双损坏时返回 [`PersistError`]。
    pub fn load_slot<T>(
        &self,
        slot: &str,
        codec: &SaveCodec<T>,
    ) -> PersistResult<LoadRecoveryOutcome<T>>
    where
        T: Serialize + DeserializeOwned,
    {
        let primary = self.primary_path(slot)?;
        load_with_backup_fallback(&primary, codec)
    }

    /// 删除指定槽位的主存档与 `.bak` 滚动备份（文件不存在时静默忽略）。
    ///
    /// # Errors
    ///
    /// 当槽位名非法或删除文件失败时返回 [`PersistError`]。
    pub fn delete_slot(&self, slot: &str) -> PersistResult<()> {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;
        remove_if_exists(&primary)?;
        remove_if_exists(&backup)?;
        remove_if_exists(&temp_path_for(&primary))?;
        remove_if_exists(&temp_path_for(&backup))?;
        Ok(())
    }

    /// 读取单个槽位的确定性元数据（主档损坏时自动回退至 `.bak` 校验）。
    ///
    /// # Errors
    ///
    /// 当槽位名非法或主/备均不可用时返回 [`PersistError`]。
    pub fn slot_meta(&self, slot: &str) -> PersistResult<SaveSlotMeta> {
        let primary = self.primary_path(slot)?;
        let backup = self.backup_path(slot)?;
        let has_backup = backup.exists();

        let primary_err = match inspect_envelope_file(&primary) {
            Ok(report) => {
                return Ok(meta_from_report(
                    slot,
                    report,
                    ReadSource::Primary,
                    has_backup,
                ));
            }
            Err(err) => err,
        };

        if !has_backup {
            return Err(primary_err);
        }

        match inspect_envelope_file(&backup) {
            Ok(report) => Ok(meta_from_report(
                slot,
                report,
                ReadSource::BackupFallback,
                true,
            )),
            Err(backup_err) => Err(PersistError::BackupFallbackFailed {
                primary: Box::new(primary_err),
                backup: Box::new(backup_err),
            }),
        }
    }

    /// 列出目录中全部合法槽位名（按字典序去重排列，含主档或 `.bak` 存在的槽位）。
    ///
    /// # Errors
    ///
    /// 当目录读取失败时返回 I/O 错误；目录不存在时返回空列表。
    pub fn list_slot_names(&self) -> PersistResult<Vec<String>> {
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

    /// 列出全部可用槽位元数据，按“逻辑版本号降序 -> 槽位名字典序升序”全序排列。
    ///
    /// # Errors
    ///
    /// 当目录读取失败时返回 I/O 错误。
    pub fn list_slots(&self) -> PersistResult<Vec<SaveSlotMeta>> {
        let mut metas = self.collect_valid_slot_metas()?;
        metas.sort_by(SaveSlotMeta::cmp_newest_first);
        Ok(metas)
    }

    /// 列出全部可用槽位元数据，按“逻辑版本号升序 -> 槽位名字典序升序”全序排列。
    ///
    /// # Errors
    ///
    /// 当目录读取失败时返回 I/O 错误。
    pub fn list_slots_oldest_first(&self) -> PersistResult<Vec<SaveSlotMeta>> {
        let mut metas = self.collect_valid_slot_metas()?;
        metas.sort_by(SaveSlotMeta::cmp_oldest_first);
        Ok(metas)
    }

    /// 批量校验目录中所有槽位的主存档与 `.bak` 滚动备份完整性，返回确定性汇总报告。
    ///
    /// 单个槽位损坏不会中断巡检，报告会精准区分健康、可回退恢复与双侧损坏槽位。
    ///
    /// # Errors
    ///
    /// 当目录读取失败时返回 I/O 错误。
    pub fn verify_all_slots(&self) -> PersistResult<SlotVerificationSummary> {
        let names = self.list_slot_names()?;
        let mut entries = Vec::with_capacity(names.len());
        let mut healthy_count = 0_usize;
        let mut recovered_count = 0_usize;
        let mut corrupted_count = 0_usize;

        for slot_name in names {
            let primary = self.primary_path(&slot_name)?;
            let backup = self.backup_path(&slot_name)?;
            let has_backup = backup.exists();

            let primary_res = inspect_envelope_file(&primary);
            let backup_res = if has_backup {
                Some(inspect_envelope_file(&backup))
            } else {
                None
            };

            let primary_digest = primary_res.as_ref().ok().map(|rep| rep.content_digest);
            let backup_digest = backup_res
                .as_ref()
                .and_then(|res| res.as_ref().ok().map(|rep| rep.content_digest));

            let (health, meta) = match (primary_res, backup_res) {
                (Ok(primary_report), _) => {
                    healthy_count += 1;
                    let meta = meta_from_report(
                        &slot_name,
                        primary_report,
                        ReadSource::Primary,
                        has_backup,
                    );
                    (SlotHealth::Healthy, Some(meta))
                }
                (Err(primary_err), Some(Ok(backup_report))) => {
                    recovered_count += 1;
                    let meta = meta_from_report(
                        &slot_name,
                        backup_report,
                        ReadSource::BackupFallback,
                        true,
                    );
                    (
                        SlotHealth::RecoveredViaBackup {
                            primary_error: primary_err.to_string(),
                        },
                        Some(meta),
                    )
                }
                (Err(primary_err), Some(Err(backup_err))) => {
                    corrupted_count += 1;
                    (
                        SlotHealth::Corrupted {
                            primary_error: primary_err.to_string(),
                            backup_error: Some(backup_err.to_string()),
                        },
                        None,
                    )
                }
                (Err(primary_err), None) => {
                    corrupted_count += 1;
                    (
                        SlotHealth::Corrupted {
                            primary_error: primary_err.to_string(),
                            backup_error: None,
                        },
                        None,
                    )
                }
            };

            entries.push(SlotVerificationEntry {
                slot_name,
                health,
                primary_digest,
                backup_digest,
                meta,
            });
        }

        let total_slots = entries.len();
        Ok(SlotVerificationSummary {
            entries,
            total_slots,
            healthy_count,
            recovered_count,
            corrupted_count,
        })
    }

    fn collect_valid_slot_metas(&self) -> PersistResult<Vec<SaveSlotMeta>> {
        let summary = self.verify_all_slots()?;
        Ok(summary
            .entries
            .into_iter()
            .filter_map(|entry| entry.meta)
            .collect())
    }

    fn resolve_safe_file(&self, slot: &str, suffix: &str) -> PersistResult<PathBuf> {
        validate_slot_name(slot)?;
        let file_name = format!("{slot}{suffix}");
        let file_path = Path::new(&file_name);
        let mut components = file_path.components();
        match (components.next(), components.next()) {
            (Some(Component::Normal(_)), None) => {}
            _ => return Err(PersistError::InvalidSlotName(slot.to_owned())),
        }

        let resolved = self.root.join(&file_name);
        if resolved.parent() != Some(self.root.as_path()) {
            return Err(PersistError::InvalidSlotName(slot.to_owned()));
        }
        Ok(resolved)
    }
}

/// 确定性自动存档轮转环，按单调序号与逻辑版本号轮转写入并自动清理超出配额上限的最旧自动存档。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutosaveRing {
    prefix: String,
    max_slots: usize,
    next_sequence: u64,
}

impl AutosaveRing {
    /// 创建自动存档轮转环并校验前缀合法性与配额上限（`max_slots >= 1`）。
    ///
    /// # Errors
    ///
    /// 当 `prefix` 不符合槽位名安全规范或长度超过 48 字节时返回 [`PersistError::InvalidSlotName`]；
    /// 当 `max_slots == 0` 时返回 [`PersistError::InvalidAutosaveQuota`]。
    pub fn new(prefix: impl Into<String>, max_slots: usize) -> PersistResult<Self> {
        let prefix = prefix.into();
        validate_slot_name(&prefix)?;
        if prefix.len() > MAX_AUTOSAVE_PREFIX_LEN {
            return Err(PersistError::InvalidSlotName(prefix));
        }
        if max_slots == 0 {
            return Err(PersistError::InvalidAutosaveQuota { max_slots });
        }
        Ok(Self {
            prefix,
            max_slots,
            next_sequence: 1,
        })
    }

    /// 使用默认前缀 `"autosave"` 创建自动存档轮转环。
    ///
    /// # Errors
    ///
    /// 当 `max_slots == 0` 时返回 [`PersistError::InvalidAutosaveQuota`]。
    pub fn with_default_prefix(max_slots: usize) -> PersistResult<Self> {
        Self::new(DEFAULT_AUTOSAVE_PREFIX, max_slots)
    }

    /// 返回当前自动存档槽位前缀。
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// 返回允许保留的最大自动存档槽位数上限。
    #[must_use]
    pub const fn max_slots(&self) -> usize {
        self.max_slots
    }

    /// 返回下一次自动存档分配的序号。
    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// 调整最大自动存档槽位配额上限（不自动删除旧档，可随后调用 [`Self::prune`] 生效）。
    ///
    /// # Errors
    ///
    /// 当 `max_slots == 0` 时返回 [`PersistError::InvalidAutosaveQuota`]。
    pub fn set_max_slots(&mut self, max_slots: usize) -> PersistResult<()> {
        if max_slots == 0 {
            return Err(PersistError::InvalidAutosaveQuota { max_slots });
        }
        self.max_slots = max_slots;
        Ok(())
    }

    /// 根据自动存档序号构造确定性槽位名 `<prefix>_<sequence:06>`。
    #[must_use]
    pub fn slot_name_for_sequence(&self, sequence: u64) -> String {
        format!("{}_{sequence:06}", self.prefix)
    }

    /// 解析属于当前轮转环前缀的槽位序号；若不属于本环则返回 `None`。
    #[must_use]
    pub fn parse_sequence(&self, slot_name: &str) -> Option<u64> {
        let rest = slot_name.strip_prefix(&self.prefix)?;
        let digits = rest.strip_prefix('_')?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u64>().ok()
    }

    /// 从磁盘已有轮转环槽位中确定性恢复下一次自动存档序号（零系统时钟依赖）。
    ///
    /// # Errors
    ///
    /// 当目录扫描失败时返回 I/O 错误。
    pub fn sync_from_manager(&mut self, manager: &SaveSlotManager) -> PersistResult<()> {
        let names = manager.list_slot_names()?;
        let max_seq = names
            .iter()
            .filter_map(|name| self.parse_sequence(name))
            .max()
            .unwrap_or(0);
        let candidate = max_seq.saturating_add(1).max(1);
        if candidate > self.next_sequence {
            self.next_sequence = candidate;
        }
        Ok(())
    }

    /// 写入一条新的自动存档并执行配额上限轮转清理，返回结构化 [`AutosaveRotationReport`]。
    ///
    /// 仅管理归属当前 `prefix` 的自动存档槽位，绝不触碰任何手动命名槽位。
    ///
    /// # Errors
    ///
    /// 当编码、原子写入或旧档清理失败时返回 [`PersistError`]。
    pub fn record_autosave<T>(
        &mut self,
        manager: &mut SaveSlotManager,
        codec: &SaveCodec<T>,
        data: &T,
        preview: &SlotPreview,
    ) -> PersistResult<AutosaveRotationReport>
    where
        T: Serialize + DeserializeOwned,
    {
        self.sync_from_manager(manager)?;
        let logical_version = manager.sync_logical_version()?;
        let sequence = self.next_sequence;
        let written_slot = self.slot_name_for_sequence(sequence);
        let write_report = manager.save_slot_with_kind(
            &written_slot,
            SaveSlotKind::Autosave,
            logical_version,
            codec,
            data,
            preview,
        )?;
        self.next_sequence = sequence.saturating_add(1).max(1);

        let evicted_slots = self.prune_preserving(manager, Some(&written_slot))?;
        let retained_slots = self
            .list_ring_slots(manager)?
            .into_iter()
            .map(|meta| meta.slot_name)
            .collect();

        Ok(AutosaveRotationReport {
            written_slot,
            logical_version,
            sequence,
            write_report,
            evicted_slots,
            retained_slots,
        })
    }

    /// 按确定性优先级淘汰超出 `max_slots` 的最旧自动存档：
    /// 1. 优先清理双侧损坏的无效环槽位；
    /// 2. 其余按 `(logical_version 升序, sequence 数值升序, slot_name 字典序升序)` 淘汰。
    ///
    /// 仅清理归属本轮转环前缀的槽位，返回被删除的槽位名列表（按清理顺序排列）。
    ///
    /// # Errors
    ///
    /// 当目录扫描或删除文件失败时返回 [`PersistError`]。
    pub fn prune(&self, manager: &SaveSlotManager) -> PersistResult<Vec<String>> {
        self.prune_preserving(manager, None)
    }

    fn prune_preserving(
        &self,
        manager: &SaveSlotManager,
        protected_slot: Option<&str>,
    ) -> PersistResult<Vec<String>> {
        let summary = manager.verify_all_slots()?;
        let mut ring_candidates: Vec<(bool, bool, u64, u64, String)> = summary
            .entries
            .into_iter()
            .filter_map(|entry| {
                let seq = self.parse_sequence(&entry.slot_name)?;
                let is_protected = protected_slot == Some(entry.slot_name.as_str());
                let is_valid = entry.meta.is_some();
                let version = entry.meta.map_or(0, |meta| meta.logical_version);
                Some((is_protected, is_valid, version, seq, entry.slot_name))
            })
            .collect();

        if ring_candidates.len() <= self.max_slots {
            return Ok(Vec::new());
        }

        ring_candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.3.cmp(&b.3))
                .then_with(|| a.4.cmp(&b.4))
        });
        let excess = ring_candidates.len() - self.max_slots;
        let mut evicted = Vec::with_capacity(excess);
        for (_, _, _, _, slot_name) in ring_candidates.into_iter().take(excess) {
            manager.delete_slot(&slot_name)?;
            evicted.push(slot_name);
        }
        Ok(evicted)
    }

    /// 列出归属当前轮转环的全部可用自动存档元数据（按 `logical_version` 降序、`sequence` 降序、`slot_name` 升序全序排列）。
    ///
    /// # Errors
    ///
    /// 当目录读取失败时返回 I/O 错误。
    pub fn list_ring_slots(&self, manager: &SaveSlotManager) -> PersistResult<Vec<SaveSlotMeta>> {
        let mut metas: Vec<SaveSlotMeta> = manager
            .list_slots()?
            .into_iter()
            .filter(|meta| self.parse_sequence(&meta.slot_name).is_some())
            .collect();
        metas.sort_by(|a, b| {
            let seq_a = self.parse_sequence(&a.slot_name).unwrap_or(0);
            let seq_b = self.parse_sequence(&b.slot_name).unwrap_or(0);
            b.logical_version
                .cmp(&a.logical_version)
                .then_with(|| seq_b.cmp(&seq_a))
                .then_with(|| a.slot_name.cmp(&b.slot_name))
        });
        Ok(metas)
    }
}

fn inspect_envelope_file(path: &Path) -> PersistResult<EnvelopeIntegrityReport> {
    let bytes = fs::read(path).map_err(|err| PersistError::io("read", path, err))?;
    verify_envelope_integrity(&bytes)
}

fn meta_from_report(
    slot_name: &str,
    report: EnvelopeIntegrityReport,
    active_source: ReadSource,
    has_backup: bool,
) -> SaveSlotMeta {
    let logical_version = report
        .header
        .preview
        .tags
        .get(SLOT_LOGICAL_VERSION_TAG)
        .and_then(|raw| raw.parse::<u64>().ok())
        .unwrap_or(0);
    let kind = SaveSlotKind::from_tag_value(
        report
            .header
            .preview
            .tags
            .get(SLOT_KIND_TAG)
            .map(String::as_str),
    );
    SaveSlotMeta {
        slot_name: slot_name.to_owned(),
        kind,
        logical_version,
        schema_version: report.header.schema_version,
        preview: report.header.preview,
        active_source,
        content_digest: report.content_digest,
        byte_len: report.total_bytes,
        has_backup,
    }
}

fn remove_if_exists(path: &Path) -> PersistResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(PersistError::io("remove_file", path, err)),
    }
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

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::{AutosaveRing, SaveSlotManager};
    use crate::error::PersistError;

    #[test]
    fn autosave_ring_rejects_zero_quota_and_invalid_prefix() {
        assert!(matches!(
            AutosaveRing::new("autosave", 0),
            Err(PersistError::InvalidAutosaveQuota { max_slots: 0 })
        ));
        assert!(matches!(
            AutosaveRing::new("../escape", 3),
            Err(PersistError::InvalidSlotName(_))
        ));
        assert!(matches!(
            AutosaveRing::new("", 3),
            Err(PersistError::InvalidSlotName(_))
        ));
    }

    #[test]
    fn manager_blocks_path_traversal_on_paths() {
        let Ok(temp_dir) = TempDir::new() else {
            panic!("failed to create TempDir");
        };
        let Ok(manager) = SaveSlotManager::new(temp_dir.path()) else {
            panic!("failed to create SaveSlotManager");
        };
        for bad in ["", ".", "..", "../etc", "a/b", "a\\b", "CON"] {
            assert!(matches!(
                manager.primary_path(bad),
                Err(PersistError::InvalidSlotName(_))
            ));
            assert!(matches!(
                manager.backup_path(bad),
                Err(PersistError::InvalidSlotName(_))
            ));
        }
    }
}

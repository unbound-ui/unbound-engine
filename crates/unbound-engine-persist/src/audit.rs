//! 确定性存档信封批量校验与多版本 Schema 迁移预演（`dry_run`）审计模块。
//!
//! 100% 纯 CPU 无头确定性设计：
//! - 零 `HashMap` / `HashSet` / `Instant::now` / `SystemTime` 依赖；
//! - 按槽位名字典序全序扫描目录与内存信封集合，双跑逐字节与 `BLAKE3` 摘要严格一致；
//! - 精准识别最新健康槽位、待迁移槽位、`.bak` 回退恢复槽位、不兼容版本号槽位与损坏槽位；
//! - 任意截断、魔数篡改、校验和错误、OOM 长度炸弹、超深嵌套或畸形载荷均零 panic 隔离记录。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::canonical_ron::{CanonicalRonDocument, to_canonical_ron, to_canonical_ron_string};
use crate::envelope::{
    compute_content_digest, compute_content_digest_hex, verify_envelope_integrity,
};
use crate::error::{PersistError, PersistResult};
use crate::save::{MigrationReport, SaveCodec, SchemaMigrator};
use crate::storage::{BACKUP_FILE_SUFFIX, ReadSource, validate_slot_name};

const PRIMARY_FILE_SUFFIX: &str = ".ubnd";

/// 单个槽位在批量迁移审计中的分类状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotAuditStatus {
    /// 槽位信封完整且 Schema 版本已等于目标版本，无需迁移。
    UpToDate,
    /// 槽位信封完整且 Schema 版本低于目标版本，`dry_run` 预演通过，可安全升级迁移。
    NeedsMigration {
        /// 存档当前 Schema 版本号。
        from_version: u32,
        /// 本次审计的目标 Schema 版本号。
        target_version: u32,
        /// 需要执行的迁移跳数。
        hop_count: usize,
        /// 完整有序迁移版本路径（含起止版本）。
        version_path: Vec<u32>,
    },
    /// 槽位信封完整但 Schema 版本与当前迁移器不兼容（如未来版本、缺失迁移链、环路或预演失败）。
    IncompatibleVersion {
        /// 信封头记录的 Schema 版本号。
        found_version: u32,
        /// 本次审计的目标 Schema 版本号。
        target_version: u32,
        /// 不兼容或预演失败的可读原因摘要。
        reason: String,
    },
    /// 槽位主档损坏且无可用 `.bak` 备份（或主/备双侧均损坏）。
    Corrupted {
        /// 主存档校验失败原因。
        primary_error: String,
        /// 若存在 `.bak` 备份且同样失败，记录其失败原因。
        backup_error: Option<String>,
    },
}

/// 单个槽位 `dry_run` 迁移预演的确定性摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotDryRunSummary {
    /// 预演起始 Schema 版本号。
    pub from_version: u32,
    /// 预演目标 Schema 版本号。
    pub target_version: u32,
    /// 预演经过的有序版本路径。
    pub version_path: Vec<u32>,
    /// 预演执行的迁移步数。
    pub step_count: usize,
    /// 迁移前原始载荷的小写十六进制 `BLAKE3` 摘要。
    pub initial_digest_hex: String,
    /// 迁移后最终载荷的小写十六进制 `BLAKE3` 摘要。
    pub final_digest_hex: String,
}

impl From<&MigrationReport> for SlotDryRunSummary {
    fn from(report: &MigrationReport) -> Self {
        Self {
            from_version: report.from_version,
            target_version: report.target_version,
            version_path: report.version_path.clone(),
            step_count: report.step_count(),
            initial_digest_hex: report.initial_digest_hex(),
            final_digest_hex: report.final_digest_hex(),
        }
    }
}

/// 单个存档槽位的完整批量审计条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotAuditEntry {
    /// 槽位名称。
    pub slot_name: String,
    /// 审计状态分类。
    pub status: SlotAuditStatus,
    /// 实际用于审计的有效数据来源（主档或 `.bak` 回退）；彻底损坏时为 `None`。
    pub active_source: Option<ReadSource>,
    /// 若信封头解析通过，记录其 Schema 版本号。
    pub schema_version: Option<u32>,
    /// 若信封完整性校验通过，记录其小写十六进制 `BLAKE3` 摘要。
    pub envelope_digest_hex: Option<String>,
    /// 是否通过 `.bak` 滚动备份回退完成了本次审计。
    pub recovered_via_backup: bool,
    /// 若 `dry_run` 预演通过，附带确定性预演摘要。
    pub dry_run: Option<SlotDryRunSummary>,
    /// 面向日志与诊断工具的单行英文可读摘要。
    pub diagnostic: String,
}

/// 批量槽位校验与多版本迁移预演审计总报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchMigrationAuditReport {
    /// 本次审计的目标 Schema 版本号。
    pub target_version: u32,
    /// 按槽位名字典序升序排列的全部审计条目（`BTreeMap` 保证全序确定性）。
    pub entries: BTreeMap<String, SlotAuditEntry>,
    /// 扫描到的总槽位数。
    pub total_slots: usize,
    /// 已为最新版本且健康的槽位数。
    pub up_to_date_count: usize,
    /// 待迁移且 `dry_run` 预演通过的槽位数。
    pub needs_migration_count: usize,
    /// 版本号不兼容或无法迁移的槽位数。
    pub incompatible_version_count: usize,
    /// 主/备均不可用的损坏槽位数。
    pub corrupted_count: usize,
    /// 通过 `.bak` 回退恢复后参与审计的槽位数。
    pub recovered_via_backup_count: usize,
    /// 审计报告核心内容规范化编码后的 32 字节 `BLAKE3` 摘要。
    pub report_digest: [u8; 32],
    /// 审计报告核心内容的小写十六进制 `BLAKE3` 摘要。
    pub report_digest_hex: String,
}

#[derive(Serialize)]
struct AuditReportDigestPayload<'a> {
    target_version: u32,
    entries: &'a BTreeMap<String, SlotAuditEntry>,
    total_slots: usize,
    up_to_date_count: usize,
    needs_migration_count: usize,
    incompatible_version_count: usize,
    corrupted_count: usize,
    recovered_via_backup_count: usize,
}

impl BatchMigrationAuditReport {
    /// 当全部槽位均无损坏且无不兼容版本（全部可直接加载或安全迁移）时返回 `true`。
    #[must_use]
    pub const fn is_all_migratable(&self) -> bool {
        self.corrupted_count == 0 && self.incompatible_version_count == 0
    }

    /// 当存在至少一个待迁移槽位时返回 `true`。
    #[must_use]
    pub const fn has_pending_migrations(&self) -> bool {
        self.needs_migration_count > 0
    }

    /// 将完整审计报告编码为跨平台规范化 RON 文档与 `BLAKE3` 摘要。
    ///
    /// # Errors
    ///
    /// 当规范化 RON 编码失败时返回 [`PersistError`]。
    pub fn canonical_ron(&self) -> PersistResult<CanonicalRonDocument> {
        to_canonical_ron(self)
    }

    /// 计算完整审计报告规范化 RON 字节流的 32 字节 `BLAKE3` 摘要。
    ///
    /// # Errors
    ///
    /// 当规范化 RON 编码失败时返回 [`PersistError`]。
    pub fn content_digest(&self) -> PersistResult<[u8; 32]> {
        Ok(self.canonical_ron()?.digest)
    }

    /// 生成确定性、统一 LF 换行符的多行英文审计诊断汇总文本。
    #[must_use]
    pub fn diagnostic_summary(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "BatchMigrationAuditReport(target=v{}): total={} up_to_date={} needs_migration={} incompatible={} corrupted={} backup_recovered={}",
            self.target_version,
            self.total_slots,
            self.up_to_date_count,
            self.needs_migration_count,
            self.incompatible_version_count,
            self.corrupted_count,
            self.recovered_via_backup_count
        );
        let _ = writeln!(out, "  report_digest={}", self.report_digest_hex);
        for entry in self.entries.values() {
            let _ = writeln!(out, "  [{}] {}", entry.slot_name, entry.diagnostic);
        }
        out
    }
}

/// 批量扫描存档目录中的所有槽位，依次执行信封完整性校验、`.bak` 回退探测与多版本 `dry_run` 迁移预演。
///
/// 目录不存在时返回空审计报告；单个槽位损坏、截断、版本不兼容或包含畸形载荷均不会中断整体审计，零 panic。
///
/// # Errors
///
/// 仅当存档目录存在但无法读取目录项，或最终报告规范化编码失败时返回 [`PersistError`]。
pub fn audit_slot_directory(
    root: &Path,
    migrator: &SchemaMigrator<'_>,
) -> PersistResult<BatchMigrationAuditReport> {
    audit_slot_directory_impl(root, migrator, |m, bytes| m.dry_run_envelope(bytes))
}

/// 批量扫描存档目录并对每个槽位执行强类型 `T` 反序列化校验的 `dry_run` 迁移预演审计。
///
/// # Errors
///
/// 仅当存档目录存在但无法读取目录项，或最终报告规范化编码失败时返回 [`PersistError`]。
pub fn audit_slot_directory_as<T: DeserializeOwned>(
    root: &Path,
    migrator: &SchemaMigrator<'_>,
) -> PersistResult<BatchMigrationAuditReport> {
    audit_slot_directory_impl(root, migrator, |m, bytes| m.dry_run_envelope_as::<T>(bytes))
}

/// 使用已有 [`SaveCodec`] 批量审计存档目录中的所有槽位（含目标类型 `T` 反序列化预演验证）。
///
/// # Errors
///
/// 仅当存档目录存在但无法读取目录项，或最终报告规范化编码失败时返回 [`PersistError`]。
pub fn audit_slot_directory_with_codec<T>(
    root: &Path,
    codec: &SaveCodec<T>,
) -> PersistResult<BatchMigrationAuditReport>
where
    T: Serialize + DeserializeOwned,
{
    let migrator = codec.migrator();
    audit_slot_directory_as::<T>(root, &migrator)
}

/// 对内存中的有序信封集合执行批量完整性校验与 `dry_run` 迁移预演审计（纯内存无磁盘 I/O）。
///
/// # Errors
///
/// 仅当最终报告规范化编码失败时返回 [`PersistError`]。
pub fn audit_envelopes_dry_run(
    envelopes: &BTreeMap<String, Vec<u8>>,
    migrator: &SchemaMigrator<'_>,
) -> PersistResult<BatchMigrationAuditReport> {
    let mut entries = BTreeMap::new();
    for (slot_name, bytes) in envelopes {
        let entry = audit_bytes_single(
            slot_name,
            bytes,
            ReadSource::Primary,
            None,
            migrator,
            &|m, raw| m.dry_run_envelope(raw),
        );
        entries.insert(slot_name.clone(), entry);
    }
    finalize_audit_report(migrator.target_version(), entries)
}

fn audit_slot_directory_impl<F>(
    root: &Path,
    migrator: &SchemaMigrator<'_>,
    dry_run_fn: F,
) -> PersistResult<BatchMigrationAuditReport>
where
    F: Fn(&SchemaMigrator<'_>, &[u8]) -> PersistResult<MigrationReport>,
{
    let slot_names = collect_sorted_slot_names(root)?;
    let mut entries = BTreeMap::new();

    for slot_name in slot_names {
        let primary_path = root.join(format!("{slot_name}{PRIMARY_FILE_SUFFIX}"));
        let backup_path = root.join(format!("{slot_name}{BACKUP_FILE_SUFFIX}"));
        let has_backup = backup_path.exists();

        let primary_bytes =
            fs::read(&primary_path).map_err(|err| PersistError::io("read", &primary_path, err));
        let entry = match primary_bytes {
            Ok(bytes) => match verify_envelope_integrity(&bytes) {
                Ok(_) => audit_bytes_single(
                    &slot_name,
                    &bytes,
                    ReadSource::Primary,
                    None,
                    migrator,
                    &dry_run_fn,
                ),
                Err(primary_err) => audit_with_backup_fallback(
                    &slot_name,
                    primary_err,
                    has_backup.then_some(backup_path.as_path()),
                    migrator,
                    &dry_run_fn,
                ),
            },
            Err(primary_err) => audit_with_backup_fallback(
                &slot_name,
                primary_err,
                has_backup.then_some(backup_path.as_path()),
                migrator,
                &dry_run_fn,
            ),
        };
        entries.insert(slot_name, entry);
    }

    finalize_audit_report(migrator.target_version(), entries)
}

fn audit_with_backup_fallback<F>(
    slot_name: &str,
    primary_err: PersistError,
    backup_path: Option<&Path>,
    migrator: &SchemaMigrator<'_>,
    dry_run_fn: &F,
) -> SlotAuditEntry
where
    F: Fn(&SchemaMigrator<'_>, &[u8]) -> PersistResult<MigrationReport>,
{
    let primary_error = primary_err.to_string();
    let Some(bak_path) = backup_path else {
        let diagnostic = format!("corrupted primary ({primary_error}); no backup");
        return SlotAuditEntry {
            slot_name: slot_name.to_owned(),
            status: SlotAuditStatus::Corrupted {
                primary_error,
                backup_error: None,
            },
            active_source: None,
            schema_version: None,
            envelope_digest_hex: None,
            recovered_via_backup: false,
            dry_run: None,
            diagnostic,
        };
    };

    let backup_bytes = match fs::read(bak_path) {
        Ok(bytes) => bytes,
        Err(io_err) => {
            let backup_error = PersistError::io("read", bak_path, io_err).to_string();
            let diagnostic =
                format!("corrupted primary ({primary_error}); backup ({backup_error})");
            return SlotAuditEntry {
                slot_name: slot_name.to_owned(),
                status: SlotAuditStatus::Corrupted {
                    primary_error,
                    backup_error: Some(backup_error),
                },
                active_source: None,
                schema_version: None,
                envelope_digest_hex: None,
                recovered_via_backup: false,
                dry_run: None,
                diagnostic,
            };
        }
    };

    match verify_envelope_integrity(&backup_bytes) {
        Ok(_) => audit_bytes_single(
            slot_name,
            &backup_bytes,
            ReadSource::BackupFallback,
            Some(&primary_error),
            migrator,
            dry_run_fn,
        ),
        Err(bak_err) => {
            let backup_error = bak_err.to_string();
            let diagnostic =
                format!("corrupted primary ({primary_error}); backup ({backup_error})");
            SlotAuditEntry {
                slot_name: slot_name.to_owned(),
                status: SlotAuditStatus::Corrupted {
                    primary_error,
                    backup_error: Some(backup_error),
                },
                active_source: None,
                schema_version: None,
                envelope_digest_hex: None,
                recovered_via_backup: false,
                dry_run: None,
                diagnostic,
            }
        }
    }
}

fn audit_bytes_single<F>(
    slot_name: &str,
    bytes: &[u8],
    source: ReadSource,
    primary_fallback_note: Option<&str>,
    migrator: &SchemaMigrator<'_>,
    dry_run_fn: &F,
) -> SlotAuditEntry
where
    F: Fn(&SchemaMigrator<'_>, &[u8]) -> PersistResult<MigrationReport>,
{
    let recovered_via_backup = matches!(source, ReadSource::BackupFallback);
    let integrity = match verify_envelope_integrity(bytes) {
        Ok(rep) => rep,
        Err(err) => {
            let err_text = err.to_string();
            let diagnostic = format!("corrupted envelope ({err_text})");
            return SlotAuditEntry {
                slot_name: slot_name.to_owned(),
                status: SlotAuditStatus::Corrupted {
                    primary_error: err_text,
                    backup_error: None,
                },
                active_source: None,
                schema_version: None,
                envelope_digest_hex: None,
                recovered_via_backup: false,
                dry_run: None,
                diagnostic,
            };
        }
    };

    let found_version = integrity.header.schema_version;
    let target_version = migrator.target_version();
    let digest_hex = compute_content_digest_hex(bytes);

    match dry_run_fn(migrator, bytes) {
        Ok(report) => {
            let summary = SlotDryRunSummary::from(&report);
            if report.is_noop() {
                let diagnostic = if let Some(note) = primary_fallback_note {
                    format!(
                        "up-to-date v{found_version} via backup fallback (primary error: {note})"
                    )
                } else {
                    format!("up-to-date v{found_version}")
                };
                SlotAuditEntry {
                    slot_name: slot_name.to_owned(),
                    status: SlotAuditStatus::UpToDate,
                    active_source: Some(source),
                    schema_version: Some(found_version),
                    envelope_digest_hex: Some(digest_hex),
                    recovered_via_backup,
                    dry_run: Some(summary),
                    diagnostic,
                }
            } else {
                let hop_count = report.step_count();
                let path_str = format_version_path(&report.version_path);
                let diagnostic = if let Some(note) = primary_fallback_note {
                    format!(
                        "needs migration {path_str} ({hop_count} hop(s)) via backup fallback (primary error: {note})"
                    )
                } else {
                    format!("needs migration {path_str} ({hop_count} hop(s))")
                };
                SlotAuditEntry {
                    slot_name: slot_name.to_owned(),
                    status: SlotAuditStatus::NeedsMigration {
                        from_version: report.from_version,
                        target_version: report.target_version,
                        hop_count,
                        version_path: report.version_path,
                    },
                    active_source: Some(source),
                    schema_version: Some(found_version),
                    envelope_digest_hex: Some(digest_hex),
                    recovered_via_backup,
                    dry_run: Some(summary),
                    diagnostic,
                }
            }
        }
        Err(err) => {
            let reason = err.to_string();
            let is_version_or_migration_err = matches!(
                err,
                PersistError::VersionTooNew { .. }
                    | PersistError::MissingMigration { .. }
                    | PersistError::DuplicateMigration { .. }
                    | PersistError::MigrationCycle { .. }
                    | PersistError::MigrationDowngrade { .. }
                    | PersistError::MigrationFailed { .. }
            );
            if is_version_or_migration_err || found_version != target_version {
                let diagnostic = if let Some(note) = primary_fallback_note {
                    format!(
                        "incompatible v{found_version} -> v{target_version} via backup fallback ({reason}; primary error: {note})"
                    )
                } else {
                    format!("incompatible v{found_version} -> v{target_version} ({reason})")
                };
                SlotAuditEntry {
                    slot_name: slot_name.to_owned(),
                    status: SlotAuditStatus::IncompatibleVersion {
                        found_version,
                        target_version,
                        reason,
                    },
                    active_source: Some(source),
                    schema_version: Some(found_version),
                    envelope_digest_hex: Some(digest_hex),
                    recovered_via_backup,
                    dry_run: None,
                    diagnostic,
                }
            } else {
                let diagnostic = format!("corrupted payload at v{found_version} ({reason})");
                SlotAuditEntry {
                    slot_name: slot_name.to_owned(),
                    status: SlotAuditStatus::Corrupted {
                        primary_error: reason,
                        backup_error: None,
                    },
                    active_source: None,
                    schema_version: Some(found_version),
                    envelope_digest_hex: Some(digest_hex),
                    recovered_via_backup: false,
                    dry_run: None,
                    diagnostic,
                }
            }
        }
    }
}

fn collect_sorted_slot_names(root: &Path) -> PersistResult<Vec<String>> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let dir_entries = fs::read_dir(root).map_err(|err| PersistError::io("read_dir", root, err))?;
    let mut names = BTreeSet::new();
    for entry in dir_entries {
        let entry = entry.map_err(|err| PersistError::io("read_dir_entry", root, err))?;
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

fn finalize_audit_report(
    target_version: u32,
    entries: BTreeMap<String, SlotAuditEntry>,
) -> PersistResult<BatchMigrationAuditReport> {
    let total_slots = entries.len();
    let mut up_to_date_count = 0_usize;
    let mut needs_migration_count = 0_usize;
    let mut incompatible_version_count = 0_usize;
    let mut corrupted_count = 0_usize;
    let mut recovered_via_backup_count = 0_usize;

    for entry in entries.values() {
        if entry.recovered_via_backup {
            recovered_via_backup_count += 1;
        }
        match entry.status {
            SlotAuditStatus::UpToDate => up_to_date_count += 1,
            SlotAuditStatus::NeedsMigration { .. } => needs_migration_count += 1,
            SlotAuditStatus::IncompatibleVersion { .. } => incompatible_version_count += 1,
            SlotAuditStatus::Corrupted { .. } => corrupted_count += 1,
        }
    }

    let payload = AuditReportDigestPayload {
        target_version,
        entries: &entries,
        total_slots,
        up_to_date_count,
        needs_migration_count,
        incompatible_version_count,
        corrupted_count,
        recovered_via_backup_count,
    };
    let digest_text = to_canonical_ron_string(&payload)?;
    let report_digest = compute_content_digest(digest_text.as_bytes());
    let report_digest_hex = compute_content_digest_hex(digest_text.as_bytes());

    Ok(BatchMigrationAuditReport {
        target_version,
        entries,
        total_slots,
        up_to_date_count,
        needs_migration_count,
        incompatible_version_count,
        corrupted_count,
        recovered_via_backup_count,
        report_digest,
        report_digest_hex,
    })
}

fn format_version_path(path: &[u32]) -> String {
    path.iter()
        .map(|v| format!("v{v}"))
        .collect::<Vec<_>>()
        .join(" -> ")
}

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{parse_ron_strict_with_depth, to_canonical_ron_string};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, compute_content_digest, encode_hex};
use crate::mod_fingerprint::{DIGEST_HEX_LEN, validate_mod_id};
use crate::mod_save_policy::{
    BatchModSavePolicyReport, ModSaveOpenDecision, SlotModPolicyEvaluation,
};
use crate::storage::{SAVE_FILE_EXTENSION, TEMP_FILE_SUFFIX, validate_slot_name};

/// Mod 不兼容存档隔离库清单与条目模式版本号。
pub const MOD_QUARANTINE_STORE_SCHEMA_VERSION: u32 = 1;

/// Mod 存档隔离/恢复原子事务日志模式版本号。
pub const MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION: u32 = 1;

/// 存档根目录下的默认 Mod 隔离库子目录名。
pub const MOD_QUARANTINE_DIR_NAME: &str = "mod_quarantine";

/// 隔离库清单文件名。
pub const MOD_QUARANTINE_CATALOG_FILE_NAME: &str = "catalog.ron";

/// 隔离库槽位负载与元数据子目录名。
pub const MOD_QUARANTINE_ENTRIES_DIR_NAME: &str = "entries";

/// 隔离库原子事务恢复日志子目录名。
pub const MOD_QUARANTINE_JOURNALS_DIR_NAME: &str = "journals";

/// 隔离条目元数据文件扩展名。
pub const MOD_QUARANTINE_ENTRY_FILE_EXTENSION: &str = ".quarantine.ron";

/// 隔离/恢复原子事务恢复日志文件扩展名。
pub const MOD_QUARANTINE_JOURNAL_FILE_EXTENSION: &str = ".journal.ron";

/// 隔离库清单域隔离 BLAKE3 摘要域标签。
pub const MOD_QUARANTINE_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-quarantine-catalog:v1\0";

/// 单个隔离条目域隔离 BLAKE3 摘要域标签。
pub const MOD_QUARANTINE_ENTRY_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-quarantine-entry:v1\0";

/// 隔离/恢复事务日志域隔离 BLAKE3 摘要域标签。
pub const MOD_QUARANTINE_JOURNAL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-quarantine-journal:v1\0";

/// 确定性隔离条目 ID 派生域隔离 BLAKE3 域标签。
pub const MOD_QUARANTINE_ID_DOMAIN: &[u8] = b"unbound-engine-persist:mod-quarantine-id:v1\0";

const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;
const QUARANTINE_ID_HEX_PREFIX_LEN: usize = 16;

/// Mod 隔离库与恢复日志结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineError {
    /// 磁盘 I/O 操作失败。
    Io {
        operation: &'static str,
        path: String,
        message: String,
    },
    /// 槽位名不合法。
    InvalidSlotName { slot_name: String },
    /// 隔离条目 ID 不合法。
    InvalidEntryId { entry_id: String },
    /// 十六进制摘要或备份负载编码不合法。
    InvalidHex {
        field: &'static str,
        message: String,
    },
    /// 不合法的 Mod ID。
    InvalidModId { mod_id: String, message: String },
    /// 不支持的模式版本号。
    UnsupportedSchemaVersion {
        kind: &'static str,
        found: u32,
        expected: u32,
    },
    /// 策略评估结果无需隔离（例如允许直接读写或软降级打开）。
    SlotDoesNotRequireQuarantine {
        slot_name: String,
        decision: ModSaveOpenDecision,
    },
    /// 指定的隔离条目不存在。
    EntryNotFound { entry_id: String },
    /// 隔离条目当前状态不允许执行该操作（例如重复恢复已恢复条目）。
    EntryNotQuarantined {
        entry_id: String,
        status: ModQuarantineEntryStatus,
    },
    /// 恢复目标槽位已存在且调用方未允许覆盖。
    RestoreTargetConflict {
        slot_name: String,
        target_path: String,
    },
    /// 摘要校验不匹配。
    DigestMismatch {
        context: String,
        expected: String,
        actual: String,
    },
    /// RON 解码失败。
    RonDecode { context: String, message: String },
    /// RON 编码失败。
    RonEncode { context: String, message: String },
    /// 文件包含非法 UTF-8 字节序列。
    InvalidUtf8 {
        context: String,
        valid_up_to: usize,
        message: String,
    },
    /// 事务执行期间发生故障并已通过恢复日志自动无损回滚。
    RolledBack {
        operation: ModQuarantineOperation,
        slot_name: String,
        entry_id: String,
        journal_path: String,
        reason: String,
    },
    /// 故障注入模拟进程崩溃，恢复日志停留在 `Prepared` 状态等待显式崩溃恢复。
    CrashSimulated {
        operation: ModQuarantineOperation,
        slot_name: String,
        entry_id: String,
        journal_path: String,
        reason: String,
    },
    /// 回滚或崩溃恢复过程失败。
    RollbackFailed {
        journal_path: String,
        reason: String,
    },
}

impl ModQuarantineError {
    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }

    /// 返回稳定、可机读的错误分类码。
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Io { .. } => "MOD_QUARANTINE_IO_ERROR",
            Self::InvalidSlotName { .. } => "MOD_QUARANTINE_INVALID_SLOT_NAME",
            Self::InvalidEntryId { .. } => "MOD_QUARANTINE_INVALID_ENTRY_ID",
            Self::InvalidHex { .. } => "MOD_QUARANTINE_INVALID_HEX",
            Self::InvalidModId { .. } => "MOD_QUARANTINE_INVALID_MOD_ID",
            Self::UnsupportedSchemaVersion { .. } => "MOD_QUARANTINE_UNSUPPORTED_SCHEMA_VERSION",
            Self::SlotDoesNotRequireQuarantine { .. } => "MOD_QUARANTINE_NOT_REQUIRED",
            Self::EntryNotFound { .. } => "MOD_QUARANTINE_ENTRY_NOT_FOUND",
            Self::EntryNotQuarantined { .. } => "MOD_QUARANTINE_ENTRY_NOT_ACTIVE",
            Self::RestoreTargetConflict { .. } => "MOD_QUARANTINE_RESTORE_TARGET_CONFLICT",
            Self::DigestMismatch { .. } => "MOD_QUARANTINE_DIGEST_MISMATCH",
            Self::RonDecode { .. } => "MOD_QUARANTINE_RON_DECODE",
            Self::RonEncode { .. } => "MOD_QUARANTINE_RON_ENCODE",
            Self::InvalidUtf8 { .. } => "MOD_QUARANTINE_INVALID_UTF8",
            Self::RolledBack { .. } => "MOD_QUARANTINE_ROLLED_BACK",
            Self::CrashSimulated { .. } => "MOD_QUARANTINE_CRASH_SIMULATED",
            Self::RollbackFailed { .. } => "MOD_QUARANTINE_ROLLBACK_FAILED",
        }
    }
}

impl fmt::Display for ModQuarantineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during {operation} on {path}: {message}"),
            Self::InvalidSlotName { slot_name } => {
                write!(f, "invalid save slot name {slot_name:?}")
            }
            Self::InvalidEntryId { entry_id } => {
                write!(f, "invalid quarantine entry_id {entry_id:?}")
            }
            Self::InvalidHex { field, message } => {
                write!(f, "invalid hex field {field}: {message}")
            }
            Self::InvalidModId { mod_id, message } => {
                write!(f, "invalid mod_id {mod_id:?}: {message}")
            }
            Self::UnsupportedSchemaVersion {
                kind,
                found,
                expected,
            } => write!(
                f,
                "unsupported {kind} schema_version {found} (expected {expected})"
            ),
            Self::SlotDoesNotRequireQuarantine {
                slot_name,
                decision,
            } => write!(
                f,
                "slot {slot_name:?} has decision {} and does not require quarantine",
                decision.as_str()
            ),
            Self::EntryNotFound { entry_id } => {
                write!(f, "quarantine entry {entry_id:?} not found")
            }
            Self::EntryNotQuarantined { entry_id, status } => write!(
                f,
                "quarantine entry {entry_id:?} is in status {} and cannot be restored",
                status.as_str()
            ),
            Self::RestoreTargetConflict {
                slot_name,
                target_path,
            } => write!(
                f,
                "restore target for slot {slot_name:?} already exists at {target_path}"
            ),
            Self::DigestMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "digest mismatch for {context}: expected {expected}, got {actual}"
            ),
            Self::RonDecode { context, message } => {
                write!(f, "failed to decode RON for {context}: {message}")
            }
            Self::RonEncode { context, message } => {
                write!(f, "failed to encode RON for {context}: {message}")
            }
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => write!(
                f,
                "invalid UTF-8 in {context} at byte {valid_up_to}: {message}"
            ),
            Self::RolledBack {
                operation,
                slot_name,
                entry_id,
                journal_path,
                reason,
            } => write!(
                f,
                "{} transaction for slot {slot_name:?} (entry {entry_id:?}) rolled back via {journal_path}: {reason}",
                operation.as_str()
            ),
            Self::CrashSimulated {
                operation,
                slot_name,
                entry_id,
                journal_path,
                reason,
            } => write!(
                f,
                "simulated crash during {} transaction for slot {slot_name:?} (entry {entry_id:?}); prepared journal left at {journal_path}: {reason}",
                operation.as_str()
            ),
            Self::RollbackFailed {
                journal_path,
                reason,
            } => write!(f, "rollback/recovery failed for {journal_path}: {reason}"),
        }
    }
}

impl std::error::Error for ModQuarantineError {}

/// 隔离条目生命周期状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModQuarantineEntryStatus {
    /// 槽位已隔离并保存在隔离库目录中。
    Quarantined,
    /// 槽位已原子恢复回原存档槽位。
    Restored,
}

impl ModQuarantineEntryStatus {
    /// 返回规范小写蛇形状态字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quarantined => "quarantined",
            Self::Restored => "restored",
        }
    }
}

/// 原子隔离库事务类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModQuarantineOperation {
    /// 将不兼容/漂移/缺失依赖的存档槽位原子隔离到隔离库。
    Quarantine,
    /// 将已隔离的存档条目原子恢复回原槽位。
    Restore,
}

impl ModQuarantineOperation {
    /// 返回规范小写操作名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Quarantine => "quarantine",
            Self::Restore => "restore",
        }
    }
}

/// 原子事务故障注入点（用于验证自动回滚与幂等崩溃恢复）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModQuarantineFaultInjection {
    /// 无故障注入（正常完成原子提交）。
    #[default]
    None,
    /// 在 `Prepared` 恢复日志落盘后、目标文件写入前注入故障，触发自动回滚。
    BeforeTargetWrite,
    /// 在目标文件被半写损坏数据覆盖后、提交前注入故障，触发自动回滚。
    AfterTargetWriteBeforeCommit,
    /// 在目标文件写入完成后模拟回读摘要校验失败，触发自动回滚。
    PostWriteVerificationFailure,
    /// 在目标文件被半写损坏后模拟进程突然崩溃，保留 `Prepared` 日志交由显式崩溃恢复处理。
    CrashAfterTargetWriteBeforeCommit,
}

/// 原子事务恢复日志状态机。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModQuarantineJournalState {
    /// 恢复日志与完整原始负载备份已落盘，尚未完成最终提交。
    Prepared,
    /// 目标文件与清单均已原子落盘并通过内容摘要校验。
    Committed,
    /// 事务因故障中断并已依据备份无损恢复至事务前状态。
    RolledBack,
}

impl ModQuarantineJournalState {
    /// 返回规范小写状态字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
        }
    }
}

/// 单个被隔离的 Mod 存档槽位记录（全字段确定性有序，零浮点、零墙钟时间戳）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineEntry {
    /// 条目模式版本号（固定为 [`MOD_QUARANTINE_STORE_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 确定性隔离条目 ID（`<slot_name>__<16位BLAKE3前缀>`）。
    pub entry_id: String,
    /// 原始存档槽位名。
    pub slot_name: String,
    /// 当前隔离条目状态。
    pub status: ModQuarantineEntryStatus,
    /// 触发隔离的策略判定结果。
    pub decision: ModSaveOpenDecision,
    /// 是否允许以只读隔离模式检视。
    pub read_only_allowed: bool,
    /// 原始槽位相对存档根目录的规范路径（统一 `/` 分隔）。
    pub original_slot_rel_path: String,
    /// 隔离负载文件相对隔离库根目录的规范路径（统一 `/` 分隔）。
    pub quarantined_payload_rel_path: String,
    /// 原始存档文件字节长度。
    pub original_byte_len: usize,
    /// 原始存档文件内容的 64 字符小写 BLAKE3 摘要。
    pub content_digest_hex: String,
    /// 存档内记录的 Mod 栈指纹十六进制摘要（若存在）。
    pub saved_stack_digest_hex: Option<String>,
    /// 触发隔离的规范化诊断原因码集合。
    pub reason_codes: BTreeSet<String>,
    /// 缺失的 Mod ID 集合。
    pub missing_mods: BTreeSet<String>,
    /// 版本降级的 Mod ID 集合。
    pub downgraded_mods: BTreeSet<String>,
    /// 清单哈希漂移的 Mod ID 集合。
    pub hash_drifted_mods: BTreeSet<String>,
    /// 所有受影响的 Mod ID 并集（用于按 Mod ID 筛选）。
    pub affected_mods: BTreeSet<String>,
    /// 是否检测到 VFS 快照哈希漂移。
    pub vfs_hash_drifted: bool,
    /// 调用方提供的确定性单调逻辑序号（替代墙钟时间戳，用于过期清理）。
    pub logical_sequence: u64,
    /// 若已恢复，记录恢复时的确定性逻辑序号。
    #[serde(default)]
    pub restored_at_sequence: Option<u64>,
    /// 策略评估摘要文本。
    pub summary: String,
    /// 域隔离的 32 字节条目 BLAKE3 摘要。
    pub entry_digest: [u8; 32],
    /// 域隔离的 64 字符小写十六进制条目摘要。
    pub entry_digest_hex: String,
}

#[derive(Serialize)]
struct ModQuarantineEntryDigestPayload<'a> {
    schema_version: u32,
    entry_id: &'a str,
    slot_name: &'a str,
    status: ModQuarantineEntryStatus,
    decision: ModSaveOpenDecision,
    read_only_allowed: bool,
    original_slot_rel_path: &'a str,
    quarantined_payload_rel_path: &'a str,
    original_byte_len: usize,
    content_digest_hex: &'a str,
    saved_stack_digest_hex: Option<&'a str>,
    reason_codes: &'a BTreeSet<String>,
    missing_mods: &'a BTreeSet<String>,
    downgraded_mods: &'a BTreeSet<String>,
    hash_drifted_mods: &'a BTreeSet<String>,
    affected_mods: &'a BTreeSet<String>,
    vfs_hash_drifted: bool,
    logical_sequence: u64,
    restored_at_sequence: Option<u64>,
    summary: &'a str,
}

impl ModQuarantineEntry {
    /// 校验条目版本号、字段合法性与域隔离 BLAKE3 摘要一致性。
    ///
    /// # Errors
    ///
    /// 当任意字段非法或摘要不匹配时返回 [`ModQuarantineError`]。
    pub fn validate(&self) -> Result<(), ModQuarantineError> {
        if self.schema_version != MOD_QUARANTINE_STORE_SCHEMA_VERSION {
            return Err(ModQuarantineError::UnsupportedSchemaVersion {
                kind: "mod_quarantine_entry",
                found: self.schema_version,
                expected: MOD_QUARANTINE_STORE_SCHEMA_VERSION,
            });
        }
        validate_slot_name_checked(&self.slot_name)?;
        validate_entry_id(&self.entry_id)?;
        validate_digest_hex("content_digest_hex", &self.content_digest_hex)?;
        if let Some(saved) = &self.saved_stack_digest_hex {
            validate_digest_hex("saved_stack_digest_hex", saved)?;
        }
        validate_digest_hex("entry_digest_hex", &self.entry_digest_hex)?;
        for mod_id in &self.affected_mods {
            validate_mod_id(mod_id).map_err(|err| ModQuarantineError::InvalidModId {
                mod_id: mod_id.clone(),
                message: err.to_string(),
            })?;
        }
        let expected_digest = self.compute_digest()?;
        let expected_hex = encode_hex(&expected_digest);
        if self.entry_digest != expected_digest || self.entry_digest_hex != expected_hex {
            return Err(ModQuarantineError::DigestMismatch {
                context: format!("mod_quarantine_entry:{}", self.entry_id),
                expected: expected_hex,
                actual: self.entry_digest_hex.clone(),
            });
        }
        Ok(())
    }

    /// 计算域隔离的 32 字节条目 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当规范化编码失败时返回 [`ModQuarantineError`]。
    pub fn compute_digest(&self) -> Result<[u8; 32], ModQuarantineError> {
        let payload = ModQuarantineEntryDigestPayload {
            schema_version: self.schema_version,
            entry_id: &self.entry_id,
            slot_name: &self.slot_name,
            status: self.status,
            decision: self.decision,
            read_only_allowed: self.read_only_allowed,
            original_slot_rel_path: &self.original_slot_rel_path,
            quarantined_payload_rel_path: &self.quarantined_payload_rel_path,
            original_byte_len: self.original_byte_len,
            content_digest_hex: &self.content_digest_hex,
            saved_stack_digest_hex: self.saved_stack_digest_hex.as_deref(),
            reason_codes: &self.reason_codes,
            missing_mods: &self.missing_mods,
            downgraded_mods: &self.downgraded_mods,
            hash_drifted_mods: &self.hash_drifted_mods,
            affected_mods: &self.affected_mods,
            vfs_hash_drifted: self.vfs_hash_drifted,
            logical_sequence: self.logical_sequence,
            restored_at_sequence: self.restored_at_sequence,
            summary: &self.summary,
        };
        compute_domain_ron_digest(
            MOD_QUARANTINE_ENTRY_DIGEST_DOMAIN,
            &payload,
            "mod_quarantine_entry",
        )
    }

    /// 计算域隔离的 64 字符小写十六进制条目摘要。
    ///
    /// # Errors
    ///
    /// 当规范化编码失败时返回 [`ModQuarantineError`]。
    pub fn compute_digest_hex(&self) -> Result<String, ModQuarantineError> {
        Ok(encode_hex(&self.compute_digest()?))
    }

    fn refresh_digest(&mut self) -> Result<(), ModQuarantineError> {
        let digest = self.compute_digest()?;
        self.entry_digest = digest;
        self.entry_digest_hex = encode_hex(&digest);
        Ok(())
    }

    /// 序列化为统一 LF 换行的规范化 RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或 RON 编码失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_ron(&self) -> Result<String, ModQuarantineError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 复用调用方缓冲区写入统一 LF 换行的规范化 RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或 RON 编码失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModQuarantineError> {
        self.validate()?;
        let encoded =
            to_canonical_ron_string(self).map_err(|err| ModQuarantineError::RonEncode {
                context: format!("mod_quarantine_entry:{}", self.entry_id),
                message: err.to_string(),
            })?;
        out.clear();
        out.push_str(&encoded);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 严格解析规范化 RON 文本并执行完整性校验。
    ///
    /// # Errors
    ///
    /// 当解析失败或条目校验失败时返回 [`ModQuarantineError`]。
    pub fn from_ron_str(input: &str, context: &str) -> Result<Self, ModQuarantineError> {
        let entry: Self = parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)
            .map_err(|err| ModQuarantineError::RonDecode {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
        entry.validate()?;
        Ok(entry)
    }

    /// 序列化为统一 LF 换行的规范化 JSON 文本。
    ///
    /// # Errors
    ///
    /// 当条目校验失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_json(&self) -> Result<String, ModQuarantineError> {
        let mut out = String::new();
        self.to_canonical_json_into(&mut out)?;
        Ok(out)
    }

    /// 复用调用方缓冲区写入统一 LF 换行的规范化 JSON 文本。
    ///
    /// # Errors
    ///
    /// 当条目校验失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), ModQuarantineError> {
        self.validate()?;
        out.clear();
        write_entry_json(self, out, 0);
        out.push('\n');
        Ok(())
    }
}

/// 隔离库清单筛选条件（支持按槽位、原因码、Mod ID、状态、决策与逻辑序号筛选）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModQuarantineFilter {
    /// 按原存档槽位名精确筛选。
    pub slot_name: Option<String>,
    /// 按诊断原因码精确筛选。
    pub reason_code: Option<String>,
    /// 按受影响的 Mod ID 精确筛选。
    pub mod_id: Option<String>,
    /// 按隔离条目状态筛选。
    pub status: Option<ModQuarantineEntryStatus>,
    /// 按策略判定结果筛选。
    pub decision: Option<ModSaveOpenDecision>,
    /// 按最大逻辑序号上限筛选（包含边界）。
    pub max_logical_sequence: Option<u64>,
}

impl ModQuarantineFilter {
    /// 创建按槽位名筛选的条件。
    #[must_use]
    pub fn for_slot(slot_name: impl Into<String>) -> Self {
        Self {
            slot_name: Some(slot_name.into()),
            ..Self::default()
        }
    }

    /// 追加原因码筛选条件。
    #[must_use]
    pub fn with_reason_code(mut self, reason_code: impl Into<String>) -> Self {
        self.reason_code = Some(reason_code.into());
        self
    }

    /// 追加 Mod ID 筛选条件。
    #[must_use]
    pub fn with_mod_id(mut self, mod_id: impl Into<String>) -> Self {
        self.mod_id = Some(mod_id.into());
        self
    }

    /// 追加条目状态筛选条件。
    #[must_use]
    pub const fn with_status(mut self, status: ModQuarantineEntryStatus) -> Self {
        self.status = Some(status);
        self
    }

    /// 追加策略判定筛选条件。
    #[must_use]
    pub const fn with_decision(mut self, decision: ModSaveOpenDecision) -> Self {
        self.decision = Some(decision);
        self
    }

    /// 追加最大逻辑序号筛选条件。
    #[must_use]
    pub const fn with_max_logical_sequence(mut self, max_seq: u64) -> Self {
        self.max_logical_sequence = Some(max_seq);
        self
    }

    /// 判断给定隔离条目是否满足全部筛选条件。
    #[must_use]
    pub fn matches(&self, entry: &ModQuarantineEntry) -> bool {
        if let Some(slot) = &self.slot_name
            && &entry.slot_name != slot
        {
            return false;
        }
        if let Some(code) = &self.reason_code
            && !entry.reason_codes.contains(code)
        {
            return false;
        }
        if let Some(mod_id) = &self.mod_id
            && !entry.affected_mods.contains(mod_id)
        {
            return false;
        }
        if let Some(status) = self.status
            && entry.status != status
        {
            return false;
        }
        if let Some(decision) = self.decision
            && entry.decision != decision
        {
            return false;
        }
        if let Some(max_seq) = self.max_logical_sequence
            && entry.logical_sequence > max_seq
        {
            return false;
        }
        true
    }
}

/// 确定性隔离库总清单（按 `entry_id` 字典序排列，支持筛选与规范 LF RON/JSON 导出）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineCatalog {
    /// 清单模式版本号（固定为 [`MOD_QUARANTINE_STORE_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 按确定性 `entry_id` 有序存储的隔离条目映射。
    pub entries: BTreeMap<String, ModQuarantineEntry>,
    /// 总条目数。
    pub total_entries: usize,
    /// 处于 `Quarantined` 状态的活跃隔离条目数。
    pub active_quarantined_count: usize,
    /// 处于 `Restored` 状态的已恢复条目数。
    pub restored_count: usize,
    /// 活跃隔离条目中允许只读检视的条目数。
    pub read_only_openable_count: usize,
    /// 活跃隔离条目中被硬阻断的条目数。
    pub hard_blocked_count: usize,
    /// 域隔离的 32 字节清单 BLAKE3 摘要。
    pub catalog_digest: [u8; 32],
    /// 域隔离的 64 字符小写十六进制清单摘要。
    pub catalog_digest_hex: String,
}

#[derive(Serialize)]
struct ModQuarantineCatalogDigestPayload<'a> {
    schema_version: u32,
    entries: &'a BTreeMap<String, ModQuarantineEntry>,
    total_entries: usize,
    active_quarantined_count: usize,
    restored_count: usize,
    read_only_openable_count: usize,
    hard_blocked_count: usize,
}

impl ModQuarantineCatalog {
    /// 构造空隔离库清单并计算确定性摘要。
    #[must_use]
    pub fn empty() -> Self {
        let mut catalog = Self {
            schema_version: MOD_QUARANTINE_STORE_SCHEMA_VERSION,
            entries: BTreeMap::new(),
            total_entries: 0,
            active_quarantined_count: 0,
            restored_count: 0,
            read_only_openable_count: 0,
            hard_blocked_count: 0,
            catalog_digest: [0u8; 32],
            catalog_digest_hex: String::new(),
        };
        let digest = catalog
            .compute_digest()
            .unwrap_or_else(|_| *blake3::hash(MOD_QUARANTINE_CATALOG_DIGEST_DOMAIN).as_bytes());
        catalog.catalog_digest = digest;
        catalog.catalog_digest_hex = encode_hex(&digest);
        catalog
    }

    /// 由任意顺序的条目集合构建确定性清单并重新统计摘要与计数。
    ///
    /// # Errors
    ///
    /// 当任意条目校验失败或摘要编码失败时返回 [`ModQuarantineError`]。
    pub fn from_entries(
        entries: impl IntoIterator<Item = ModQuarantineEntry>,
    ) -> Result<Self, ModQuarantineError> {
        let mut map = BTreeMap::new();
        for entry in entries {
            entry.validate()?;
            map.insert(entry.entry_id.clone(), entry);
        }
        Self::from_entry_map(map)
    }

    fn from_entry_map(
        entries: BTreeMap<String, ModQuarantineEntry>,
    ) -> Result<Self, ModQuarantineError> {
        let mut active_quarantined_count = 0usize;
        let mut restored_count = 0usize;
        let mut read_only_openable_count = 0usize;
        let mut hard_blocked_count = 0usize;

        for entry in entries.values() {
            match entry.status {
                ModQuarantineEntryStatus::Quarantined => {
                    active_quarantined_count += 1;
                    if entry.read_only_allowed {
                        read_only_openable_count += 1;
                    } else {
                        hard_blocked_count += 1;
                    }
                }
                ModQuarantineEntryStatus::Restored => {
                    restored_count += 1;
                }
            }
        }

        let mut catalog = Self {
            schema_version: MOD_QUARANTINE_STORE_SCHEMA_VERSION,
            total_entries: entries.len(),
            entries,
            active_quarantined_count,
            restored_count,
            read_only_openable_count,
            hard_blocked_count,
            catalog_digest: [0u8; 32],
            catalog_digest_hex: String::new(),
        };
        let digest = catalog.compute_digest()?;
        catalog.catalog_digest = digest;
        catalog.catalog_digest_hex = encode_hex(&digest);
        Ok(catalog)
    }

    /// 清单是否为空。
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total_entries == 0
    }

    /// 按筛选条件返回匹配条目的有序引用列表。
    #[must_use]
    pub fn matching_entries(&self, filter: &ModQuarantineFilter) -> Vec<&ModQuarantineEntry> {
        self.entries
            .values()
            .filter(|entry| filter.matches(entry))
            .collect()
    }

    /// 按筛选条件生成新的子集清单（重新计算统计与域隔离摘要）。
    ///
    /// # Errors
    ///
    /// 当任意条目校验或摘要编码失败时返回 [`ModQuarantineError`]。
    pub fn filter(&self, filter: &ModQuarantineFilter) -> Result<Self, ModQuarantineError> {
        let filtered = self
            .entries
            .iter()
            .filter(|(_, entry)| filter.matches(entry))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<BTreeMap<_, _>>();
        Self::from_entry_map(filtered)
    }

    /// 校验清单版本号、全部条目、统计计数及域隔离摘要一致性。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`ModQuarantineError`]。
    pub fn validate(&self) -> Result<(), ModQuarantineError> {
        if self.schema_version != MOD_QUARANTINE_STORE_SCHEMA_VERSION {
            return Err(ModQuarantineError::UnsupportedSchemaVersion {
                kind: "mod_quarantine_catalog",
                found: self.schema_version,
                expected: MOD_QUARANTINE_STORE_SCHEMA_VERSION,
            });
        }
        validate_digest_hex("catalog_digest_hex", &self.catalog_digest_hex)?;
        for (key, entry) in &self.entries {
            entry.validate()?;
            if key != &entry.entry_id {
                return Err(ModQuarantineError::InvalidEntryId {
                    entry_id: key.clone(),
                });
            }
        }
        let recomputed = Self::from_entry_map(self.entries.clone())?;
        if self.total_entries != recomputed.total_entries
            || self.active_quarantined_count != recomputed.active_quarantined_count
            || self.restored_count != recomputed.restored_count
            || self.read_only_openable_count != recomputed.read_only_openable_count
            || self.hard_blocked_count != recomputed.hard_blocked_count
            || self.catalog_digest != recomputed.catalog_digest
            || self.catalog_digest_hex != recomputed.catalog_digest_hex
        {
            return Err(ModQuarantineError::DigestMismatch {
                context: String::from("mod_quarantine_catalog"),
                expected: recomputed.catalog_digest_hex,
                actual: self.catalog_digest_hex.clone(),
            });
        }
        Ok(())
    }

    /// 计算域隔离的 32 字节清单 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当规范化编码失败时返回 [`ModQuarantineError`]。
    pub fn compute_digest(&self) -> Result<[u8; 32], ModQuarantineError> {
        let payload = ModQuarantineCatalogDigestPayload {
            schema_version: self.schema_version,
            entries: &self.entries,
            total_entries: self.total_entries,
            active_quarantined_count: self.active_quarantined_count,
            restored_count: self.restored_count,
            read_only_openable_count: self.read_only_openable_count,
            hard_blocked_count: self.hard_blocked_count,
        };
        compute_domain_ron_digest(
            MOD_QUARANTINE_CATALOG_DIGEST_DOMAIN,
            &payload,
            "mod_quarantine_catalog",
        )
    }

    /// 序列化为统一 LF 换行的规范化 RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或 RON 编码失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_ron(&self) -> Result<String, ModQuarantineError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 复用调用方缓冲区写入统一 LF 换行的规范化 RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或 RON 编码失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModQuarantineError> {
        self.validate()?;
        let encoded =
            to_canonical_ron_string(self).map_err(|err| ModQuarantineError::RonEncode {
                context: String::from("mod_quarantine_catalog"),
                message: err.to_string(),
            })?;
        out.clear();
        out.push_str(&encoded);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 严格解析规范化 RON 清单并校验摘要完整性。
    ///
    /// # Errors
    ///
    /// 当解析或校验失败时返回 [`ModQuarantineError`]。
    pub fn from_ron_str(input: &str, context: &str) -> Result<Self, ModQuarantineError> {
        let catalog: Self = parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)
            .map_err(|err| ModQuarantineError::RonDecode {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
        catalog.validate()?;
        Ok(catalog)
    }

    /// 序列化为统一 LF 换行的规范化 JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_json(&self) -> Result<String, ModQuarantineError> {
        let mut out = String::new();
        self.to_canonical_json_into(&mut out)?;
        Ok(out)
    }

    /// 复用调用方缓冲区写入统一 LF 换行的规范化 JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), ModQuarantineError> {
        self.validate()?;
        out.clear();
        write_catalog_json(self, out);
        out.push('\n');
        Ok(())
    }
}

/// 原子隔离/恢复事务的持久化恢复日志（支持幂等崩溃恢复）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineRecoveryJournal {
    /// 恢复日志模式版本号（固定为 [`MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 事务操作类型（隔离或恢复）。
    pub operation: ModQuarantineOperation,
    /// 当前事务状态。
    pub state: ModQuarantineJournalState,
    /// 关联的确定性隔离条目 ID。
    pub entry_id: String,
    /// 关联的原存档槽位名。
    pub slot_name: String,
    /// 事务源文件路径。
    pub source_path: String,
    /// 事务目标文件路径。
    pub destination_path: String,
    /// 事务主负载的 64 字符小写 BLAKE3 摘要。
    pub content_digest_hex: String,
    /// 事务主负载字节长度。
    pub byte_len: usize,
    /// 事务逻辑序号。
    pub logical_sequence: u64,
    /// 提交后是否移除源文件。
    pub remove_source_on_commit: bool,
    /// 恢复操作是否允许覆盖已存在的目标槽位。
    pub overwrite_target: bool,
    /// 事务主负载的完整十六进制备份（用于任意二进制存档无损回滚）。
    pub backup_hex: String,
    /// 若覆盖已有目标槽位，保存目标槽位原有字节的十六进制备份。
    #[serde(default)]
    pub previous_target_backup_hex: Option<String>,
    /// 若覆盖已有目标槽位，保存目标槽位原有字节的 BLAKE3 摘要。
    #[serde(default)]
    pub previous_target_digest_hex: Option<String>,
    /// 故障或回滚原因说明（正常提交时为 `None`）。
    #[serde(default)]
    pub failure_reason: Option<String>,
    /// 域隔离的 32 字节日志 BLAKE3 摘要。
    pub journal_digest: [u8; 32],
    /// 域隔离的 64 字符小写十六进制日志摘要。
    pub journal_digest_hex: String,
}

#[derive(Serialize)]
struct ModQuarantineJournalDigestPayload<'a> {
    schema_version: u32,
    operation: ModQuarantineOperation,
    state: ModQuarantineJournalState,
    entry_id: &'a str,
    slot_name: &'a str,
    source_path: &'a str,
    destination_path: &'a str,
    content_digest_hex: &'a str,
    byte_len: usize,
    logical_sequence: u64,
    remove_source_on_commit: bool,
    overwrite_target: bool,
    backup_hex: &'a str,
    previous_target_backup_hex: Option<&'a str>,
    previous_target_digest_hex: Option<&'a str>,
    failure_reason: Option<&'a str>,
}

impl ModQuarantineRecoveryJournal {
    /// 校验恢复日志模式版本、备份字节与摘要一致性以及日志自身域隔离摘要。
    ///
    /// # Errors
    ///
    /// 当任意字段非法或备份摘要不匹配时返回 [`ModQuarantineError`]。
    pub fn validate(&self) -> Result<(), ModQuarantineError> {
        if self.schema_version != MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION {
            return Err(ModQuarantineError::UnsupportedSchemaVersion {
                kind: "mod_quarantine_journal",
                found: self.schema_version,
                expected: MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION,
            });
        }
        validate_slot_name_checked(&self.slot_name)?;
        validate_entry_id(&self.entry_id)?;
        validate_digest_hex("content_digest_hex", &self.content_digest_hex)?;
        validate_digest_hex("journal_digest_hex", &self.journal_digest_hex)?;

        if self.source_path.is_empty() || self.destination_path.is_empty() {
            return Err(ModQuarantineError::RollbackFailed {
                journal_path: String::from("<in-memory>"),
                reason: String::from("journal source_path and destination_path must not be empty"),
            });
        }

        let backup_bytes = decode_hex("backup_hex", &self.backup_hex)?;
        if backup_bytes.len() != self.byte_len {
            return Err(ModQuarantineError::DigestMismatch {
                context: String::from("journal.backup_hex.len"),
                expected: self.byte_len.to_string(),
                actual: backup_bytes.len().to_string(),
            });
        }
        let actual_backup_hex = encode_hex(&compute_content_digest(&backup_bytes));
        if actual_backup_hex != self.content_digest_hex {
            return Err(ModQuarantineError::DigestMismatch {
                context: String::from("journal.backup_hex"),
                expected: self.content_digest_hex.clone(),
                actual: actual_backup_hex,
            });
        }

        match (
            &self.previous_target_backup_hex,
            &self.previous_target_digest_hex,
        ) {
            (Some(prev_hex), Some(prev_digest)) => {
                validate_digest_hex("previous_target_digest_hex", prev_digest)?;
                let prev_bytes = decode_hex("previous_target_backup_hex", prev_hex)?;
                let actual_prev = encode_hex(&compute_content_digest(&prev_bytes));
                if &actual_prev != prev_digest {
                    return Err(ModQuarantineError::DigestMismatch {
                        context: String::from("journal.previous_target_backup_hex"),
                        expected: prev_digest.clone(),
                        actual: actual_prev,
                    });
                }
            }
            (None, None) => {}
            _ => {
                return Err(ModQuarantineError::RollbackFailed {
                    journal_path: String::from("<in-memory>"),
                    reason: String::from(
                        "previous_target_backup_hex and previous_target_digest_hex must both be present or both absent",
                    ),
                });
            }
        }

        let expected_digest = self.compute_digest()?;
        let expected_hex = encode_hex(&expected_digest);
        if self.journal_digest != expected_digest || self.journal_digest_hex != expected_hex {
            return Err(ModQuarantineError::DigestMismatch {
                context: format!("mod_quarantine_journal:{}", self.entry_id),
                expected: expected_hex,
                actual: self.journal_digest_hex.clone(),
            });
        }
        Ok(())
    }

    /// 计算域隔离的 32 字节日志 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当规范化编码失败时返回 [`ModQuarantineError`]。
    pub fn compute_digest(&self) -> Result<[u8; 32], ModQuarantineError> {
        let payload = ModQuarantineJournalDigestPayload {
            schema_version: self.schema_version,
            operation: self.operation,
            state: self.state,
            entry_id: &self.entry_id,
            slot_name: &self.slot_name,
            source_path: &self.source_path,
            destination_path: &self.destination_path,
            content_digest_hex: &self.content_digest_hex,
            byte_len: self.byte_len,
            logical_sequence: self.logical_sequence,
            remove_source_on_commit: self.remove_source_on_commit,
            overwrite_target: self.overwrite_target,
            backup_hex: &self.backup_hex,
            previous_target_backup_hex: self.previous_target_backup_hex.as_deref(),
            previous_target_digest_hex: self.previous_target_digest_hex.as_deref(),
            failure_reason: self.failure_reason.as_deref(),
        };
        compute_domain_ron_digest(
            MOD_QUARANTINE_JOURNAL_DIGEST_DOMAIN,
            &payload,
            "mod_quarantine_journal",
        )
    }

    fn refresh_digest(&mut self) -> Result<(), ModQuarantineError> {
        let digest = self.compute_digest()?;
        self.journal_digest = digest;
        self.journal_digest_hex = encode_hex(&digest);
        Ok(())
    }

    /// 序列化为统一 LF 换行的规范化 RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_ron(&self) -> Result<String, ModQuarantineError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 复用调用方缓冲区写入统一 LF 换行的规范化 RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModQuarantineError> {
        self.validate()?;
        let encoded =
            to_canonical_ron_string(self).map_err(|err| ModQuarantineError::RonEncode {
                context: format!("mod_quarantine_journal:{}", self.entry_id),
                message: err.to_string(),
            })?;
        out.clear();
        out.push_str(&encoded);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 严格解析规范化 RON 恢复日志并校验完整性。
    ///
    /// # Errors
    ///
    /// 当解析或校验失败时返回 [`ModQuarantineError`]。
    pub fn from_ron_str(input: &str, context: &str) -> Result<Self, ModQuarantineError> {
        let journal: Self = parse_ron_strict_with_depth(input, context, DEFAULT_MAX_NESTING_DEPTH)
            .map_err(|err| ModQuarantineError::RonDecode {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
        journal.validate()?;
        Ok(journal)
    }

    /// 序列化为统一 LF 换行的规范化 JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_json(&self) -> Result<String, ModQuarantineError> {
        let mut out = String::new();
        self.to_canonical_json_into(&mut out)?;
        Ok(out)
    }

    /// 复用调用方缓冲区写入统一 LF 换行的规范化 JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`ModQuarantineError`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), ModQuarantineError> {
        self.validate()?;
        out.clear();
        write_journal_json(self, out);
        out.push('\n');
        Ok(())
    }
}

/// 单次原子隔离或恢复事务成功提交后的报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineTxReport {
    /// 执行的操作类型。
    pub operation: ModQuarantineOperation,
    /// 提交后的最新隔离条目记录。
    pub entry: ModQuarantineEntry,
    /// 源文件路径。
    pub source_path: PathBuf,
    /// 目标文件路径。
    pub destination_path: PathBuf,
    /// 持久化恢复日志路径。
    pub journal_path: PathBuf,
    /// 提交后的隔离库清单域隔离摘要。
    pub catalog_digest_hex: String,
}

/// 批量策略评估隔离执行结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineBatchReport {
    /// 本次成功隔离的条目映射（按 `entry_id` 排序）。
    pub quarantined_entries: BTreeMap<String, ModQuarantineEntry>,
    /// 本次无需隔离而跳过的槽位名集合。
    pub skipped_slots: BTreeSet<String>,
    /// 批量处理完成后的隔离库清单摘要。
    pub catalog_digest_hex: String,
}

/// 崩溃恢复结果分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModQuarantineRecoveryOutcome {
    /// 事务已处于 `Committed` 状态，无需回滚。
    AlreadyCommitted,
    /// 已依据恢复日志备份无损恢复至事务前状态并核验摘要一致。
    RolledBackToOriginal,
}

/// 单条恢复日志崩溃恢复报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineRecoveryReport {
    /// 恢复结果分类。
    pub outcome: ModQuarantineRecoveryOutcome,
    /// 关联的事务操作类型。
    pub operation: ModQuarantineOperation,
    /// 关联的隔离条目 ID。
    pub entry_id: String,
    /// 关联的原存档槽位名。
    pub slot_name: String,
    /// 恢复日志路径。
    pub journal_path: PathBuf,
    /// 已核验一致的磁盘文件路径。
    pub verified_path: PathBuf,
    /// 已核验一致的 BLAKE3 十六进制内容摘要。
    pub verified_digest_hex: String,
}

/// 隔离库过期条目清理策略（完全基于确定性逻辑序号与条目状态）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModQuarantinePrunePolicy {
    /// 清理所有 `logical_sequence < prune_before_sequence` 的条目。
    pub prune_before_sequence: Option<u64>,
    /// 是否清理状态为 `Restored` 的历史条目。
    pub include_restored: bool,
    /// 清理后最多保留的条目数（按 `(logical_sequence, entry_id)` 保留最新条目）。
    pub max_retained_entries: Option<usize>,
}

/// 清理过期隔离条目后的结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantinePruneReport {
    /// 被清理的条目 ID 集合。
    pub pruned_entry_ids: BTreeSet<String>,
    /// 清理后剩余条目总数。
    pub retained_entry_count: usize,
    /// 实际删除的隔离负载文件数。
    pub removed_payload_files: usize,
    /// 清理后最新的清单域隔离摘要。
    pub catalog_digest_hex: String,
}

/// 持久化层 Mod 不兼容存档原子隔离库。
#[derive(Debug, Clone)]
pub struct ModQuarantineStore {
    save_root: PathBuf,
    quarantine_root: PathBuf,
}

impl ModQuarantineStore {
    /// 使用显式存档根目录与隔离库根目录创建隔离库实例。
    #[must_use]
    pub fn new(save_root: impl Into<PathBuf>, quarantine_root: impl Into<PathBuf>) -> Self {
        Self {
            save_root: save_root.into(),
            quarantine_root: quarantine_root.into(),
        }
    }

    /// 使用存档根目录下的默认 [`MOD_QUARANTINE_DIR_NAME`] 子目录创建隔离库实例。
    #[must_use]
    pub fn for_save_root(save_root: impl Into<PathBuf>) -> Self {
        let save_root = save_root.into();
        let quarantine_root = save_root.join(MOD_QUARANTINE_DIR_NAME);
        Self {
            save_root,
            quarantine_root,
        }
    }

    /// 返回存档根目录路径。
    #[must_use]
    pub fn save_root(&self) -> &Path {
        &self.save_root
    }

    /// 返回隔离库根目录路径。
    #[must_use]
    pub fn quarantine_root(&self) -> &Path {
        &self.quarantine_root
    }

    /// 返回隔离库清单文件路径（`catalog.ron`）。
    #[must_use]
    pub fn catalog_path(&self) -> PathBuf {
        self.quarantine_root.join(MOD_QUARANTINE_CATALOG_FILE_NAME)
    }

    /// 返回隔离条目目录路径（`entries/`）。
    #[must_use]
    pub fn entries_dir(&self) -> PathBuf {
        self.quarantine_root.join(MOD_QUARANTINE_ENTRIES_DIR_NAME)
    }

    /// 返回原子事务恢复日志目录路径（`journals/`）。
    #[must_use]
    pub fn journals_dir(&self) -> PathBuf {
        self.quarantine_root.join(MOD_QUARANTINE_JOURNALS_DIR_NAME)
    }

    /// 推导原存档槽位文件路径（`<save_root>/<slot_name>.ubnd`）。
    ///
    /// # Errors
    ///
    /// 当槽位名不合法时返回 [`ModQuarantineError::InvalidSlotName`]。
    pub fn slot_path(&self, slot_name: &str) -> Result<PathBuf, ModQuarantineError> {
        validate_slot_name_checked(slot_name)?;
        Ok(self
            .save_root
            .join(format!("{slot_name}.{SAVE_FILE_EXTENSION}")))
    }

    /// 推导隔离负载文件路径（`entries/<entry_id>.ubnd`）。
    ///
    /// # Errors
    ///
    /// 当条目 ID 不合法时返回 [`ModQuarantineError::InvalidEntryId`]。
    pub fn entry_payload_path(&self, entry_id: &str) -> Result<PathBuf, ModQuarantineError> {
        validate_entry_id(entry_id)?;
        Ok(self
            .entries_dir()
            .join(format!("{entry_id}.{SAVE_FILE_EXTENSION}")))
    }

    /// 推导隔离条目元数据文件路径（`entries/<entry_id>.quarantine.ron`）。
    ///
    /// # Errors
    ///
    /// 当条目 ID 不合法时返回 [`ModQuarantineError::InvalidEntryId`]。
    pub fn entry_metadata_path(&self, entry_id: &str) -> Result<PathBuf, ModQuarantineError> {
        validate_entry_id(entry_id)?;
        Ok(self
            .entries_dir()
            .join(format!("{entry_id}{MOD_QUARANTINE_ENTRY_FILE_EXTENSION}")))
    }

    /// 推导指定操作与条目的原子事务恢复日志路径。
    ///
    /// # Errors
    ///
    /// 当条目 ID 不合法时返回 [`ModQuarantineError::InvalidEntryId`]。
    pub fn journal_path_for(
        &self,
        operation: ModQuarantineOperation,
        entry_id: &str,
    ) -> Result<PathBuf, ModQuarantineError> {
        validate_entry_id(entry_id)?;
        Ok(self.journals_dir().join(format!(
            "{}_{}{MOD_QUARANTINE_JOURNAL_FILE_EXTENSION}",
            operation.as_str(),
            entry_id
        )))
    }

    /// 加载当前隔离库清单；若清单文件尚不存在，返回空清单。
    ///
    /// # Errors
    ///
    /// 当读取、UTF-8 解码、RON 解析或摘要校验失败时返回 [`ModQuarantineError`]。
    pub fn load_catalog(&self) -> Result<ModQuarantineCatalog, ModQuarantineError> {
        let path = self.catalog_path();
        if !path.exists() {
            return Ok(ModQuarantineCatalog::empty());
        }
        let raw =
            fs::read(&path).map_err(|err| ModQuarantineError::io("read_catalog", &path, &err))?;
        let ctx = path.display().to_string();
        let text = std::str::from_utf8(&raw).map_err(|err| ModQuarantineError::InvalidUtf8 {
            context: ctx.clone(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
        ModQuarantineCatalog::from_ron_str(text, &ctx)
    }

    /// 按筛选条件查询隔离库清单子集。
    ///
    /// # Errors
    ///
    /// 当加载或筛选校验失败时返回 [`ModQuarantineError`]。
    pub fn list_entries(
        &self,
        filter: &ModQuarantineFilter,
    ) -> Result<ModQuarantineCatalog, ModQuarantineError> {
        let catalog = self.load_catalog()?;
        catalog.filter(filter)
    }

    /// 基于单个 [`SlotModPolicyEvaluation`] 将需要隔离的存档槽位原子隔离到隔离库。
    ///
    /// # Errors
    ///
    /// 当评估结果无需隔离、读取/写入失败或事务回滚时返回 [`ModQuarantineError`]。
    pub fn quarantine_slot_from_evaluation(
        &self,
        evaluation: &SlotModPolicyEvaluation,
        logical_sequence: u64,
        remove_source_on_commit: bool,
    ) -> Result<ModQuarantineTxReport, ModQuarantineError> {
        self.quarantine_slot_from_evaluation_with_fault(
            evaluation,
            logical_sequence,
            remove_source_on_commit,
            ModQuarantineFaultInjection::None,
        )
    }

    /// 带故障注入点的单个存档槽位原子隔离事务。
    ///
    /// # Errors
    ///
    /// 当校验失败、发生故障并自动回滚（[`ModQuarantineError::RolledBack`]）或模拟崩溃
    /// （[`ModQuarantineError::CrashSimulated`]）时返回错误。
    pub fn quarantine_slot_from_evaluation_with_fault(
        &self,
        evaluation: &SlotModPolicyEvaluation,
        logical_sequence: u64,
        remove_source_on_commit: bool,
        fault: ModQuarantineFaultInjection,
    ) -> Result<ModQuarantineTxReport, ModQuarantineError> {
        validate_slot_name_checked(&evaluation.slot_name)?;
        if !evaluation.decision.requires_quarantine_entry() {
            return Err(ModQuarantineError::SlotDoesNotRequireQuarantine {
                slot_name: evaluation.slot_name.clone(),
                decision: evaluation.decision,
            });
        }

        let source_path = self.slot_path(&evaluation.slot_name)?;
        let original_bytes = fs::read(&source_path)
            .map_err(|err| ModQuarantineError::io("read_source_slot", &source_path, &err))?;
        let content_digest_hex = encode_hex(&compute_content_digest(&original_bytes));

        let entry = build_entry_from_evaluation(
            evaluation,
            original_bytes.len(),
            &content_digest_hex,
            logical_sequence,
        )?;
        let destination_path = self.entry_payload_path(&entry.entry_id)?;
        let metadata_path = self.entry_metadata_path(&entry.entry_id)?;
        let journal_path =
            self.journal_path_for(ModQuarantineOperation::Quarantine, &entry.entry_id)?;

        let mut journal = ModQuarantineRecoveryJournal {
            schema_version: MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION,
            operation: ModQuarantineOperation::Quarantine,
            state: ModQuarantineJournalState::Prepared,
            entry_id: entry.entry_id.clone(),
            slot_name: entry.slot_name.clone(),
            source_path: source_path.display().to_string(),
            destination_path: destination_path.display().to_string(),
            content_digest_hex: content_digest_hex.clone(),
            byte_len: original_bytes.len(),
            logical_sequence,
            remove_source_on_commit,
            overwrite_target: true,
            backup_hex: encode_hex(&original_bytes),
            previous_target_backup_hex: None,
            previous_target_digest_hex: None,
            failure_reason: None,
            journal_digest: [0u8; 32],
            journal_digest_hex: String::new(),
        };
        journal.refresh_digest()?;
        write_journal_atomic(&journal_path, &journal)?;

        if fault == ModQuarantineFaultInjection::BeforeTargetWrite {
            return self.rollback_quarantine_tx(
                &source_path,
                &destination_path,
                &metadata_path,
                &journal_path,
                &mut journal,
                &original_bytes,
                String::from("fault injected before quarantine payload write"),
            );
        }

        if matches!(
            fault,
            ModQuarantineFaultInjection::AfterTargetWriteBeforeCommit
                | ModQuarantineFaultInjection::CrashAfterTargetWriteBeforeCommit
        ) {
            let parent = self.entries_dir();
            fs::create_dir_all(&parent)
                .map_err(|err| ModQuarantineError::io("create_entries_dir", &parent, &err))?;
            let partial_corrupt = b"UBND_PARTIAL_CORRUPT_QUARANTINE";
            let _ = fs::write(&destination_path, partial_corrupt);

            if fault == ModQuarantineFaultInjection::CrashAfterTargetWriteBeforeCommit {
                return Err(ModQuarantineError::CrashSimulated {
                    operation: ModQuarantineOperation::Quarantine,
                    slot_name: entry.slot_name.clone(),
                    entry_id: entry.entry_id.clone(),
                    journal_path: journal_path.display().to_string(),
                    reason: String::from(
                        "simulated crash after partial quarantine payload write before commit",
                    ),
                });
            }

            return self.rollback_quarantine_tx(
                &source_path,
                &destination_path,
                &metadata_path,
                &journal_path,
                &mut journal,
                &original_bytes,
                String::from("fault injected after partial quarantine payload write before commit"),
            );
        }

        if let Err(err) = atomic_write_verified_bytes(
            &destination_path,
            ".mod-quarantine-payload-",
            &original_bytes,
        ) {
            return self.rollback_quarantine_tx(
                &source_path,
                &destination_path,
                &metadata_path,
                &journal_path,
                &mut journal,
                &original_bytes,
                format!("atomic payload write failed: {err}"),
            );
        }

        let entry_ron = entry.to_canonical_ron()?;
        if let Err(err) = atomic_write_verified_bytes(
            &metadata_path,
            ".mod-quarantine-entry-",
            entry_ron.as_bytes(),
        ) {
            return self.rollback_quarantine_tx(
                &source_path,
                &destination_path,
                &metadata_path,
                &journal_path,
                &mut journal,
                &original_bytes,
                format!("atomic entry metadata write failed: {err}"),
            );
        }

        if fault == ModQuarantineFaultInjection::PostWriteVerificationFailure {
            return self.rollback_quarantine_tx(
                &source_path,
                &destination_path,
                &metadata_path,
                &journal_path,
                &mut journal,
                &original_bytes,
                String::from("fault injected during post-write quarantine digest verification"),
            );
        }

        if let Err(reason) = verify_file_digest(&destination_path, &content_digest_hex) {
            return self.rollback_quarantine_tx(
                &source_path,
                &destination_path,
                &metadata_path,
                &journal_path,
                &mut journal,
                &original_bytes,
                reason,
            );
        }

        let mut catalog = self.load_catalog()?;
        let mut next_entries = catalog.entries;
        next_entries.insert(entry.entry_id.clone(), entry.clone());
        catalog = ModQuarantineCatalog::from_entry_map(next_entries)?;
        if let Err(err) = self.write_catalog_atomic(&catalog) {
            return self.rollback_quarantine_tx(
                &source_path,
                &destination_path,
                &metadata_path,
                &journal_path,
                &mut journal,
                &original_bytes,
                format!("catalog commit failed: {err}"),
            );
        }

        if remove_source_on_commit && source_path.exists() {
            fs::remove_file(&source_path).map_err(|err| {
                ModQuarantineError::io("remove_original_slot", &source_path, &err)
            })?;
        }

        journal.state = ModQuarantineJournalState::Committed;
        journal.failure_reason = None;
        journal.refresh_digest()?;
        write_journal_atomic(&journal_path, &journal)?;

        Ok(ModQuarantineTxReport {
            operation: ModQuarantineOperation::Quarantine,
            entry,
            source_path,
            destination_path,
            journal_path,
            catalog_digest_hex: catalog.catalog_digest_hex,
        })
    }

    /// 依据批量策略报告原子隔离全部需要隔离的存档槽位。
    ///
    /// # Errors
    ///
    /// 当任意需要隔离的槽位隔离失败时返回 [`ModQuarantineError`]。
    pub fn quarantine_from_policy_report(
        &self,
        report: &BatchModSavePolicyReport,
        logical_sequence: u64,
        remove_source_on_commit: bool,
    ) -> Result<ModQuarantineBatchReport, ModQuarantineError> {
        let evaluations: Vec<SlotModPolicyEvaluation> = report.entries.values().cloned().collect();
        self.quarantine_from_evaluations(&evaluations, logical_sequence, remove_source_on_commit)
    }

    /// 依据任意输入顺序的策略评估切片原子隔离全部需要隔离的槽位（按槽位名规范排序，保证跨输入顺序逐字节一致）。
    ///
    /// # Errors
    ///
    /// 当任意槽位隔离失败时返回 [`ModQuarantineError`]。
    pub fn quarantine_from_evaluations(
        &self,
        evaluations: &[SlotModPolicyEvaluation],
        logical_sequence: u64,
        remove_source_on_commit: bool,
    ) -> Result<ModQuarantineBatchReport, ModQuarantineError> {
        let mut ordered: BTreeMap<String, &SlotModPolicyEvaluation> = BTreeMap::new();
        for eval in evaluations {
            validate_slot_name_checked(&eval.slot_name)?;
            ordered.insert(eval.slot_name.clone(), eval);
        }

        let mut quarantined_entries = BTreeMap::new();
        let mut skipped_slots = BTreeSet::new();

        for (slot_name, eval) in ordered {
            if eval.decision.requires_quarantine_entry() {
                let tx = self.quarantine_slot_from_evaluation(
                    eval,
                    logical_sequence,
                    remove_source_on_commit,
                )?;
                quarantined_entries.insert(tx.entry.entry_id.clone(), tx.entry);
            } else {
                skipped_slots.insert(slot_name);
            }
        }

        let catalog = self.load_catalog()?;
        Ok(ModQuarantineBatchReport {
            quarantined_entries,
            skipped_slots,
            catalog_digest_hex: catalog.catalog_digest_hex,
        })
    }

    /// 将指定隔离条目原子恢复回原存档槽位。
    ///
    /// # Errors
    ///
    /// 当条目不存在、已恢复、目标冲突、摘要校验失败或事务回滚时返回 [`ModQuarantineError`]。
    pub fn restore_entry(
        &self,
        entry_id: &str,
        logical_sequence: u64,
        overwrite_existing: bool,
    ) -> Result<ModQuarantineTxReport, ModQuarantineError> {
        self.restore_entry_with_fault(
            entry_id,
            logical_sequence,
            overwrite_existing,
            ModQuarantineFaultInjection::None,
        )
    }

    /// 带故障注入点的隔离条目原子恢复事务。
    ///
    /// # Errors
    ///
    /// 当校验失败、发生故障并自动回滚（[`ModQuarantineError::RolledBack`]）或模拟崩溃
    /// （[`ModQuarantineError::CrashSimulated`]）时返回错误。
    pub fn restore_entry_with_fault(
        &self,
        entry_id: &str,
        logical_sequence: u64,
        overwrite_existing: bool,
        fault: ModQuarantineFaultInjection,
    ) -> Result<ModQuarantineTxReport, ModQuarantineError> {
        validate_entry_id(entry_id)?;
        let catalog = self.load_catalog()?;
        let Some(existing_entry) = catalog.entries.get(entry_id).cloned() else {
            return Err(ModQuarantineError::EntryNotFound {
                entry_id: entry_id.to_owned(),
            });
        };
        if existing_entry.status != ModQuarantineEntryStatus::Quarantined {
            return Err(ModQuarantineError::EntryNotQuarantined {
                entry_id: entry_id.to_owned(),
                status: existing_entry.status,
            });
        }

        let source_path = self.entry_payload_path(entry_id)?;
        let destination_path = self.slot_path(&existing_entry.slot_name)?;
        let metadata_path = self.entry_metadata_path(entry_id)?;
        let journal_path = self.journal_path_for(ModQuarantineOperation::Restore, entry_id)?;

        let payload_bytes = fs::read(&source_path).map_err(|err| {
            ModQuarantineError::io("read_quarantined_payload", &source_path, &err)
        })?;
        let actual_digest_hex = encode_hex(&compute_content_digest(&payload_bytes));
        if actual_digest_hex != existing_entry.content_digest_hex {
            return Err(ModQuarantineError::DigestMismatch {
                context: format!("quarantined_payload:{entry_id}"),
                expected: existing_entry.content_digest_hex,
                actual: actual_digest_hex,
            });
        }

        let previous_target_bytes = if destination_path.exists() {
            if !overwrite_existing {
                return Err(ModQuarantineError::RestoreTargetConflict {
                    slot_name: existing_entry.slot_name,
                    target_path: destination_path.display().to_string(),
                });
            }
            Some(fs::read(&destination_path).map_err(|err| {
                ModQuarantineError::io("read_existing_restore_target", &destination_path, &err)
            })?)
        } else {
            None
        };

        let (previous_target_backup_hex, previous_target_digest_hex) = match &previous_target_bytes
        {
            Some(bytes) => (
                Some(encode_hex(bytes)),
                Some(encode_hex(&compute_content_digest(bytes))),
            ),
            None => (None, None),
        };

        let mut journal = ModQuarantineRecoveryJournal {
            schema_version: MOD_QUARANTINE_JOURNAL_SCHEMA_VERSION,
            operation: ModQuarantineOperation::Restore,
            state: ModQuarantineJournalState::Prepared,
            entry_id: existing_entry.entry_id.clone(),
            slot_name: existing_entry.slot_name.clone(),
            source_path: source_path.display().to_string(),
            destination_path: destination_path.display().to_string(),
            content_digest_hex: existing_entry.content_digest_hex.clone(),
            byte_len: payload_bytes.len(),
            logical_sequence,
            remove_source_on_commit: true,
            overwrite_target: overwrite_existing,
            backup_hex: encode_hex(&payload_bytes),
            previous_target_backup_hex,
            previous_target_digest_hex,
            failure_reason: None,
            journal_digest: [0u8; 32],
            journal_digest_hex: String::new(),
        };
        journal.refresh_digest()?;
        write_journal_atomic(&journal_path, &journal)?;

        if fault == ModQuarantineFaultInjection::BeforeTargetWrite {
            return self.rollback_restore_tx(
                &source_path,
                &destination_path,
                &journal_path,
                &mut journal,
                &payload_bytes,
                previous_target_bytes.as_deref(),
                String::from("fault injected before restore target write"),
            );
        }

        if matches!(
            fault,
            ModQuarantineFaultInjection::AfterTargetWriteBeforeCommit
                | ModQuarantineFaultInjection::CrashAfterTargetWriteBeforeCommit
        ) {
            if let Some(parent) = destination_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| ModQuarantineError::io("create_restore_parent", parent, &err))?;
            }
            let partial_corrupt = b"UBND_PARTIAL_CORRUPT_RESTORE";
            let _ = fs::write(&destination_path, partial_corrupt);

            if fault == ModQuarantineFaultInjection::CrashAfterTargetWriteBeforeCommit {
                return Err(ModQuarantineError::CrashSimulated {
                    operation: ModQuarantineOperation::Restore,
                    slot_name: existing_entry.slot_name.clone(),
                    entry_id: existing_entry.entry_id.clone(),
                    journal_path: journal_path.display().to_string(),
                    reason: String::from(
                        "simulated crash after partial restore target write before commit",
                    ),
                });
            }

            return self.rollback_restore_tx(
                &source_path,
                &destination_path,
                &journal_path,
                &mut journal,
                &payload_bytes,
                previous_target_bytes.as_deref(),
                String::from("fault injected after partial restore target write before commit"),
            );
        }

        if let Err(err) = atomic_write_verified_bytes(
            &destination_path,
            ".mod-quarantine-restore-",
            &payload_bytes,
        ) {
            return self.rollback_restore_tx(
                &source_path,
                &destination_path,
                &journal_path,
                &mut journal,
                &payload_bytes,
                previous_target_bytes.as_deref(),
                format!("atomic restore write failed: {err}"),
            );
        }

        if fault == ModQuarantineFaultInjection::PostWriteVerificationFailure {
            return self.rollback_restore_tx(
                &source_path,
                &destination_path,
                &journal_path,
                &mut journal,
                &payload_bytes,
                previous_target_bytes.as_deref(),
                String::from("fault injected during post-write restore digest verification"),
            );
        }

        if let Err(reason) =
            verify_file_digest(&destination_path, &existing_entry.content_digest_hex)
        {
            return self.rollback_restore_tx(
                &source_path,
                &destination_path,
                &journal_path,
                &mut journal,
                &payload_bytes,
                previous_target_bytes.as_deref(),
                reason,
            );
        }

        let mut updated_entry = existing_entry;
        updated_entry.status = ModQuarantineEntryStatus::Restored;
        updated_entry.restored_at_sequence = Some(logical_sequence);
        updated_entry.refresh_digest()?;

        let updated_ron = updated_entry.to_canonical_ron()?;
        if let Err(err) = atomic_write_verified_bytes(
            &metadata_path,
            ".mod-quarantine-entry-",
            updated_ron.as_bytes(),
        ) {
            return self.rollback_restore_tx(
                &source_path,
                &destination_path,
                &journal_path,
                &mut journal,
                &payload_bytes,
                previous_target_bytes.as_deref(),
                format!("failed to update entry metadata on restore: {err}"),
            );
        }

        let mut next_entries = catalog.entries;
        next_entries.insert(updated_entry.entry_id.clone(), updated_entry.clone());
        let next_catalog = ModQuarantineCatalog::from_entry_map(next_entries)?;
        if let Err(err) = self.write_catalog_atomic(&next_catalog) {
            return self.rollback_restore_tx(
                &source_path,
                &destination_path,
                &journal_path,
                &mut journal,
                &payload_bytes,
                previous_target_bytes.as_deref(),
                format!("failed to update catalog on restore: {err}"),
            );
        }

        if source_path.exists() {
            fs::remove_file(&source_path).map_err(|err| {
                ModQuarantineError::io("remove_quarantined_payload", &source_path, &err)
            })?;
        }

        journal.state = ModQuarantineJournalState::Committed;
        journal.failure_reason = None;
        journal.refresh_digest()?;
        write_journal_atomic(&journal_path, &journal)?;

        Ok(ModQuarantineTxReport {
            operation: ModQuarantineOperation::Restore,
            entry: updated_entry,
            source_path,
            destination_path,
            journal_path,
            catalog_digest_hex: next_catalog.catalog_digest_hex,
        })
    }

    /// 从磁盘恢复日志执行幂等崩溃恢复。
    ///
    /// - 若日志处于 `Committed` 状态：直接核验已提交目标并返回 [`ModQuarantineRecoveryOutcome::AlreadyCommitted`]；
    /// - 若日志处于 `Prepared` 或 `RolledBack` 状态：依据备份恢复事务前状态、清理半写残留并更新日志为 `RolledBack`。
    ///
    /// # Errors
    ///
    /// 当日志缺失、损坏、校验失败或无法恢复时返回 [`ModQuarantineError`]。
    pub fn recover_from_journal(
        &self,
        journal_path: &Path,
    ) -> Result<ModQuarantineRecoveryReport, ModQuarantineError> {
        let raw = fs::read(journal_path)
            .map_err(|err| ModQuarantineError::io("read_recovery_journal", journal_path, &err))?;
        let journal_ctx = journal_path.display().to_string();
        let text = std::str::from_utf8(&raw).map_err(|err| ModQuarantineError::InvalidUtf8 {
            context: journal_ctx.clone(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
        let mut journal = ModQuarantineRecoveryJournal::from_ron_str(text, &journal_ctx)?;

        let source_path = PathBuf::from(&journal.source_path);
        let destination_path = PathBuf::from(&journal.destination_path);

        if journal.state == ModQuarantineJournalState::Committed {
            if destination_path.exists() {
                verify_file_digest(&destination_path, &journal.content_digest_hex).map_err(
                    |reason| ModQuarantineError::RollbackFailed {
                        journal_path: journal_ctx.clone(),
                        reason,
                    },
                )?;
            }
            return Ok(ModQuarantineRecoveryReport {
                outcome: ModQuarantineRecoveryOutcome::AlreadyCommitted,
                operation: journal.operation,
                entry_id: journal.entry_id,
                slot_name: journal.slot_name,
                journal_path: journal_path.to_path_buf(),
                verified_path: destination_path,
                verified_digest_hex: journal.content_digest_hex,
            });
        }

        let backup_bytes = decode_hex("backup_hex", &journal.backup_hex)?;

        match journal.operation {
            ModQuarantineOperation::Quarantine => {
                atomic_write_verified_bytes(
                    &source_path,
                    ".mod-quarantine-recover-",
                    &backup_bytes,
                )
                .map_err(|err| ModQuarantineError::RollbackFailed {
                    journal_path: journal_ctx.clone(),
                    reason: err.to_string(),
                })?;
                verify_file_digest(&source_path, &journal.content_digest_hex).map_err(
                    |reason| ModQuarantineError::RollbackFailed {
                        journal_path: journal_ctx.clone(),
                        reason,
                    },
                )?;

                remove_if_exists(&destination_path)?;
                if let Ok(meta_path) = self.entry_metadata_path(&journal.entry_id) {
                    remove_if_exists(&meta_path)?;
                }
                self.remove_entry_from_catalog_if_present(&journal.entry_id)?;

                journal.state = ModQuarantineJournalState::RolledBack;
                if journal.failure_reason.is_none() {
                    journal.failure_reason = Some(String::from(
                        "recovered from prepared quarantine recovery journal",
                    ));
                }
                journal.refresh_digest()?;
                write_journal_atomic(journal_path, &journal)?;

                Ok(ModQuarantineRecoveryReport {
                    outcome: ModQuarantineRecoveryOutcome::RolledBackToOriginal,
                    operation: journal.operation,
                    entry_id: journal.entry_id,
                    slot_name: journal.slot_name,
                    journal_path: journal_path.to_path_buf(),
                    verified_path: source_path,
                    verified_digest_hex: journal.content_digest_hex,
                })
            }
            ModQuarantineOperation::Restore => {
                atomic_write_verified_bytes(
                    &source_path,
                    ".mod-quarantine-recover-",
                    &backup_bytes,
                )
                .map_err(|err| ModQuarantineError::RollbackFailed {
                    journal_path: journal_ctx.clone(),
                    reason: err.to_string(),
                })?;
                verify_file_digest(&source_path, &journal.content_digest_hex).map_err(
                    |reason| ModQuarantineError::RollbackFailed {
                        journal_path: journal_ctx.clone(),
                        reason,
                    },
                )?;

                if let (Some(prev_hex), Some(prev_digest)) = (
                    &journal.previous_target_backup_hex,
                    &journal.previous_target_digest_hex,
                ) {
                    let prev_bytes = decode_hex("previous_target_backup_hex", prev_hex)?;
                    atomic_write_verified_bytes(
                        &destination_path,
                        ".mod-quarantine-recover-prev-",
                        &prev_bytes,
                    )
                    .map_err(|err| ModQuarantineError::RollbackFailed {
                        journal_path: journal_ctx.clone(),
                        reason: err.to_string(),
                    })?;
                    verify_file_digest(&destination_path, prev_digest).map_err(|reason| {
                        ModQuarantineError::RollbackFailed {
                            journal_path: journal_ctx.clone(),
                            reason,
                        }
                    })?;
                } else {
                    remove_if_exists(&destination_path)?;
                }

                journal.state = ModQuarantineJournalState::RolledBack;
                if journal.failure_reason.is_none() {
                    journal.failure_reason = Some(String::from(
                        "recovered from prepared restore recovery journal",
                    ));
                }
                journal.refresh_digest()?;
                write_journal_atomic(journal_path, &journal)?;

                Ok(ModQuarantineRecoveryReport {
                    outcome: ModQuarantineRecoveryOutcome::RolledBackToOriginal,
                    operation: journal.operation,
                    entry_id: journal.entry_id,
                    slot_name: journal.slot_name,
                    journal_path: journal_path.to_path_buf(),
                    verified_path: source_path,
                    verified_digest_hex: journal.content_digest_hex,
                })
            }
        }
    }

    /// 扫描隔离库日志目录并按文件名确定性顺序执行全量幂等崩溃恢复。
    ///
    /// # Errors
    ///
    /// 当目录读取或任意恢复日志恢复失败时返回 [`ModQuarantineError`]。
    pub fn recover_all_pending_journals(
        &self,
    ) -> Result<Vec<ModQuarantineRecoveryReport>, ModQuarantineError> {
        let dir = self.journals_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut journal_paths = BTreeSet::new();
        for entry in fs::read_dir(&dir)
            .map_err(|err| ModQuarantineError::io("read_journals_dir", &dir, &err))?
        {
            let entry =
                entry.map_err(|err| ModQuarantineError::io("read_journals_entry", &dir, &err))?;
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(MOD_QUARANTINE_JOURNAL_FILE_EXTENSION))
            {
                journal_paths.insert(path);
            }
        }

        let mut reports = Vec::with_capacity(journal_paths.len());
        for path in journal_paths {
            reports.push(self.recover_from_journal(&path)?);
        }
        Ok(reports)
    }

    /// 按确定性策略清理过期或已恢复的隔离条目及其磁盘负载。
    ///
    /// # Errors
    ///
    /// 当清单读写或磁盘文件删除失败时返回 [`ModQuarantineError`]。
    pub fn prune_expired(
        &self,
        policy: &ModQuarantinePrunePolicy,
    ) -> Result<ModQuarantinePruneReport, ModQuarantineError> {
        let catalog = self.load_catalog()?;
        let mut pruned_ids = BTreeSet::new();
        let mut remaining: BTreeMap<String, ModQuarantineEntry> = BTreeMap::new();

        for (entry_id, entry) in catalog.entries {
            let expired_by_seq = policy
                .prune_before_sequence
                .is_some_and(|cutoff| entry.logical_sequence < cutoff);
            let expired_by_status =
                policy.include_restored && entry.status == ModQuarantineEntryStatus::Restored;
            if expired_by_seq || expired_by_status {
                pruned_ids.insert(entry_id);
            } else {
                remaining.insert(entry_id, entry);
            }
        }

        if let Some(max_keep) = policy.max_retained_entries
            && remaining.len() > max_keep
        {
            let mut order_keys: Vec<(u64, String)> = remaining
                .values()
                .map(|entry| (entry.logical_sequence, entry.entry_id.clone()))
                .collect();
            order_keys.sort();
            let remove_count = remaining.len() - max_keep;
            for (_, id) in order_keys.into_iter().take(remove_count) {
                remaining.remove(&id);
                pruned_ids.insert(id);
            }
        }

        let mut removed_payload_files = 0usize;
        for entry_id in &pruned_ids {
            let payload_path = self.entry_payload_path(entry_id)?;
            if remove_if_exists(&payload_path)? {
                removed_payload_files += 1;
            }
            let meta_path = self.entry_metadata_path(entry_id)?;
            let _ = remove_if_exists(&meta_path)?;
        }

        let next_catalog = ModQuarantineCatalog::from_entry_map(remaining)?;
        self.write_catalog_atomic(&next_catalog)?;

        Ok(ModQuarantinePruneReport {
            pruned_entry_ids: pruned_ids,
            retained_entry_count: next_catalog.total_entries,
            removed_payload_files,
            catalog_digest_hex: next_catalog.catalog_digest_hex,
        })
    }

    fn write_catalog_atomic(
        &self,
        catalog: &ModQuarantineCatalog,
    ) -> Result<(), ModQuarantineError> {
        let encoded = catalog.to_canonical_ron()?;
        atomic_write_verified_bytes(
            &self.catalog_path(),
            ".mod-quarantine-catalog-",
            encoded.as_bytes(),
        )
    }

    fn remove_entry_from_catalog_if_present(
        &self,
        entry_id: &str,
    ) -> Result<(), ModQuarantineError> {
        if !self.catalog_path().exists() {
            return Ok(());
        }
        let catalog = self.load_catalog()?;
        if !catalog.entries.contains_key(entry_id) {
            return Ok(());
        }
        let mut next = catalog.entries;
        next.remove(entry_id);
        let updated = ModQuarantineCatalog::from_entry_map(next)?;
        self.write_catalog_atomic(&updated)
    }

    #[allow(clippy::too_many_arguments)]
    fn rollback_quarantine_tx(
        &self,
        source_path: &Path,
        destination_path: &Path,
        metadata_path: &Path,
        journal_path: &Path,
        journal: &mut ModQuarantineRecoveryJournal,
        original_bytes: &[u8],
        reason: String,
    ) -> Result<ModQuarantineTxReport, ModQuarantineError> {
        let journal_ctx = journal_path.display().to_string();
        remove_if_exists(destination_path)?;
        remove_if_exists(metadata_path)?;

        atomic_write_verified_bytes(source_path, ".mod-quarantine-rollback-", original_bytes)
            .map_err(|err| ModQuarantineError::RollbackFailed {
                journal_path: journal_ctx.clone(),
                reason: format!("failed to verify/restore source slot after ({reason}): {err}"),
            })?;
        verify_file_digest(source_path, &journal.content_digest_hex).map_err(|verify_err| {
            ModQuarantineError::RollbackFailed {
                journal_path: journal_ctx.clone(),
                reason: format!("source slot verification failed after rollback: {verify_err}"),
            }
        })?;

        self.remove_entry_from_catalog_if_present(&journal.entry_id)?;

        journal.state = ModQuarantineJournalState::RolledBack;
        journal.failure_reason = Some(reason.clone());
        journal.refresh_digest()?;
        write_journal_atomic(journal_path, journal)?;

        Err(ModQuarantineError::RolledBack {
            operation: ModQuarantineOperation::Quarantine,
            slot_name: journal.slot_name.clone(),
            entry_id: journal.entry_id.clone(),
            journal_path: journal_ctx,
            reason,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn rollback_restore_tx(
        &self,
        source_path: &Path,
        destination_path: &Path,
        journal_path: &Path,
        journal: &mut ModQuarantineRecoveryJournal,
        payload_bytes: &[u8],
        previous_target_bytes: Option<&[u8]>,
        reason: String,
    ) -> Result<ModQuarantineTxReport, ModQuarantineError> {
        let journal_ctx = journal_path.display().to_string();

        if let Some(prev_bytes) = previous_target_bytes {
            atomic_write_verified_bytes(
                destination_path,
                ".mod-quarantine-rollback-prev-",
                prev_bytes,
            )
            .map_err(|err| ModQuarantineError::RollbackFailed {
                journal_path: journal_ctx.clone(),
                reason: format!("failed to restore previous target slot after ({reason}): {err}"),
            })?;
            if let Some(expected_prev_digest) = &journal.previous_target_digest_hex {
                verify_file_digest(destination_path, expected_prev_digest).map_err(
                    |verify_err| ModQuarantineError::RollbackFailed {
                        journal_path: journal_ctx.clone(),
                        reason: format!(
                            "previous target slot verification failed after rollback: {verify_err}"
                        ),
                    },
                )?;
            }
        } else {
            remove_if_exists(destination_path)?;
        }

        atomic_write_verified_bytes(source_path, ".mod-quarantine-rollback-src-", payload_bytes)
            .map_err(|err| ModQuarantineError::RollbackFailed {
                journal_path: journal_ctx.clone(),
                reason: format!("failed to preserve quarantined payload after ({reason}): {err}"),
            })?;
        verify_file_digest(source_path, &journal.content_digest_hex).map_err(|verify_err| {
            ModQuarantineError::RollbackFailed {
                journal_path: journal_ctx.clone(),
                reason: format!(
                    "quarantined payload verification failed after rollback: {verify_err}"
                ),
            }
        })?;

        journal.state = ModQuarantineJournalState::RolledBack;
        journal.failure_reason = Some(reason.clone());
        journal.refresh_digest()?;
        write_journal_atomic(journal_path, journal)?;

        Err(ModQuarantineError::RolledBack {
            operation: ModQuarantineOperation::Restore,
            slot_name: journal.slot_name.clone(),
            entry_id: journal.entry_id.clone(),
            journal_path: journal_ctx,
            reason,
        })
    }
}

/// 根据槽位名、内容摘要、存档 Mod 栈摘要与原因码集合派生确定性隔离条目 ID。
#[must_use]
pub fn derive_quarantine_entry_id(
    slot_name: &str,
    content_digest_hex: &str,
    saved_stack_digest_hex: Option<&str>,
    reason_codes: &BTreeSet<String>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_QUARANTINE_ID_DOMAIN);
    hasher.update(slot_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(content_digest_hex.as_bytes());
    hasher.update(b"\0");
    if let Some(stack_hex) = saved_stack_digest_hex {
        hasher.update(stack_hex.as_bytes());
    }
    hasher.update(b"\0");
    for code in reason_codes {
        hasher.update(code.as_bytes());
        hasher.update(b"\x1f");
    }
    let hex = encode_hex(hasher.finalize().as_bytes());
    format!("{slot_name}__{}", &hex[..QUARANTINE_ID_HEX_PREFIX_LEN])
}

fn build_entry_from_evaluation(
    evaluation: &SlotModPolicyEvaluation,
    original_byte_len: usize,
    content_digest_hex: &str,
    logical_sequence: u64,
) -> Result<ModQuarantineEntry, ModQuarantineError> {
    let mut reason_codes: BTreeSet<String> = evaluation.diagnostic_codes.iter().cloned().collect();
    for hazard in &evaluation.hazards {
        reason_codes.insert(hazard.diagnostic_code.clone());
    }

    let missing_mods: BTreeSet<String> = evaluation.degraded_missing_mods.iter().cloned().collect();
    let downgraded_mods: BTreeSet<String> = evaluation.downgraded_mods.iter().cloned().collect();
    let hash_drifted_mods: BTreeSet<String> =
        evaluation.hash_drifted_mods.iter().cloned().collect();

    let mut affected_mods = BTreeSet::new();
    affected_mods.extend(missing_mods.iter().cloned());
    affected_mods.extend(downgraded_mods.iter().cloned());
    affected_mods.extend(hash_drifted_mods.iter().cloned());
    for hazard in &evaluation.hazards {
        if let Some(mod_id) = &hazard.mod_id {
            affected_mods.insert(mod_id.clone());
        }
    }

    let entry_id = derive_quarantine_entry_id(
        &evaluation.slot_name,
        content_digest_hex,
        evaluation.saved_stack_digest_hex.as_deref(),
        &reason_codes,
    );

    let mut entry = ModQuarantineEntry {
        schema_version: MOD_QUARANTINE_STORE_SCHEMA_VERSION,
        entry_id: entry_id.clone(),
        slot_name: evaluation.slot_name.clone(),
        status: ModQuarantineEntryStatus::Quarantined,
        decision: evaluation.decision,
        read_only_allowed: evaluation.decision == ModSaveOpenDecision::OpenQuarantineReadOnly,
        original_slot_rel_path: format!("{}.{SAVE_FILE_EXTENSION}", evaluation.slot_name),
        quarantined_payload_rel_path: format!(
            "{MOD_QUARANTINE_ENTRIES_DIR_NAME}/{entry_id}.{SAVE_FILE_EXTENSION}"
        ),
        original_byte_len,
        content_digest_hex: content_digest_hex.to_owned(),
        saved_stack_digest_hex: evaluation.saved_stack_digest_hex.clone(),
        reason_codes,
        missing_mods,
        downgraded_mods,
        hash_drifted_mods,
        affected_mods,
        vfs_hash_drifted: evaluation.vfs_hash_drifted,
        logical_sequence,
        restored_at_sequence: None,
        summary: evaluation.summary.clone(),
        entry_digest: [0u8; 32],
        entry_digest_hex: String::new(),
    };
    entry.refresh_digest()?;
    entry.validate()?;
    Ok(entry)
}

fn validate_slot_name_checked(slot_name: &str) -> Result<(), ModQuarantineError> {
    validate_slot_name(slot_name).map_err(|_| ModQuarantineError::InvalidSlotName {
        slot_name: slot_name.to_owned(),
    })
}

fn validate_entry_id(entry_id: &str) -> Result<(), ModQuarantineError> {
    if entry_id.is_empty()
        || entry_id.len() > 128
        || entry_id.contains("..")
        || !entry_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(ModQuarantineError::InvalidEntryId {
            entry_id: entry_id.to_owned(),
        });
    }
    Ok(())
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), ModQuarantineError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ModQuarantineError::InvalidHex {
            field,
            message: format!(
                "expected {DIGEST_HEX_LEN} lowercase hex chars, got len {}",
                value.len()
            ),
        });
    }
    Ok(())
}

fn decode_hex(field: &'static str, hex: &str) -> Result<Vec<u8>, ModQuarantineError> {
    if !hex.len().is_multiple_of(2) {
        return Err(ModQuarantineError::InvalidHex {
            field,
            message: format!("odd hex length {}", hex.len()),
        });
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = decode_hex_nibble(field, pair[0])?;
        let lo = decode_hex_nibble(field, pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_hex_nibble(field: &'static str, byte: u8) -> Result<u8, ModQuarantineError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ModQuarantineError::InvalidHex {
            field,
            message: format!("invalid hex byte 0x{byte:02x}"),
        }),
    }
}

fn compute_domain_ron_digest<T: Serialize>(
    domain: &[u8],
    payload: &T,
    context: &str,
) -> Result<[u8; 32], ModQuarantineError> {
    let canonical =
        to_canonical_ron_string(payload).map_err(|err| ModQuarantineError::RonEncode {
            context: context.to_owned(),
            message: err.to_string(),
        })?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(canonical.as_bytes());
    Ok(*hasher.finalize().as_bytes())
}

fn write_journal_atomic(
    journal_path: &Path,
    journal: &ModQuarantineRecoveryJournal,
) -> Result<(), ModQuarantineError> {
    let encoded = journal.to_canonical_ron()?;
    atomic_write_verified_bytes(journal_path, ".mod-quarantine-journal-", encoded.as_bytes())
}

fn verify_file_digest(path: &Path, expected_digest_hex: &str) -> Result<(), String> {
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let actual = encode_hex(&compute_content_digest(&bytes));
    if actual != expected_digest_hex {
        return Err(format!(
            "disk digest mismatch for {}: expected {expected_digest_hex}, got {actual}",
            path.display()
        ));
    }
    Ok(())
}

fn remove_if_exists(path: &Path) -> Result<bool, ModQuarantineError> {
    if !path.exists() {
        return Ok(false);
    }
    fs::remove_file(path).map_err(|err| ModQuarantineError::io("remove_file", path, &err))?;
    Ok(true)
}

fn atomic_write_verified_bytes(
    path: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<(), ModQuarantineError> {
    let expected_raw_digest = compute_content_digest(bytes);
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|err| ModQuarantineError::io("create_dir_all", parent, &err))?;

    let mut temp = Builder::new()
        .prefix(prefix)
        .suffix(TEMP_FILE_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| ModQuarantineError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| ModQuarantineError::io("write_temp_file", path, &err))?;
    temp.flush()
        .map_err(|err| ModQuarantineError::io("flush_temp_file", path, &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| ModQuarantineError::io("fsync_temp_file", path, &err))?;

    let mut verify_buf = Vec::with_capacity(bytes.len());
    temp.as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(|err| ModQuarantineError::io("seek_temp_file", path, &err))?;
    temp.as_file_mut()
        .read_to_end(&mut verify_buf)
        .map_err(|err| ModQuarantineError::io("verify_read_temp_file", path, &err))?;

    let actual_raw_digest = compute_content_digest(&verify_buf);
    if actual_raw_digest != expected_raw_digest {
        return Err(ModQuarantineError::DigestMismatch {
            context: path.display().to_string(),
            expected: encode_hex(&expected_raw_digest),
            actual: encode_hex(&actual_raw_digest),
        });
    }

    persist_temp_with_retry(temp, path)?;
    if let Ok(handle) = fs::File::open(parent) {
        let _ = handle.sync_all();
    }
    Ok(())
}

fn persist_temp_with_retry(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModQuarantineError> {
    for attempt in 1..=ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(_) => return Ok(()),
            Err(err) => {
                let retryable = matches!(
                    err.error.kind(),
                    std::io::ErrorKind::PermissionDenied
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                );
                if retryable && attempt < ATOMIC_PERSIST_MAX_ATTEMPTS {
                    temp = err.file;
                    continue;
                }
                return Err(ModQuarantineError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModQuarantineError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn write_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_optional_json_string(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => write_json_string(out, text),
        None => out.push_str("null"),
    }
}

fn write_string_set_json(out: &mut String, values: &BTreeSet<String>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, value) in values.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, value);
        if idx + 1 < values.len() {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_entry_json(entry: &ModQuarantineEntry, out: &mut String, indent: usize) {
    let field_indent = indent + 2;
    out.push_str("{\n");

    write_indent(out, field_indent);
    let _ = writeln!(out, "\"schema_version\": {},", entry.schema_version);

    write_indent(out, field_indent);
    out.push_str("\"entry_id\": ");
    write_json_string(out, &entry.entry_id);
    out.push_str(",\n");

    write_indent(out, field_indent);
    out.push_str("\"slot_name\": ");
    write_json_string(out, &entry.slot_name);
    out.push_str(",\n");

    write_indent(out, field_indent);
    out.push_str("\"status\": ");
    write_json_string(out, entry.status.as_str());
    out.push_str(",\n");

    write_indent(out, field_indent);
    out.push_str("\"decision\": ");
    write_json_string(out, entry.decision.as_str());
    out.push_str(",\n");

    write_indent(out, field_indent);
    let _ = writeln!(out, "\"read_only_allowed\": {},", entry.read_only_allowed);

    write_indent(out, field_indent);
    out.push_str("\"original_slot_rel_path\": ");
    write_json_string(out, &entry.original_slot_rel_path);
    out.push_str(",\n");

    write_indent(out, field_indent);
    out.push_str("\"quarantined_payload_rel_path\": ");
    write_json_string(out, &entry.quarantined_payload_rel_path);
    out.push_str(",\n");

    write_indent(out, field_indent);
    let _ = writeln!(out, "\"original_byte_len\": {},", entry.original_byte_len);

    write_indent(out, field_indent);
    out.push_str("\"content_digest_hex\": ");
    write_json_string(out, &entry.content_digest_hex);
    out.push_str(",\n");

    write_indent(out, field_indent);
    out.push_str("\"saved_stack_digest_hex\": ");
    write_optional_json_string(out, entry.saved_stack_digest_hex.as_deref());
    out.push_str(",\n");

    write_indent(out, field_indent);
    out.push_str("\"reason_codes\": ");
    write_string_set_json(out, &entry.reason_codes, field_indent);
    out.push_str(",\n");

    write_indent(out, field_indent);
    out.push_str("\"missing_mods\": ");
    write_string_set_json(out, &entry.missing_mods, field_indent);
    out.push_str(",\n");

    write_indent(out, field_indent);
    out.push_str("\"downgraded_mods\": ");
    write_string_set_json(out, &entry.downgraded_mods, field_indent);
    out.push_str(",\n");

    write_indent(out, field_indent);
    out.push_str("\"hash_drifted_mods\": ");
    write_string_set_json(out, &entry.hash_drifted_mods, field_indent);
    out.push_str(",\n");

    write_indent(out, field_indent);
    out.push_str("\"affected_mods\": ");
    write_string_set_json(out, &entry.affected_mods, field_indent);
    out.push_str(",\n");

    write_indent(out, field_indent);
    let _ = writeln!(out, "\"vfs_hash_drifted\": {},", entry.vfs_hash_drifted);

    write_indent(out, field_indent);
    let _ = writeln!(out, "\"logical_sequence\": {},", entry.logical_sequence);

    write_indent(out, field_indent);
    match entry.restored_at_sequence {
        Some(seq) => {
            let _ = writeln!(out, "\"restored_at_sequence\": {seq},");
        }
        None => out.push_str("\"restored_at_sequence\": null,\n"),
    }

    write_indent(out, field_indent);
    out.push_str("\"summary\": ");
    write_json_string(out, &entry.summary);
    out.push_str(",\n");

    write_indent(out, field_indent);
    out.push_str("\"entry_digest_hex\": ");
    write_json_string(out, &entry.entry_digest_hex);
    out.push('\n');

    write_indent(out, indent);
    out.push('}');
}

fn write_catalog_json(catalog: &ModQuarantineCatalog, out: &mut String) {
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", catalog.schema_version);
    let _ = writeln!(out, "  \"total_entries\": {},", catalog.total_entries);
    let _ = writeln!(
        out,
        "  \"active_quarantined_count\": {},",
        catalog.active_quarantined_count
    );
    let _ = writeln!(out, "  \"restored_count\": {},", catalog.restored_count);
    let _ = writeln!(
        out,
        "  \"read_only_openable_count\": {},",
        catalog.read_only_openable_count
    );
    let _ = writeln!(
        out,
        "  \"hard_blocked_count\": {},",
        catalog.hard_blocked_count
    );
    out.push_str("  \"catalog_digest_hex\": ");
    write_json_string(out, &catalog.catalog_digest_hex);
    out.push_str(",\n");

    out.push_str("  \"entries\": ");
    if catalog.entries.is_empty() {
        out.push_str("{}\n");
    } else {
        out.push_str("{\n");
        let total = catalog.entries.len();
        for (idx, (entry_id, entry)) in catalog.entries.iter().enumerate() {
            write_indent(out, 4);
            write_json_string(out, entry_id);
            out.push_str(": ");
            write_entry_json(entry, out, 4);
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  }\n");
    }
    out.push('}');
}

fn write_journal_json(journal: &ModQuarantineRecoveryJournal, out: &mut String) {
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", journal.schema_version);
    out.push_str("  \"operation\": ");
    write_json_string(out, journal.operation.as_str());
    out.push_str(",\n");
    out.push_str("  \"state\": ");
    write_json_string(out, journal.state.as_str());
    out.push_str(",\n");
    out.push_str("  \"entry_id\": ");
    write_json_string(out, &journal.entry_id);
    out.push_str(",\n");
    out.push_str("  \"slot_name\": ");
    write_json_string(out, &journal.slot_name);
    out.push_str(",\n");
    out.push_str("  \"source_path\": ");
    write_json_string(out, &journal.source_path);
    out.push_str(",\n");
    out.push_str("  \"destination_path\": ");
    write_json_string(out, &journal.destination_path);
    out.push_str(",\n");
    out.push_str("  \"content_digest_hex\": ");
    write_json_string(out, &journal.content_digest_hex);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"byte_len\": {},", journal.byte_len);
    let _ = writeln!(out, "  \"logical_sequence\": {},", journal.logical_sequence);
    let _ = writeln!(
        out,
        "  \"remove_source_on_commit\": {},",
        journal.remove_source_on_commit
    );
    let _ = writeln!(out, "  \"overwrite_target\": {},", journal.overwrite_target);
    out.push_str("  \"backup_hex\": ");
    write_json_string(out, &journal.backup_hex);
    out.push_str(",\n");
    out.push_str("  \"previous_target_backup_hex\": ");
    write_optional_json_string(out, journal.previous_target_backup_hex.as_deref());
    out.push_str(",\n");
    out.push_str("  \"previous_target_digest_hex\": ");
    write_optional_json_string(out, journal.previous_target_digest_hex.as_deref());
    out.push_str(",\n");
    out.push_str("  \"failure_reason\": ");
    write_optional_json_string(out, journal.failure_reason.as_deref());
    out.push_str(",\n");
    out.push_str("  \"journal_digest_hex\": ");
    write_json_string(out, &journal.journal_digest_hex);
    out.push('\n');
    out.push('}');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mod_fingerprint::{ModFingerprintEntry, ModStackFingerprint};
    use crate::mod_save_policy::{
        ModSavePolicyConfig, POLICY_DIAG_PROTECTED_MOD_MISSING, POLICY_DIAG_STRICT_BLOCKED,
        evaluate_slot_mod_policy,
    };
    use tempfile::TempDir;

    fn sample_hash(seed: u8) -> [u8; 32] {
        *blake3::hash(&[seed, seed.wrapping_mul(31), 0x5A]).as_bytes()
    }

    fn sample_mod(id: &str, version: &str, seed: u8) -> ModFingerprintEntry {
        ModFingerprintEntry::new(id, version, sample_hash(seed)).expect("valid mod entry")
    }

    fn write_raw_slot(dir: &Path, slot_name: &str, payload: &[u8]) -> PathBuf {
        let path = dir.join(format!("{slot_name}.{SAVE_FILE_EXTENSION}"));
        fs::write(&path, payload).expect("write raw slot");
        path
    }

    fn make_blocked_evaluation(slot_name: &str, missing_mod_id: &str) -> SlotModPolicyEvaluation {
        let runtime =
            ModStackFingerprint::new(vec![sample_mod("core.base", "1.0.0", 1)], sample_hash(10))
                .expect("runtime stack");
        let saved = ModStackFingerprint::new(
            vec![
                sample_mod("core.base", "1.0.0", 1),
                sample_mod(missing_mod_id, "1.0.0", 2),
            ],
            sample_hash(11),
        )
        .expect("saved stack");
        let mut cfg = ModSavePolicyConfig::soft_degrade_missing();
        cfg.protected_mod_ids.insert(missing_mod_id.to_owned());
        evaluate_slot_mod_policy(slot_name, Some(&saved), Some(&runtime), &cfg)
            .expect("policy eval")
    }

    #[test]
    fn unit_quarantine_and_restore_roundtrip() {
        let tmp = TempDir::new().expect("tempdir");
        let store = ModQuarantineStore::for_save_root(tmp.path());
        let payload = b"UBND_TEST_SAVE_PAYLOAD_ALPHA";
        let slot_path = write_raw_slot(tmp.path(), "slot_alpha", payload);

        let eval = make_blocked_evaluation("slot_alpha", "dlc.story");
        assert_eq!(eval.decision, ModSaveOpenDecision::BlockAndQuarantine);

        let tx = store
            .quarantine_slot_from_evaluation(&eval, 10, true)
            .expect("quarantine ok");
        assert!(!slot_path.exists());
        assert!(tx.destination_path.exists());
        assert_eq!(tx.entry.status, ModQuarantineEntryStatus::Quarantined);
        assert!(
            tx.entry
                .reason_codes
                .contains(POLICY_DIAG_PROTECTED_MOD_MISSING)
        );
        assert!(tx.entry.affected_mods.contains("dlc.story"));

        let restore = store
            .restore_entry(&tx.entry.entry_id, 20, false)
            .expect("restore ok");
        assert_eq!(restore.entry.status, ModQuarantineEntryStatus::Restored);
        assert_eq!(restore.entry.restored_at_sequence, Some(20));
        assert!(!tx.destination_path.exists());
        assert_eq!(fs::read(&slot_path).expect("read restored"), payload);
    }

    #[test]
    fn unit_entry_id_and_hex_roundtrip_determinism() {
        let mut codes = BTreeSet::new();
        codes.insert(String::from(POLICY_DIAG_STRICT_BLOCKED));
        let digest = encode_hex(&sample_hash(9));
        let id1 = derive_quarantine_entry_id("slot_1", &digest, Some(&digest), &codes);
        let id2 = derive_quarantine_entry_id("slot_1", &digest, Some(&digest), &codes);
        assert_eq!(id1, id2);
        assert!(id1.starts_with("slot_1__"));

        let raw = vec![0x00, 0x0f, 0x7a, 0xff];
        let encoded = encode_hex(&raw);
        let decoded = decode_hex("test", &encoded).expect("decode hex");
        assert_eq!(decoded, raw);
    }

    #[test]
    fn unit_rejects_non_quarantine_evaluation() {
        let tmp = TempDir::new().expect("tempdir");
        let store = ModQuarantineStore::for_save_root(tmp.path());
        let _ = write_raw_slot(tmp.path(), "slot_ok", b"payload");
        let eval = evaluate_slot_mod_policy("slot_ok", None, None, &ModSavePolicyConfig::strict())
            .expect("eval");
        let err = store
            .quarantine_slot_from_evaluation(&eval, 1, true)
            .expect_err("must reject");
        assert_eq!(err.error_code(), "MOD_QUARANTINE_NOT_REQUIRED");
    }

    #[test]
    fn unit_filter_and_prune_expired_entries() {
        let tmp = TempDir::new().expect("tempdir");
        let store = ModQuarantineStore::for_save_root(tmp.path());
        write_raw_slot(tmp.path(), "slot_old", b"old_payload");
        write_raw_slot(tmp.path(), "slot_new", b"new_payload");

        let eval_old = make_blocked_evaluation("slot_old", "mod.old");
        let eval_new = make_blocked_evaluation("slot_new", "mod.new");

        let tx_old = store
            .quarantine_slot_from_evaluation(&eval_old, 5, true)
            .expect("quarantine old");
        let tx_new = store
            .quarantine_slot_from_evaluation(&eval_new, 15, true)
            .expect("quarantine new");

        let filtered = store
            .list_entries(&ModQuarantineFilter::default().with_mod_id("mod.new"))
            .expect("filter");
        assert_eq!(filtered.total_entries, 1);
        assert!(filtered.entries.contains_key(&tx_new.entry.entry_id));

        let pruned = store
            .prune_expired(&ModQuarantinePrunePolicy {
                prune_before_sequence: Some(10),
                include_restored: false,
                max_retained_entries: None,
            })
            .expect("prune");
        assert!(pruned.pruned_entry_ids.contains(&tx_old.entry.entry_id));
        assert_eq!(pruned.retained_entry_count, 1);
        assert_eq!(pruned.removed_payload_files, 1);
        assert!(!tx_old.destination_path.exists());
        assert!(tx_new.destination_path.exists());
    }
}

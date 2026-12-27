//! 叙事与本地化热重载事务检查点原子存储引擎（Spec #297）。
//!
//! 本模块提供确定性、可审计、抗崩溃的叙事对话/任务状态与本地化热重载安全点持久化能力：
//! - 严格检查点模式（[`NarrativeCheckpointRecord`]、[`NarrativeAnchorState`]、[`OrphanAnchorAuditEntry`]），
//!   强制 `#[serde(deny_unknown_fields)]`、显式 `schema_version`、稳定 ID 校验（拒绝空串与路径穿越）、
//!   BCP-47 语言标签与本地化包 BLAKE3 摘要校验、文档内建域隔离 BLAKE3 完整性校验（`content_blake3_hex`）；
//! - 有界环形检查点与原子崩溃恢复（[`NarrativeCheckpointStore`]），支持单调世代保存、按 `max_checkpoints`
//!   确定性裁剪最旧世代、查询最新/指定世代、按世代号回滚至安全点；
//! - 采用临时文件写入 + `sync_all` + `.bak` 备份 + 原子替换 + 回读校验机制，提供确定性故障注入点
//!   （[`NarrativeCheckpointFaultInjection`]）与幂等启动恢复（[`NarrativeCheckpointStore::recover`]），
//!   保证任意故障下原检查点与索引 100% 完整无损；
//! - 规范 LF RON / JSON 往返解析与 `*_into(&mut String)` 复用缓冲导出接口，保证跨输入顺序与复用脏缓冲逐字节一致。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, encode_hex};
use crate::error::PersistError;
use crate::i18n_ron_bundle::validate_bcp47_locale;
use crate::mod_fingerprint::DIGEST_HEX_LEN;

/// 叙事检查点文档当前支持的模式版本号。
pub const NARRATIVE_CHECKPOINT_SCHEMA_VERSION: u32 = 1;

/// 叙事检查点索引文档当前支持的模式版本号。
pub const NARRATIVE_CHECKPOINT_INDEX_SCHEMA_VERSION: u32 = 1;

/// 检查点存储子目录名。
pub const NARRATIVE_CHECKPOINT_DIR_NAME: &str = "checkpoints";

/// 检查点索引文件名。
pub const NARRATIVE_CHECKPOINT_INDEX_FILE_NAME: &str = "checkpoint_index.ron";

/// 检查点文件标准扩展名。
pub const NARRATIVE_CHECKPOINT_FILE_EXTENSION: &str = ".checkpoint.ron";

/// 原子替换备份文件后缀。
pub const NARRATIVE_CHECKPOINT_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const NARRATIVE_CHECKPOINT_TEMP_SUFFIX: &str = ".tmp";

/// 检查点文档内容完整性 BLAKE3 摘要域隔离前缀。
pub const NARRATIVE_CHECKPOINT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-checkpoint-record:v1\0";

/// 检查点索引文档内容完整性 BLAKE3 摘要域隔离前缀。
pub const NARRATIVE_CHECKPOINT_INDEX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:narrative-checkpoint-index:v1\0";

/// 稳定标识符允许的最大长度（字节）。
pub const NARRATIVE_ID_MAX_LEN: usize = 128;

/// 单个检查点允许的最大活动锚点数量。
pub const NARRATIVE_CHECKPOINT_MAX_ANCHORS: usize = 512;

/// 单个检查点允许的最大孤立节点诊断条目数量。
pub const NARRATIVE_CHECKPOINT_MAX_ORPHAN_AUDITS: usize = 512;

/// 默认有界检查点保留上限。
pub const NARRATIVE_CHECKPOINT_DEFAULT_MAX_CHECKPOINTS: usize = 16;

/// 允许配置的最大检查点保留上限。
pub const NARRATIVE_CHECKPOINT_MAX_LIMIT: usize = 256;

const MAX_REASON_LEN: usize = 256;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// 叙事与本地化热重载检查点存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeCheckpointError {
    /// 模式版本号不受支持。
    UnsupportedSchemaVersion {
        /// 实体类型（如 `narrative_checkpoint` 或 `narrative_checkpoint_index`）。
        kind: &'static str,
        /// 实际版本号。
        found: u32,
        /// 期望版本号。
        expected: u32,
    },
    /// 稳定标识符非法（空串、路径穿越、超长或包含非法字符）。
    InvalidIdentifier {
        /// 字段名称。
        field: &'static str,
        /// 原始非法标识符。
        value: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 语言标签不符合 BCP-47 规范。
    InvalidLocale {
        /// 原始非法语言标签。
        locale: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 逻辑世代号非法（必须 >= 1 或发生溢出）。
    InvalidGeneration {
        /// 非法世代号。
        generation: u64,
    },
    /// 新保存的逻辑世代号未严格递增。
    NonMonotonicGeneration {
        /// 当前最新世代号。
        current: u64,
        /// 提议保存的新世代号。
        proposed: u64,
    },
    /// 十六进制 BLAKE3 摘要格式非法。
    InvalidDigestHex {
        /// 字段名称。
        field: &'static str,
        /// 原始非法值。
        value: String,
    },
    /// 集合条目数超过允许上限。
    LimitExceeded {
        /// 字段名称。
        field: &'static str,
        /// 实际数量。
        count: usize,
        /// 允许的最大数量。
        max_allowed: usize,
    },
    /// 扩展字段或诊断文本非法。
    InvalidField {
        /// 字段名称。
        field: &'static str,
        /// 校验失败原因。
        reason: String,
    },
    /// 完整性校验或篡改检测失败。
    IntegrityMismatch {
        /// 校验上下文。
        context: String,
        /// 期望摘要或预期状态。
        expected: String,
        /// 实际摘要或实际状态。
        actual: String,
    },
    /// 指定世代检查点不存在。
    CheckpointNotFound {
        /// 目标世代号。
        generation: u64,
    },
    /// 有界检查点保留上限配置非法。
    InvalidMaxCheckpoints {
        /// 请求的保留上限。
        max_checkpoints: usize,
        /// 允许的最大上限。
        max_allowed: usize,
    },
    /// 输入字节流不是合法 UTF-8。
    InvalidUtf8 {
        /// 上下文或路径。
        context: String,
        /// 合法 UTF-8 前缀字节数。
        valid_up_to: usize,
        /// 错误详情。
        message: String,
    },
    /// 文档嵌套深度超过安全上限。
    NestingDepthExceeded {
        /// 实际深度。
        depth: usize,
        /// 允许最大深度。
        max_depth: usize,
    },
    /// RON 编码或解码失败。
    RonCodec {
        /// 上下文描述。
        context: String,
        /// 错误详情。
        message: String,
    },
    /// JSON 编码或解码失败。
    JsonCodec {
        /// 上下文描述。
        context: String,
        /// 错误详情。
        message: String,
    },
    /// 事务执行期间注入或遇到故障，已自动回滚至原状态。
    RolledBack {
        /// 操作名称。
        operation: &'static str,
        /// 涉及文件路径。
        path: String,
        /// 回滚原因。
        reason: String,
    },
    /// 故障注入模拟了进程半写崩溃，残留损坏目标与 `.bak` 备份等待 `recover()` 恢复。
    CrashSimulated {
        /// 操作名称。
        operation: &'static str,
        /// 涉及文件路径。
        path: String,
        /// 模拟崩溃原因。
        reason: String,
    },
    /// 崩溃恢复失败（例如主文件与 `.bak` 备份同时损坏）。
    RecoveryFailed {
        /// 涉及文件路径。
        path: String,
        /// 恢复失败原因。
        reason: String,
    },
    /// 文件系统 I/O 错误。
    Io {
        /// 操作名称。
        operation: &'static str,
        /// 涉及路径。
        path: String,
        /// 错误详情。
        message: String,
    },
}

impl NarrativeCheckpointError {
    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for NarrativeCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion {
                kind,
                found,
                expected,
            } => write!(
                f,
                "unsupported {kind} schema_version {found} (expected {expected})"
            ),
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => write!(f, "invalid identifier in {field} ({value:?}): {reason}"),
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid BCP-47 locale {locale:?}: {reason}")
            }
            Self::InvalidGeneration { generation } => {
                write!(f, "invalid checkpoint generation {generation}")
            }
            Self::NonMonotonicGeneration { current, proposed } => write!(
                f,
                "non-monotonic checkpoint generation: current={current}, proposed={proposed}"
            ),
            Self::InvalidDigestHex { field, value } => {
                write!(
                    f,
                    "invalid 64-char lowercase BLAKE3 hex in {field}: {value:?}"
                )
            }
            Self::LimitExceeded {
                field,
                count,
                max_allowed,
            } => write!(
                f,
                "{field} count {count} exceeds maximum allowed {max_allowed}"
            ),
            Self::InvalidField { field, reason } => {
                write!(f, "invalid field {field}: {reason}")
            }
            Self::IntegrityMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "integrity mismatch in {context}: expected={expected}, actual={actual}"
            ),
            Self::CheckpointNotFound { generation } => {
                write!(f, "narrative checkpoint generation {generation} not found")
            }
            Self::InvalidMaxCheckpoints {
                max_checkpoints,
                max_allowed,
            } => write!(
                f,
                "invalid max_checkpoints {max_checkpoints} (allowed range: 1..={max_allowed})"
            ),
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => write!(
                f,
                "invalid UTF-8 in {context} at byte {valid_up_to}: {message}"
            ),
            Self::NestingDepthExceeded { depth, max_depth } => write!(
                f,
                "document nesting depth {depth} exceeds maximum allowed {max_depth}"
            ),
            Self::RonCodec { context, message } => {
                write!(f, "RON codec error in {context}: {message}")
            }
            Self::JsonCodec { context, message } => {
                write!(f, "JSON codec error in {context}: {message}")
            }
            Self::RolledBack {
                operation,
                path,
                reason,
            } => write!(f, "operation {operation} on {path} rolled back: {reason}"),
            Self::CrashSimulated {
                operation,
                path,
                reason,
            } => write!(
                f,
                "operation {operation} on {path} simulated crash: {reason}"
            ),
            Self::RecoveryFailed { path, reason } => {
                write!(f, "recovery failed for {path}: {reason}")
            }
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during {operation} on {path}: {message}"),
        }
    }
}

impl std::error::Error for NarrativeCheckpointError {}

/// 校验叙事稳定字符串标识符（拒绝空串、路径穿越、控制字符、首尾空白及非法字符）。
///
/// # Errors
///
/// 当标识符为空、超长、包含路径穿越/分隔符或非法字符时返回 [`NarrativeCheckpointError::InvalidIdentifier`]。
pub fn validate_narrative_id(
    field: &'static str,
    id: &str,
) -> Result<(), NarrativeCheckpointError> {
    if id.is_empty() {
        return Err(NarrativeCheckpointError::InvalidIdentifier {
            field,
            value: id.to_owned(),
            reason: String::from("identifier must not be empty"),
        });
    }
    if id.len() > NARRATIVE_ID_MAX_LEN {
        return Err(NarrativeCheckpointError::InvalidIdentifier {
            field,
            value: id.to_owned(),
            reason: format!("identifier exceeds maximum length of {NARRATIVE_ID_MAX_LEN} bytes"),
        });
    }
    if id.trim() != id {
        return Err(NarrativeCheckpointError::InvalidIdentifier {
            field,
            value: id.to_owned(),
            reason: String::from("identifier must not have leading or trailing whitespace"),
        });
    }
    if id.contains("..") || id.contains('/') || id.contains('\\') || id.contains('\0') {
        return Err(NarrativeCheckpointError::InvalidIdentifier {
            field,
            value: id.to_owned(),
            reason: String::from(
                "identifier must not contain path traversal or separator characters",
            ),
        });
    }
    if id.chars().any(char::is_control) {
        return Err(NarrativeCheckpointError::InvalidIdentifier {
            field,
            value: id.to_owned(),
            reason: String::from("identifier must not contain control characters"),
        });
    }
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(NarrativeCheckpointError::InvalidIdentifier {
            field,
            value: id.to_owned(),
            reason: String::from("identifier must start with an ASCII alphanumeric character"),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(NarrativeCheckpointError::InvalidIdentifier {
            field,
            value: id.to_owned(),
            reason: String::from(
                "allowed characters are ASCII alphanumeric and '.', '_', '-', ':'",
            ),
        });
    }
    Ok(())
}

/// 热重载后发现孤立叙事节点时的重锚定策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum OrphanAnchorPolicy {
    /// 回退至所属叙事图入口节点。
    FallbackToEntry,
    /// 回退至最近一次记录的安全锚点。
    FallbackToLastSafe,
    /// 严格拒绝热重载并中止事务。
    FailHard,
    /// 挂起等待下一次兼容资源热重载。
    DeferUntilReload,
}

impl OrphanAnchorPolicy {
    /// 返回规范化 JSON 字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FallbackToEntry => "fallback_to_entry",
            Self::FallbackToLastSafe => "fallback_to_last_safe",
            Self::FailHard => "fail_hard",
            Self::DeferUntilReload => "defer_until_reload",
        }
    }

    fn from_json_str(value: &str, context: &str) -> Result<Self, NarrativeCheckpointError> {
        match value {
            "fallback_to_entry" => Ok(Self::FallbackToEntry),
            "fallback_to_last_safe" => Ok(Self::FallbackToLastSafe),
            "fail_hard" => Ok(Self::FailHard),
            "defer_until_reload" => Ok(Self::DeferUntilReload),
            other => Err(NarrativeCheckpointError::JsonCodec {
                context: context.to_owned(),
                message: format!("unknown orphan_reanchor_policy {other:?}"),
            }),
        }
    }
}

/// 单个活动对话或任务的节点锚点状态。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeAnchorState {
    /// 所属叙事图稳定标识符。
    pub graph_id: String,
    /// 当前停驻节点稳定标识符。
    pub node_id: String,
    /// 当前节点累计访问次数。
    pub visit_count: u64,
}

impl NarrativeAnchorState {
    /// 构造并校验 [`NarrativeAnchorState`]。
    ///
    /// # Errors
    ///
    /// 当 `graph_id` 或 `node_id` 非法时返回 [`NarrativeCheckpointError`]。
    pub fn new(
        graph_id: impl Into<String>,
        node_id: impl Into<String>,
        visit_count: u64,
    ) -> Result<Self, NarrativeCheckpointError> {
        let state = Self {
            graph_id: graph_id.into(),
            node_id: node_id.into(),
            visit_count,
        };
        state.validate()?;
        Ok(state)
    }

    /// 校验锚点字段合法性。
    ///
    /// # Errors
    ///
    /// 当 `graph_id` 或 `node_id` 不符合稳定 ID 规范时返回 [`NarrativeCheckpointError`]。
    pub fn validate(&self) -> Result<(), NarrativeCheckpointError> {
        validate_narrative_id("anchor.graph_id", &self.graph_id)?;
        validate_narrative_id("anchor.node_id", &self.node_id)?;
        Ok(())
    }
}

/// 热重载期间孤立节点重锚定的确定性审计记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrphanAnchorAuditEntry {
    /// 受影响的活动对话/任务锚点键。
    pub anchor_key: String,
    /// 孤立前所属叙事图 ID。
    pub previous_graph_id: String,
    /// 孤立前的节点 ID。
    pub previous_node_id: String,
    /// 重锚定后的目标节点 ID（若挂起或拒绝则为 `None`）。
    pub resolved_node_id: Option<String>,
    /// 本次生效的重锚定策略。
    pub policy_applied: OrphanAnchorPolicy,
    /// 诊断原因说明。
    pub reason: String,
}

impl OrphanAnchorAuditEntry {
    /// 构造并校验 [`OrphanAnchorAuditEntry`]。
    ///
    /// # Errors
    ///
    /// 当任意稳定 ID 或 `reason` 校验失败时返回 [`NarrativeCheckpointError`]。
    pub fn new(
        anchor_key: impl Into<String>,
        previous_graph_id: impl Into<String>,
        previous_node_id: impl Into<String>,
        resolved_node_id: Option<String>,
        policy_applied: OrphanAnchorPolicy,
        reason: impl Into<String>,
    ) -> Result<Self, NarrativeCheckpointError> {
        let entry = Self {
            anchor_key: anchor_key.into(),
            previous_graph_id: previous_graph_id.into(),
            previous_node_id: previous_node_id.into(),
            resolved_node_id,
            policy_applied,
            reason: reason.into(),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验诊断记录字段合法性。
    ///
    /// # Errors
    ///
    /// 当标识符或诊断文本非法时返回 [`NarrativeCheckpointError`]。
    pub fn validate(&self) -> Result<(), NarrativeCheckpointError> {
        validate_narrative_id("orphan_audit.anchor_key", &self.anchor_key)?;
        validate_narrative_id("orphan_audit.previous_graph_id", &self.previous_graph_id)?;
        validate_narrative_id("orphan_audit.previous_node_id", &self.previous_node_id)?;
        if let Some(resolved) = &self.resolved_node_id {
            validate_narrative_id("orphan_audit.resolved_node_id", resolved)?;
        }
        validate_reason_text("orphan_audit.reason", &self.reason)?;
        Ok(())
    }
}

#[derive(Serialize)]
struct NarrativeCheckpointContentPayload<'a> {
    schema_version: u32,
    generation: u64,
    sim_tick: u64,
    active_anchors: &'a BTreeMap<String, NarrativeAnchorState>,
    active_locale: &'a str,
    locale_bundle_blake3_hex: &'a str,
    orphan_reanchor_policy: OrphanAnchorPolicy,
    orphan_audit_entries: &'a [OrphanAnchorAuditEntry],
    tags: &'a BTreeSet<String>,
    metadata: &'a BTreeMap<String, String>,
}

/// 叙事与本地化热重载安全点严格版本记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointRecord {
    /// 检查点模式版本号。
    pub schema_version: u32,
    /// 单调递增的逻辑世代号（从 1 开始）。
    pub generation: u64,
    /// 对应的确定性仿真 Tick。
    pub sim_tick: u64,
    /// 活动对话/任务稳定字符串 ID 到节点锚点状态的规范有序映射。
    pub active_anchors: BTreeMap<String, NarrativeAnchorState>,
    /// 生效的规范化 BCP-47 语言标签。
    pub active_locale: String,
    /// 生效本地化包的 64 字符小写十六进制 BLAKE3 摘要。
    pub locale_bundle_blake3_hex: String,
    /// 孤立节点重锚定策略。
    pub orphan_reanchor_policy: OrphanAnchorPolicy,
    /// 孤立节点重锚定诊断审计记录（按规范字典序排列）。
    pub orphan_audit_entries: Vec<OrphanAnchorAuditEntry>,
    /// 规范排序的标签集合。
    pub tags: BTreeSet<String>,
    /// 规范排序的扩展键值元数据。
    pub metadata: BTreeMap<String, String>,
    /// 文档内建域隔离 BLAKE3 内容完整性校验摘要（64 字符小写十六进制）。
    pub content_blake3_hex: String,
}

impl NarrativeCheckpointRecord {
    /// 创建新的 [`NarrativeCheckpointRecord`] 并自动规范化与计算 `content_blake3_hex`。
    ///
    /// # Errors
    ///
    /// 当任意字段非法或校验失败时返回 [`NarrativeCheckpointError`]。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        generation: u64,
        sim_tick: u64,
        active_anchors: BTreeMap<String, NarrativeAnchorState>,
        active_locale: impl Into<String>,
        locale_bundle_blake3_hex: impl Into<String>,
        orphan_reanchor_policy: OrphanAnchorPolicy,
        orphan_audit_entries: Vec<OrphanAnchorAuditEntry>,
    ) -> Result<Self, NarrativeCheckpointError> {
        Self::with_metadata(
            generation,
            sim_tick,
            active_anchors,
            active_locale,
            locale_bundle_blake3_hex,
            orphan_reanchor_policy,
            orphan_audit_entries,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 创建包含标签与扩展元数据的 [`NarrativeCheckpointRecord`] 并自动计算完整性摘要。
    ///
    /// # Errors
    ///
    /// 当任意字段非法或校验失败时返回 [`NarrativeCheckpointError`]。
    #[allow(clippy::too_many_arguments)]
    pub fn with_metadata(
        generation: u64,
        sim_tick: u64,
        active_anchors: BTreeMap<String, NarrativeAnchorState>,
        active_locale: impl Into<String>,
        locale_bundle_blake3_hex: impl Into<String>,
        orphan_reanchor_policy: OrphanAnchorPolicy,
        mut orphan_audit_entries: Vec<OrphanAnchorAuditEntry>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, NarrativeCheckpointError> {
        let raw_locale = active_locale.into();
        let canonical_locale =
            validate_bcp47_locale(&raw_locale, "active_locale").map_err(|err| {
                NarrativeCheckpointError::InvalidLocale {
                    locale: raw_locale,
                    reason: err.to_string(),
                }
            })?;
        orphan_audit_entries.sort();
        let mut record = Self {
            schema_version: NARRATIVE_CHECKPOINT_SCHEMA_VERSION,
            generation,
            sim_tick,
            active_anchors,
            active_locale: canonical_locale,
            locale_bundle_blake3_hex: locale_bundle_blake3_hex.into(),
            orphan_reanchor_policy,
            orphan_audit_entries,
            tags,
            metadata,
            content_blake3_hex: String::new(),
        };
        record.validate_fields()?;
        record.content_blake3_hex = record.compute_content_blake3_hex()?;
        Ok(record)
    }

    /// 重新计算并更新 `content_blake3_hex` 字段。
    ///
    /// # Errors
    ///
    /// 当字段校验失败或规范编码失败时返回 [`NarrativeCheckpointError`]。
    pub fn recompute_content_blake3_hex(&mut self) -> Result<String, NarrativeCheckpointError> {
        self.orphan_audit_entries.sort();
        self.validate_fields()?;
        let digest = self.compute_content_blake3_hex()?;
        self.content_blake3_hex = digest.clone();
        Ok(digest)
    }

    /// 计算域隔离的 32 字节内容 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当字段校验失败或规范编码失败时返回 [`NarrativeCheckpointError`]。
    pub fn compute_content_digest(&self) -> Result<[u8; 32], NarrativeCheckpointError> {
        self.validate_fields()?;
        let payload = NarrativeCheckpointContentPayload {
            schema_version: self.schema_version,
            generation: self.generation,
            sim_tick: self.sim_tick,
            active_anchors: &self.active_anchors,
            active_locale: &self.active_locale,
            locale_bundle_blake3_hex: &self.locale_bundle_blake3_hex,
            orphan_reanchor_policy: self.orphan_reanchor_policy,
            orphan_audit_entries: &self.orphan_audit_entries,
            tags: &self.tags,
            metadata: &self.metadata,
        };
        let encoded =
            ron::ser::to_string_pretty(&payload, canonical_pretty_config()).map_err(|err| {
                NarrativeCheckpointError::RonCodec {
                    context: String::from("NarrativeCheckpointRecord::compute_content_digest"),
                    message: err.to_string(),
                }
            })?;
        Ok(compute_domain_digest(
            NARRATIVE_CHECKPOINT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
    }

    /// 计算域隔离的 64 字符小写十六进制 BLAKE3 内容摘要。
    ///
    /// # Errors
    ///
    /// 当字段校验失败或规范编码失败时返回 [`NarrativeCheckpointError`]。
    pub fn compute_content_blake3_hex(&self) -> Result<String, NarrativeCheckpointError> {
        let digest = self.compute_content_digest()?;
        Ok(encode_hex(&digest))
    }

    /// 校验全部字段与内建 `content_blake3_hex` 完整性摘要。
    ///
    /// # Errors
    ///
    /// 当模式版本不匹配、字段非法或内容摘要被篡改时返回 [`NarrativeCheckpointError`]。
    pub fn validate(&self) -> Result<(), NarrativeCheckpointError> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let expected = self.compute_content_blake3_hex()?;
        if self.content_blake3_hex != expected {
            return Err(NarrativeCheckpointError::IntegrityMismatch {
                context: format!("narrative_checkpoint gen={}", self.generation),
                expected,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), NarrativeCheckpointError> {
        if self.schema_version != NARRATIVE_CHECKPOINT_SCHEMA_VERSION {
            return Err(NarrativeCheckpointError::UnsupportedSchemaVersion {
                kind: "narrative_checkpoint",
                found: self.schema_version,
                expected: NARRATIVE_CHECKPOINT_SCHEMA_VERSION,
            });
        }
        if self.generation == 0 {
            return Err(NarrativeCheckpointError::InvalidGeneration {
                generation: self.generation,
            });
        }
        if self.active_anchors.len() > NARRATIVE_CHECKPOINT_MAX_ANCHORS {
            return Err(NarrativeCheckpointError::LimitExceeded {
                field: "active_anchors",
                count: self.active_anchors.len(),
                max_allowed: NARRATIVE_CHECKPOINT_MAX_ANCHORS,
            });
        }
        for (anchor_key, anchor_state) in &self.active_anchors {
            validate_narrative_id("active_anchors.key", anchor_key)?;
            anchor_state.validate()?;
        }
        let canonical_locale = validate_bcp47_locale(&self.active_locale, "active_locale")
            .map_err(|err| NarrativeCheckpointError::InvalidLocale {
                locale: self.active_locale.clone(),
                reason: err.to_string(),
            })?;
        if canonical_locale != self.active_locale {
            return Err(NarrativeCheckpointError::InvalidLocale {
                locale: self.active_locale.clone(),
                reason: format!("locale tag must be canonical BCP-47 ({canonical_locale:?})"),
            });
        }
        validate_digest_hex("locale_bundle_blake3_hex", &self.locale_bundle_blake3_hex)?;
        if self.orphan_audit_entries.len() > NARRATIVE_CHECKPOINT_MAX_ORPHAN_AUDITS {
            return Err(NarrativeCheckpointError::LimitExceeded {
                field: "orphan_audit_entries",
                count: self.orphan_audit_entries.len(),
                max_allowed: NARRATIVE_CHECKPOINT_MAX_ORPHAN_AUDITS,
            });
        }
        for entry in &self.orphan_audit_entries {
            entry.validate()?;
        }
        if !self.orphan_audit_entries.windows(2).all(|w| w[0] <= w[1]) {
            return Err(NarrativeCheckpointError::InvalidField {
                field: "orphan_audit_entries",
                reason: String::from("orphan_audit_entries must be sorted in canonical order"),
            });
        }
        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }
}

/// 检查点索引中记录的单个世代摘要条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointSummary {
    /// 逻辑世代号。
    pub generation: u64,
    /// 仿真 Tick。
    pub sim_tick: u64,
    /// 生效语言标签。
    pub active_locale: String,
    /// 生效本地化包摘要。
    pub locale_bundle_blake3_hex: String,
    /// 活动锚点数量。
    pub anchor_count: usize,
    /// 孤立节点诊断数量。
    pub orphan_audit_count: usize,
    /// 对应检查点记录的内容完整性摘要。
    pub content_blake3_hex: String,
}

impl NarrativeCheckpointSummary {
    fn from_record(record: &NarrativeCheckpointRecord) -> Self {
        Self {
            generation: record.generation,
            sim_tick: record.sim_tick,
            active_locale: record.active_locale.clone(),
            locale_bundle_blake3_hex: record.locale_bundle_blake3_hex.clone(),
            anchor_count: record.active_anchors.len(),
            orphan_audit_count: record.orphan_audit_entries.len(),
            content_blake3_hex: record.content_blake3_hex.clone(),
        }
    }

    fn validate(&self, expected_generation: u64) -> Result<(), NarrativeCheckpointError> {
        if self.generation == 0 || self.generation != expected_generation {
            return Err(NarrativeCheckpointError::IntegrityMismatch {
                context: format!("checkpoint_index summary gen={expected_generation}"),
                expected: expected_generation.to_string(),
                actual: self.generation.to_string(),
            });
        }
        let canonical = validate_bcp47_locale(&self.active_locale, "summary.active_locale")
            .map_err(|err| NarrativeCheckpointError::InvalidLocale {
                locale: self.active_locale.clone(),
                reason: err.to_string(),
            })?;
        if canonical != self.active_locale {
            return Err(NarrativeCheckpointError::InvalidLocale {
                locale: self.active_locale.clone(),
                reason: format!("locale tag must be canonical BCP-47 ({canonical:?})"),
            });
        }
        validate_digest_hex(
            "summary.locale_bundle_blake3_hex",
            &self.locale_bundle_blake3_hex,
        )?;
        validate_digest_hex("summary.content_blake3_hex", &self.content_blake3_hex)?;
        Ok(())
    }
}

#[derive(Serialize)]
struct NarrativeCheckpointIndexPayload<'a> {
    schema_version: u32,
    latest_generation: u64,
    retained: &'a BTreeMap<u64, NarrativeCheckpointSummary>,
}

/// 原子维护的环形检查点索引文档。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointIndex {
    /// 索引模式版本号。
    pub schema_version: u32,
    /// 当前最新已提交世代号。
    pub latest_generation: u64,
    /// 当前保留的所有世代摘要（按世代号升序）。
    pub retained: BTreeMap<u64, NarrativeCheckpointSummary>,
    /// 索引文档域隔离 BLAKE3 完整性校验摘要。
    pub index_blake3_hex: String,
}

impl NarrativeCheckpointIndex {
    fn new(
        latest_generation: u64,
        retained: BTreeMap<u64, NarrativeCheckpointSummary>,
    ) -> Result<Self, NarrativeCheckpointError> {
        let mut index = Self {
            schema_version: NARRATIVE_CHECKPOINT_INDEX_SCHEMA_VERSION,
            latest_generation,
            retained,
            index_blake3_hex: String::new(),
        };
        index.validate_fields()?;
        index.index_blake3_hex = index.compute_index_blake3_hex()?;
        Ok(index)
    }

    fn compute_index_blake3_hex(&self) -> Result<String, NarrativeCheckpointError> {
        let payload = NarrativeCheckpointIndexPayload {
            schema_version: self.schema_version,
            latest_generation: self.latest_generation,
            retained: &self.retained,
        };
        let encoded =
            ron::ser::to_string_pretty(&payload, canonical_pretty_config()).map_err(|err| {
                NarrativeCheckpointError::RonCodec {
                    context: String::from("NarrativeCheckpointIndex::compute_index_blake3_hex"),
                    message: err.to_string(),
                }
            })?;
        let digest =
            compute_domain_digest(NARRATIVE_CHECKPOINT_INDEX_DIGEST_DOMAIN, encoded.as_bytes());
        Ok(encode_hex(&digest))
    }

    /// 校验索引字段与完整性摘要。
    ///
    /// # Errors
    ///
    /// 当索引版本号、世代一致性或完整性摘要不匹配时返回 [`NarrativeCheckpointError`]。
    pub fn validate(&self) -> Result<(), NarrativeCheckpointError> {
        self.validate_fields()?;
        validate_digest_hex("index_blake3_hex", &self.index_blake3_hex)?;
        let expected = self.compute_index_blake3_hex()?;
        if self.index_blake3_hex != expected {
            return Err(NarrativeCheckpointError::IntegrityMismatch {
                context: String::from("narrative_checkpoint_index"),
                expected,
                actual: self.index_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), NarrativeCheckpointError> {
        if self.schema_version != NARRATIVE_CHECKPOINT_INDEX_SCHEMA_VERSION {
            return Err(NarrativeCheckpointError::UnsupportedSchemaVersion {
                kind: "narrative_checkpoint_index",
                found: self.schema_version,
                expected: NARRATIVE_CHECKPOINT_INDEX_SCHEMA_VERSION,
            });
        }
        if self.latest_generation == 0 {
            return Err(NarrativeCheckpointError::InvalidGeneration {
                generation: self.latest_generation,
            });
        }
        if !self.retained.contains_key(&self.latest_generation) {
            return Err(NarrativeCheckpointError::IntegrityMismatch {
                context: String::from("narrative_checkpoint_index.latest_generation"),
                expected: format!(
                    "retained contains latest_generation {}",
                    self.latest_generation
                ),
                actual: String::from("latest_generation missing from retained map"),
            });
        }
        for (&generation, summary) in &self.retained {
            if generation > self.latest_generation {
                return Err(NarrativeCheckpointError::IntegrityMismatch {
                    context: String::from("narrative_checkpoint_index.retained"),
                    expected: format!("generation <= {}", self.latest_generation),
                    actual: generation.to_string(),
                });
            }
            summary.validate(generation)?;
        }
        Ok(())
    }
}

/// 叙事检查点存储配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NarrativeCheckpointStoreConfig {
    /// 环形检查点最大保留世代数量（必须位于 `1..=NARRATIVE_CHECKPOINT_MAX_LIMIT`）。
    pub max_checkpoints: usize,
}

impl Default for NarrativeCheckpointStoreConfig {
    fn default() -> Self {
        Self {
            max_checkpoints: NARRATIVE_CHECKPOINT_DEFAULT_MAX_CHECKPOINTS,
        }
    }
}

/// 确定性故障注入点，用于验证原子回滚与崩溃恢复。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NarrativeCheckpointFaultInjection {
    /// 无故障注入。
    #[default]
    None,
    /// 在写入检查点文件原子替换前失败（保留原状态）。
    FailBeforeCheckpointReplace,
    /// 在写入检查点文件替换阶段触发回滚。
    FailDuringCheckpointReplaceRollback,
    /// 模拟检查点文件半写崩溃（残留损坏文件、`.bak` 与 `.tmp` 等待 `recover()`）。
    SimulateCheckpointHalfWriteCrash,
    /// 在更新索引文件原子替换前失败（自动回滚本次未提交检查点）。
    FailBeforeIndexReplace,
    /// 在更新索引文件替换阶段触发回滚（恢复原索引并清理未提交检查点）。
    FailDuringIndexReplaceRollback,
    /// 模拟索引文件半写崩溃（残留损坏索引、`.bak` 与 `.tmp` 等待 `recover()`）。
    SimulateIndexHalfWriteCrash,
}

/// 保存检查点成功后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointSaveReport {
    /// 保存前的最新世代号（首次保存时为 `None`）。
    pub previous_generation: Option<u64>,
    /// 本次保存成功的世代号。
    pub saved_generation: u64,
    /// 因超出 `max_checkpoints` 而确定性裁剪的最旧世代号列表（升序）。
    pub pruned_generations: Vec<u64>,
    /// 当前保留的检查点总数。
    pub retained_count: usize,
    /// 已保存记录的内容完整性摘要。
    pub content_blake3_hex: String,
}

/// 按世代号回滚检查点成功后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointRollbackReport {
    /// 回滚前的最新世代号。
    pub previous_generation: u64,
    /// 作为恢复源的历史安全点世代号。
    pub restored_from_generation: u64,
    /// 回滚后新生成的单调递增世代号。
    pub new_generation: u64,
    /// 本次回滚后生效的完整检查点记录。
    pub record: NarrativeCheckpointRecord,
    /// 因超出 `max_checkpoints` 裁剪的最旧世代号列表（升序）。
    pub pruned_generations: Vec<u64>,
}

/// 幂等崩溃恢复执行报告。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NarrativeCheckpointRecoveryReport {
    /// 清理的残留 `.tmp` 文件路径列表（升序）。
    pub removed_temp_files: Vec<String>,
    /// 从 `.bak` 成功恢复的检查点世代号列表（升序）。
    pub restored_checkpoints: Vec<u64>,
    /// 索引文件是否从 `.bak` 恢复。
    pub index_restored: bool,
    /// 清理的陈旧 `.bak` 备份文件路径列表（升序）。
    pub cleaned_backups: Vec<String>,
    /// 清理的半写损坏新建文件或未提交孤立检查点文件路径列表（升序）。
    pub removed_corrupted_or_orphaned_files: Vec<String>,
}

impl NarrativeCheckpointRecoveryReport {
    /// 若本次恢复未执行任何清理或修复动作（处于干净稳态），返回 `true`。
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.removed_temp_files.is_empty()
            && self.restored_checkpoints.is_empty()
            && !self.index_restored
            && self.cleaned_backups.is_empty()
            && self.removed_corrupted_or_orphaned_files.is_empty()
    }
}

/// 叙事与本地化热重载事务检查点原子存储器。
#[derive(Debug, Clone)]
pub struct NarrativeCheckpointStore {
    root: PathBuf,
    config: NarrativeCheckpointStoreConfig,
}

impl NarrativeCheckpointStore {
    /// 使用默认配置创建检查点存储器。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: NarrativeCheckpointStoreConfig::default(),
        }
    }

    /// 使用显式配置创建检查点存储器。
    ///
    /// # Errors
    ///
    /// 当 `max_checkpoints` 为 0 或超过 [`NARRATIVE_CHECKPOINT_MAX_LIMIT`] 时返回 [`NarrativeCheckpointError::InvalidMaxCheckpoints`]。
    pub fn with_config(
        root: impl Into<PathBuf>,
        config: NarrativeCheckpointStoreConfig,
    ) -> Result<Self, NarrativeCheckpointError> {
        if config.max_checkpoints == 0 || config.max_checkpoints > NARRATIVE_CHECKPOINT_MAX_LIMIT {
            return Err(NarrativeCheckpointError::InvalidMaxCheckpoints {
                max_checkpoints: config.max_checkpoints,
                max_allowed: NARRATIVE_CHECKPOINT_MAX_LIMIT,
            });
        }
        Ok(Self {
            root: root.into(),
            config,
        })
    }

    /// 返回存储根目录路径。
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 返回当前生效配置。
    #[must_use]
    pub const fn config(&self) -> NarrativeCheckpointStoreConfig {
        self.config
    }

    /// 返回检查点子目录路径。
    #[must_use]
    pub fn checkpoints_dir(&self) -> PathBuf {
        self.root.join(NARRATIVE_CHECKPOINT_DIR_NAME)
    }

    /// 返回索引文件路径。
    #[must_use]
    pub fn index_path(&self) -> PathBuf {
        self.root.join(NARRATIVE_CHECKPOINT_INDEX_FILE_NAME)
    }

    /// 返回指定世代检查点的规范文件路径。
    #[must_use]
    pub fn checkpoint_path(&self, generation: u64) -> PathBuf {
        self.checkpoints_dir().join(format!(
            "gen_{generation:020}{NARRATIVE_CHECKPOINT_FILE_EXTENSION}"
        ))
    }

    /// 原子保存新的叙事检查点并按 `max_checkpoints` 确定性裁剪最旧世代。
    ///
    /// # Errors
    ///
    /// 当记录非法、世代号非单调递增或原子写入/回读校验失败时返回 [`NarrativeCheckpointError`]。
    pub fn save_checkpoint(
        &self,
        record: &NarrativeCheckpointRecord,
    ) -> Result<NarrativeCheckpointSaveReport, NarrativeCheckpointError> {
        self.save_checkpoint_with_fault(record, NarrativeCheckpointFaultInjection::None)
    }

    /// 带确定性故障注入点地原子保存新的叙事检查点。
    ///
    /// # Errors
    ///
    /// 当记录非法、世代号非单调递增、触发自动回滚或模拟崩溃时返回 [`NarrativeCheckpointError`]。
    pub fn save_checkpoint_with_fault(
        &self,
        record: &NarrativeCheckpointRecord,
        fault: NarrativeCheckpointFaultInjection,
    ) -> Result<NarrativeCheckpointSaveReport, NarrativeCheckpointError> {
        record.validate()?;
        self.ensure_layout()?;

        let existing_index = self.load_index()?;
        let previous_generation = existing_index.as_ref().map(|idx| idx.latest_generation);
        if let Some(current) = previous_generation
            && record.generation <= current
        {
            return Err(NarrativeCheckpointError::NonMonotonicGeneration {
                current,
                proposed: record.generation,
            });
        }

        let checkpoint_path = self.checkpoint_path(record.generation);
        let encoded_record = to_canonical_narrative_checkpoint_ron(record)?;
        let checkpoint_fault = match fault {
            NarrativeCheckpointFaultInjection::FailBeforeCheckpointReplace => {
                AtomicReplaceFault::FailBeforeReplace
            }
            NarrativeCheckpointFaultInjection::FailDuringCheckpointReplaceRollback => {
                AtomicReplaceFault::FailDuringReplaceRollback
            }
            NarrativeCheckpointFaultInjection::SimulateCheckpointHalfWriteCrash => {
                AtomicReplaceFault::SimulateHalfWriteCrash
            }
            NarrativeCheckpointFaultInjection::None
            | NarrativeCheckpointFaultInjection::FailBeforeIndexReplace
            | NarrativeCheckpointFaultInjection::FailDuringIndexReplaceRollback
            | NarrativeCheckpointFaultInjection::SimulateIndexHalfWriteCrash => {
                AtomicReplaceFault::None
            }
        };

        let expected_digest = record.content_blake3_hex.clone();
        let expected_gen = record.generation;
        atomic_replace_with_backup(
            &checkpoint_path,
            encoded_record.as_bytes(),
            "save_checkpoint_record",
            checkpoint_fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_narrative_checkpoint_ron_bytes(written_bytes, &ctx)?;
                if parsed.generation != expected_gen || parsed.content_blake3_hex != expected_digest
                {
                    return Err(NarrativeCheckpointError::IntegrityMismatch {
                        context: format!("readback verify {}", path.display()),
                        expected: format!("gen={expected_gen} digest={expected_digest}"),
                        actual: format!(
                            "gen={} digest={}",
                            parsed.generation, parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        )?;

        let mut retained = existing_index.map(|idx| idx.retained).unwrap_or_default();
        retained.insert(
            record.generation,
            NarrativeCheckpointSummary::from_record(record),
        );

        let mut pruned_generations = Vec::new();
        while retained.len() > self.config.max_checkpoints {
            let Some(&oldest_gen) = retained.keys().next() else {
                break;
            };
            retained.remove(&oldest_gen);
            pruned_generations.push(oldest_gen);
        }

        let new_index = NarrativeCheckpointIndex::new(record.generation, retained)?;
        let encoded_index = to_canonical_index_ron(&new_index)?;
        let index_path = self.index_path();
        let index_fault = match fault {
            NarrativeCheckpointFaultInjection::FailBeforeIndexReplace => {
                AtomicReplaceFault::FailBeforeReplace
            }
            NarrativeCheckpointFaultInjection::FailDuringIndexReplaceRollback => {
                AtomicReplaceFault::FailDuringReplaceRollback
            }
            NarrativeCheckpointFaultInjection::SimulateIndexHalfWriteCrash => {
                AtomicReplaceFault::SimulateHalfWriteCrash
            }
            NarrativeCheckpointFaultInjection::None
            | NarrativeCheckpointFaultInjection::FailBeforeCheckpointReplace
            | NarrativeCheckpointFaultInjection::FailDuringCheckpointReplaceRollback
            | NarrativeCheckpointFaultInjection::SimulateCheckpointHalfWriteCrash => {
                AtomicReplaceFault::None
            }
        };

        let expected_index_digest = new_index.index_blake3_hex.clone();
        let index_result = atomic_replace_with_backup(
            &index_path,
            encoded_index.as_bytes(),
            "save_checkpoint_index",
            index_fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_index_ron_bytes(written_bytes, &ctx)?;
                if parsed.index_blake3_hex != expected_index_digest {
                    return Err(NarrativeCheckpointError::IntegrityMismatch {
                        context: format!("readback verify {}", path.display()),
                        expected: expected_index_digest.clone(),
                        actual: parsed.index_blake3_hex,
                    });
                }
                Ok(())
            },
        );

        if let Err(err) = index_result {
            // 若索引未提交成功且非模拟崩溃，清理本次尚未提交的新检查点文件以保持磁盘状态与旧索引 100% 一致
            if !matches!(err, NarrativeCheckpointError::CrashSimulated { .. })
                && checkpoint_path.exists()
            {
                let _ = fs::remove_file(&checkpoint_path);
            }
            return Err(err);
        }

        // 索引提交成功后，确定性删除被裁剪的最旧世代检查点文件
        for &old_gen in &pruned_generations {
            let old_path = self.checkpoint_path(old_gen);
            if old_path.exists() {
                fs::remove_file(&old_path).map_err(|err| {
                    NarrativeCheckpointError::io("prune_old_checkpoint", &old_path, &err)
                })?;
            }
        }

        Ok(NarrativeCheckpointSaveReport {
            previous_generation,
            saved_generation: record.generation,
            pruned_generations,
            retained_count: new_index.retained.len(),
            content_blake3_hex: record.content_blake3_hex.clone(),
        })
    }

    /// 加载并校验当前检查点索引文档（若尚无任何检查点则返回 `Ok(None)`）。
    ///
    /// # Errors
    ///
    /// 当索引文件损坏、篡改或 I/O 读取失败时返回 [`NarrativeCheckpointError`]。
    pub fn load_index(&self) -> Result<Option<NarrativeCheckpointIndex>, NarrativeCheckpointError> {
        let path = self.index_path();
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)
            .map_err(|err| NarrativeCheckpointError::io("read_checkpoint_index", &path, &err))?;
        let ctx = path.display().to_string();
        let index = parse_index_ron_bytes(&bytes, &ctx)?;
        Ok(Some(index))
    }

    /// 查询所有当前保留的检查点摘要（按世代号升序排列）。
    ///
    /// # Errors
    ///
    /// 当索引校验失败或 I/O 读取失败时返回 [`NarrativeCheckpointError`]。
    pub fn list_checkpoints(
        &self,
    ) -> Result<Vec<NarrativeCheckpointSummary>, NarrativeCheckpointError> {
        let Some(index) = self.load_index()? else {
            return Ok(Vec::new());
        };
        Ok(index.retained.into_values().collect())
    }

    /// 加载最新已提交检查点并与索引摘要交叉校验。
    ///
    /// # Errors
    ///
    /// 当索引或最新检查点损坏、缺失或摘要不一致时返回 [`NarrativeCheckpointError`]。
    pub fn load_latest(
        &self,
    ) -> Result<Option<NarrativeCheckpointRecord>, NarrativeCheckpointError> {
        let Some(index) = self.load_index()? else {
            return Ok(None);
        };
        let Some(summary) = index.retained.get(&index.latest_generation) else {
            return Err(NarrativeCheckpointError::CheckpointNotFound {
                generation: index.latest_generation,
            });
        };
        let Some(record) = self.load_generation(index.latest_generation)? else {
            return Err(NarrativeCheckpointError::CheckpointNotFound {
                generation: index.latest_generation,
            });
        };
        if record.content_blake3_hex != summary.content_blake3_hex {
            return Err(NarrativeCheckpointError::IntegrityMismatch {
                context: format!("latest checkpoint gen={}", index.latest_generation),
                expected: summary.content_blake3_hex.clone(),
                actual: record.content_blake3_hex,
            });
        }
        Ok(Some(record))
    }

    /// 加载指定世代检查点并执行语义与完整性校验。
    ///
    /// # Errors
    ///
    /// 当世代号为 0、文件篡改或与索引摘要不匹配时返回 [`NarrativeCheckpointError`]。
    pub fn load_generation(
        &self,
        generation: u64,
    ) -> Result<Option<NarrativeCheckpointRecord>, NarrativeCheckpointError> {
        if generation == 0 {
            return Err(NarrativeCheckpointError::InvalidGeneration { generation });
        }
        let Some(index) = self.load_index()? else {
            return Ok(None);
        };
        let Some(summary) = index.retained.get(&generation) else {
            return Ok(None);
        };
        let path = self.checkpoint_path(generation);
        if !path.exists() {
            return Err(NarrativeCheckpointError::CheckpointNotFound { generation });
        }
        let record = read_and_validate_checkpoint(&path, generation)?;
        if record.content_blake3_hex != summary.content_blake3_hex {
            return Err(NarrativeCheckpointError::IntegrityMismatch {
                context: format!("checkpoint gen={generation} vs index"),
                expected: summary.content_blake3_hex.clone(),
                actual: record.content_blake3_hex,
            });
        }
        Ok(Some(record))
    }

    /// 按世代号回滚至指定安全点（生成新的单调递增世代号以保留完整审计链）。
    ///
    /// # Errors
    ///
    /// 当索引为空、目标世代不存在、快照损坏或原子保存失败时返回 [`NarrativeCheckpointError`]。
    pub fn rollback_to_generation(
        &self,
        target_generation: u64,
    ) -> Result<NarrativeCheckpointRollbackReport, NarrativeCheckpointError> {
        self.rollback_to_generation_with_fault(
            target_generation,
            NarrativeCheckpointFaultInjection::None,
        )
    }

    /// 带确定性故障注入点地按世代号回滚至指定安全点。
    ///
    /// # Errors
    ///
    /// 当索引为空、目标世代不存在、触发回滚或模拟崩溃时返回 [`NarrativeCheckpointError`]。
    pub fn rollback_to_generation_with_fault(
        &self,
        target_generation: u64,
        fault: NarrativeCheckpointFaultInjection,
    ) -> Result<NarrativeCheckpointRollbackReport, NarrativeCheckpointError> {
        if target_generation == 0 {
            return Err(NarrativeCheckpointError::InvalidGeneration {
                generation: target_generation,
            });
        }
        let Some(index) = self.load_index()? else {
            return Err(NarrativeCheckpointError::CheckpointNotFound {
                generation: target_generation,
            });
        };
        let Some(target) = self.load_generation(target_generation)? else {
            return Err(NarrativeCheckpointError::CheckpointNotFound {
                generation: target_generation,
            });
        };
        let next_generation = index.latest_generation.checked_add(1).ok_or(
            NarrativeCheckpointError::InvalidGeneration {
                generation: index.latest_generation,
            },
        )?;
        let restored_record = NarrativeCheckpointRecord::with_metadata(
            next_generation,
            target.sim_tick,
            target.active_anchors,
            target.active_locale,
            target.locale_bundle_blake3_hex,
            target.orphan_reanchor_policy,
            target.orphan_audit_entries,
            target.tags,
            target.metadata,
        )?;
        let save_report = self.save_checkpoint_with_fault(&restored_record, fault)?;
        Ok(NarrativeCheckpointRollbackReport {
            previous_generation: index.latest_generation,
            restored_from_generation: target_generation,
            new_generation: save_report.saved_generation,
            record: restored_record,
            pruned_generations: save_report.pruned_generations,
        })
    }

    /// 幂等启动崩溃恢复：清理残留 `.tmp`，依据 `.bak` 无损恢复半写损坏的检查点与索引，并收敛未提交孤立文件。
    ///
    /// 连续重复调用 `recover()` 具有严格幂等性：第二次调用在无新故障时返回干净零动作报告。
    ///
    /// # Errors
    ///
    /// 当主文件与 `.bak` 备份同时损坏无法恢复或发生 I/O 错误时返回 [`NarrativeCheckpointError`]。
    pub fn recover(&self) -> Result<NarrativeCheckpointRecoveryReport, NarrativeCheckpointError> {
        let mut report = NarrativeCheckpointRecoveryReport::default();
        if !self.root.exists() {
            return Ok(report);
        }

        // 1. 清理根目录与 checkpoints/ 下的残留 .tmp 文件
        cleanup_temp_files_in_dir(&self.root, &mut report.removed_temp_files)?;
        let checkpoints_dir = self.checkpoints_dir();
        if checkpoints_dir.exists() {
            cleanup_temp_files_in_dir(&checkpoints_dir, &mut report.removed_temp_files)?;
        }
        report.removed_temp_files.sort();

        // 2. 扫描并恢复 checkpoints/ 下的检查点主文件与 .bak 备份
        if checkpoints_dir.exists() {
            let mut candidate_gens = BTreeSet::new();
            let entries = fs::read_dir(&checkpoints_dir).map_err(|err| {
                NarrativeCheckpointError::io("read_checkpoints_dir", &checkpoints_dir, &err)
            })?;
            let bak_ext = format!(
                "{NARRATIVE_CHECKPOINT_FILE_EXTENSION}{NARRATIVE_CHECKPOINT_BACKUP_SUFFIX}"
            );
            for entry in entries {
                let entry = entry.map_err(|err| {
                    NarrativeCheckpointError::io(
                        "read_checkpoints_dir_entry",
                        &checkpoints_dir,
                        &err,
                    )
                })?;
                let file_name = entry.file_name();
                let Some(name) = file_name.to_str() else {
                    continue;
                };
                if let Some(stem) = name
                    .strip_prefix("gen_")
                    .and_then(|s| s.strip_suffix(&bak_ext))
                    && let Ok(generation) = stem.parse::<u64>()
                    && generation >= 1
                {
                    candidate_gens.insert(generation);
                } else if let Some(stem) = name
                    .strip_prefix("gen_")
                    .and_then(|s| s.strip_suffix(NARRATIVE_CHECKPOINT_FILE_EXTENSION))
                    && let Ok(generation) = stem.parse::<u64>()
                    && generation >= 1
                {
                    candidate_gens.insert(generation);
                }
            }

            for generation in candidate_gens {
                let primary_path = self.checkpoint_path(generation);
                let bak_path = backup_path_for(&primary_path);
                let primary_exists = primary_path.exists();
                let bak_exists = bak_path.exists();

                let primary_valid = if primary_exists {
                    read_and_validate_checkpoint(&primary_path, generation).is_ok()
                } else {
                    false
                };

                if primary_valid {
                    if bak_exists {
                        fs::remove_file(&bak_path).map_err(|err| {
                            NarrativeCheckpointError::io("remove_stale_backup", &bak_path, &err)
                        })?;
                        report.cleaned_backups.push(bak_path.display().to_string());
                    }
                } else if bak_exists {
                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                        NarrativeCheckpointError::io("read_checkpoint_backup", &bak_path, &err)
                    })?;
                    let bak_ctx = bak_path.display().to_string();
                    let bak_record = parse_narrative_checkpoint_ron_bytes(&bak_bytes, &bak_ctx)
                        .map_err(|err| NarrativeCheckpointError::RecoveryFailed {
                            path: bak_ctx.clone(),
                            reason: format!("checkpoint backup is also corrupted: {err}"),
                        })?;
                    if bak_record.generation != generation {
                        return Err(NarrativeCheckpointError::RecoveryFailed {
                            path: bak_ctx,
                            reason: format!(
                                "backup generation {} does not match expected {generation}",
                                bak_record.generation
                            ),
                        });
                    }
                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                    fs::remove_file(&bak_path).map_err(|err| {
                        NarrativeCheckpointError::io("remove_restored_backup", &bak_path, &err)
                    })?;
                    report.restored_checkpoints.push(generation);
                } else if primary_exists {
                    fs::remove_file(&primary_path).map_err(|err| {
                        NarrativeCheckpointError::io(
                            "remove_corrupted_new_checkpoint",
                            &primary_path,
                            &err,
                        )
                    })?;
                    report
                        .removed_corrupted_or_orphaned_files
                        .push(primary_path.display().to_string());
                }
            }
        }

        // 3. 恢复 checkpoint_index.ron 与 checkpoint_index.ron.bak
        let index_path = self.index_path();
        let index_bak = backup_path_for(&index_path);
        let index_exists = index_path.exists();
        let index_bak_exists = index_bak.exists();

        let index_valid = if index_exists {
            fs::read(&index_path)
                .ok()
                .and_then(|bytes| {
                    parse_index_ron_bytes(&bytes, &index_path.display().to_string()).ok()
                })
                .is_some()
        } else {
            false
        };

        if index_valid {
            if index_bak_exists {
                fs::remove_file(&index_bak).map_err(|err| {
                    NarrativeCheckpointError::io("remove_stale_index_backup", &index_bak, &err)
                })?;
                report.cleaned_backups.push(index_bak.display().to_string());
            }
        } else if index_bak_exists {
            let bak_bytes = fs::read(&index_bak).map_err(|err| {
                NarrativeCheckpointError::io("read_index_backup", &index_bak, &err)
            })?;
            let bak_ctx = index_bak.display().to_string();
            parse_index_ron_bytes(&bak_bytes, &bak_ctx).map_err(|err| {
                NarrativeCheckpointError::RecoveryFailed {
                    path: bak_ctx,
                    reason: format!("checkpoint index backup is also corrupted: {err}"),
                }
            })?;
            atomic_write_new_file(&index_path, &bak_bytes)?;
            fs::remove_file(&index_bak).map_err(|err| {
                NarrativeCheckpointError::io("remove_restored_index_backup", &index_bak, &err)
            })?;
            report.index_restored = true;
        } else if index_exists {
            fs::remove_file(&index_path).map_err(|err| {
                NarrativeCheckpointError::io("remove_corrupted_new_index", &index_path, &err)
            })?;
            report
                .removed_corrupted_or_orphaned_files
                .push(index_path.display().to_string());
        }

        // 4. 清理未在已提交索引中登记的孤立检查点文件（如索引提交前崩溃遗留）
        if checkpoints_dir.exists() {
            let committed_gens: BTreeSet<u64> = self
                .load_index()?
                .map(|idx| idx.retained.keys().copied().collect())
                .unwrap_or_default();
            let mut orphan_paths = Vec::new();
            let entries = fs::read_dir(&checkpoints_dir).map_err(|err| {
                NarrativeCheckpointError::io("scan_orphaned_checkpoints", &checkpoints_dir, &err)
            })?;
            for entry in entries {
                let entry = entry.map_err(|err| {
                    NarrativeCheckpointError::io(
                        "scan_orphaned_checkpoint_entry",
                        &checkpoints_dir,
                        &err,
                    )
                })?;
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if let Some(stem) = name
                    .strip_prefix("gen_")
                    .and_then(|s| s.strip_suffix(NARRATIVE_CHECKPOINT_FILE_EXTENSION))
                    && let Ok(generation) = stem.parse::<u64>()
                    && !committed_gens.contains(&generation)
                {
                    orphan_paths.push(path);
                }
            }
            orphan_paths.sort();
            for path in orphan_paths {
                fs::remove_file(&path).map_err(|err| {
                    NarrativeCheckpointError::io("remove_orphaned_checkpoint", &path, &err)
                })?;
                report
                    .removed_corrupted_or_orphaned_files
                    .push(path.display().to_string());
            }
        }

        report.restored_checkpoints.sort();
        report.cleaned_backups.sort();
        report.removed_corrupted_or_orphaned_files.sort();
        Ok(report)
    }

    fn ensure_layout(&self) -> Result<(), NarrativeCheckpointError> {
        fs::create_dir_all(self.checkpoints_dir()).map_err(|err| {
            NarrativeCheckpointError::io("create_checkpoints_dir", &self.checkpoints_dir(), &err)
        })?;
        Ok(())
    }
}

/// 将 [`NarrativeCheckpointRecord`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当记录校验失败或 RON 编码失败时返回 [`NarrativeCheckpointError`]。
pub fn to_canonical_narrative_checkpoint_ron(
    record: &NarrativeCheckpointRecord,
) -> Result<String, NarrativeCheckpointError> {
    let mut out = String::new();
    to_canonical_narrative_checkpoint_ron_into(record, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`NarrativeCheckpointRecord`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当记录校验失败或 RON 编码失败时返回 [`NarrativeCheckpointError`]。
pub fn to_canonical_narrative_checkpoint_ron_into(
    record: &NarrativeCheckpointRecord,
    out: &mut String,
) -> Result<(), NarrativeCheckpointError> {
    record.validate()?;
    let encoded = ron::ser::to_string_pretty(record, canonical_pretty_config()).map_err(|err| {
        NarrativeCheckpointError::RonCodec {
            context: String::from("NarrativeCheckpointRecord::to_canonical_ron"),
            message: err.to_string(),
        }
    })?;
    out.clear();
    out.push_str(&encoded);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

/// 严格解析 RON 文本格式的 [`NarrativeCheckpointRecord`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当 RON 语法错误、嵌套超深、存在未知字段或完整性摘要不匹配时返回 [`NarrativeCheckpointError`]。
pub fn parse_narrative_checkpoint_ron_str(
    input: &str,
    context: &str,
) -> Result<NarrativeCheckpointRecord, NarrativeCheckpointError> {
    validate_ron_safety(input, context)?;
    let record: NarrativeCheckpointRecord =
        ron::Options::default().from_str(input).map_err(|err| {
            NarrativeCheckpointError::RonCodec {
                context: context.to_owned(),
                message: err.to_string(),
            }
        })?;
    record.validate()?;
    Ok(record)
}

/// 严格解析 UTF-8 RON 字节流格式的 [`NarrativeCheckpointRecord`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当包含非法 UTF-8、RON 解码失败或完整性校验不通过时返回 [`NarrativeCheckpointError`]。
pub fn parse_narrative_checkpoint_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<NarrativeCheckpointRecord, NarrativeCheckpointError> {
    let text = std::str::from_utf8(bytes).map_err(|err| NarrativeCheckpointError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_narrative_checkpoint_ron_str(text, context)
}

/// 将 [`NarrativeCheckpointRecord`] 序列化为规范化 LF JSON 文本。
///
/// # Errors
///
/// 当记录校验失败时返回 [`NarrativeCheckpointError`]。
pub fn to_canonical_narrative_checkpoint_json(
    record: &NarrativeCheckpointRecord,
) -> Result<String, NarrativeCheckpointError> {
    let mut out = String::new();
    to_canonical_narrative_checkpoint_json_into(record, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`NarrativeCheckpointRecord`] 直接序列化为规范化 LF JSON 文本（零文档级中间分配）。
///
/// # Errors
///
/// 当记录校验失败时返回 [`NarrativeCheckpointError`]。
pub fn to_canonical_narrative_checkpoint_json_into(
    record: &NarrativeCheckpointRecord,
    out: &mut String,
) -> Result<(), NarrativeCheckpointError> {
    record.validate()?;
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", record.schema_version);
    let _ = writeln!(out, "  \"generation\": {},", record.generation);
    let _ = writeln!(out, "  \"sim_tick\": {},", record.sim_tick);
    out.push_str("  \"active_anchors\": ");
    write_anchors_json(out, &record.active_anchors, 2);
    out.push_str(",\n");
    out.push_str("  \"active_locale\": ");
    write_json_string(out, &record.active_locale);
    out.push_str(",\n");
    out.push_str("  \"locale_bundle_blake3_hex\": ");
    write_json_string(out, &record.locale_bundle_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"orphan_reanchor_policy\": ");
    write_json_string(out, record.orphan_reanchor_policy.as_str());
    out.push_str(",\n");
    out.push_str("  \"orphan_audit_entries\": ");
    write_orphan_audits_json(out, &record.orphan_audit_entries, 2);
    out.push_str(",\n");
    out.push_str("  \"tags\": ");
    write_string_set_json(out, &record.tags, 2);
    out.push_str(",\n");
    out.push_str("  \"metadata\": ");
    write_string_map_json(out, &record.metadata, 2);
    out.push_str(",\n");
    out.push_str("  \"content_blake3_hex\": ");
    write_json_string(out, &record.content_blake3_hex);
    out.push_str("\n}\n");
    Ok(())
}

/// 严格解析规范化 JSON 文本格式的 [`NarrativeCheckpointRecord`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当 JSON 语法错误、存在重复或未知字段、超深嵌套或完整性校验不通过时返回 [`NarrativeCheckpointError`]。
pub fn parse_narrative_checkpoint_json_str(
    input: &str,
    context: &str,
) -> Result<NarrativeCheckpointRecord, NarrativeCheckpointError> {
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let value = parser.parse_root()?;
    let record = decode_record_from_json(&value, context)?;
    record.validate()?;
    Ok(record)
}

/// 严格解析 UTF-8 JSON 字节流格式的 [`NarrativeCheckpointRecord`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当包含非法 UTF-8、JSON 解析错误或完整性校验失败时返回 [`NarrativeCheckpointError`]。
pub fn parse_narrative_checkpoint_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<NarrativeCheckpointRecord, NarrativeCheckpointError> {
    let text = std::str::from_utf8(bytes).map_err(|err| NarrativeCheckpointError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_narrative_checkpoint_json_str(text, context)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtomicReplaceFault {
    None,
    FailBeforeReplace,
    FailDuringReplaceRollback,
    SimulateHalfWriteCrash,
}

fn to_canonical_index_ron(
    index: &NarrativeCheckpointIndex,
) -> Result<String, NarrativeCheckpointError> {
    index.validate()?;
    let mut encoded =
        ron::ser::to_string_pretty(index, canonical_pretty_config()).map_err(|err| {
            NarrativeCheckpointError::RonCodec {
                context: String::from("NarrativeCheckpointIndex::to_canonical_ron"),
                message: err.to_string(),
            }
        })?;
    if !encoded.ends_with('\n') {
        encoded.push('\n');
    }
    Ok(encoded)
}

fn parse_index_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<NarrativeCheckpointIndex, NarrativeCheckpointError> {
    let text = std::str::from_utf8(bytes).map_err(|err| NarrativeCheckpointError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    validate_ron_safety(text, context)?;
    let index: NarrativeCheckpointIndex =
        ron::Options::default().from_str(text).map_err(|err| {
            NarrativeCheckpointError::RonCodec {
                context: context.to_owned(),
                message: err.to_string(),
            }
        })?;
    index.validate()?;
    Ok(index)
}

fn read_and_validate_checkpoint(
    path: &Path,
    expected_generation: u64,
) -> Result<NarrativeCheckpointRecord, NarrativeCheckpointError> {
    let bytes = fs::read(path)
        .map_err(|err| NarrativeCheckpointError::io("read_checkpoint", path, &err))?;
    let ctx = path.display().to_string();
    let record = parse_narrative_checkpoint_ron_bytes(&bytes, &ctx)?;
    if record.generation != expected_generation {
        return Err(NarrativeCheckpointError::IntegrityMismatch {
            context: ctx,
            expected: expected_generation.to_string(),
            actual: record.generation.to_string(),
        });
    }
    Ok(record)
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(NARRATIVE_CHECKPOINT_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), NarrativeCheckpointError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut tmp_paths = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| NarrativeCheckpointError::io("read_dir_for_tmp", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| NarrativeCheckpointError::io("read_dir_entry", dir, &err))?;
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(NARRATIVE_CHECKPOINT_TEMP_SUFFIX))
        {
            tmp_paths.push(path);
        }
    }
    tmp_paths.sort();
    for path in tmp_paths {
        fs::remove_file(&path)
            .map_err(|err| NarrativeCheckpointError::io("remove_stale_tmp", &path, &err))?;
        removed.push(path.display().to_string());
    }
    Ok(())
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, NarrativeCheckpointError> {
    let mut temp = Builder::new()
        .prefix(".narrative-checkpoint-")
        .suffix(NARRATIVE_CHECKPOINT_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| NarrativeCheckpointError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| NarrativeCheckpointError::io("write_temp_file", temp.path(), &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| NarrativeCheckpointError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), NarrativeCheckpointError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    NarrativeCheckpointError::io("sync_target_file", target, &err)
                })?;
                return Ok(());
            }
            Err(err) => {
                if attempt + 1 < ATOMIC_PERSIST_MAX_ATTEMPTS
                    && matches!(
                        err.error.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    )
                {
                    temp = err.file;
                    continue;
                }
                return Err(NarrativeCheckpointError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(NarrativeCheckpointError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(target: &Path, bytes: &[u8]) -> Result<(), NarrativeCheckpointError> {
    let parent = target
        .parent()
        .ok_or_else(|| NarrativeCheckpointError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| NarrativeCheckpointError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: AtomicReplaceFault,
    verify_readback: F,
) -> Result<(), NarrativeCheckpointError>
where
    F: Fn(&[u8], &Path) -> Result<(), NarrativeCheckpointError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| NarrativeCheckpointError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| NarrativeCheckpointError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == AtomicReplaceFault::FailBeforeReplace {
        drop(temp);
        return Err(NarrativeCheckpointError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure before atomic replace"),
        });
    }

    let bak_path = backup_path_for(target);
    let previous_bytes = match fs::read(target) {
        Ok(bytes) => {
            atomic_write_new_file(&bak_path, &bytes)?;
            Some(bytes)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(NarrativeCheckpointError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == AtomicReplaceFault::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp.keep().map_err(|err| {
            NarrativeCheckpointError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            NarrativeCheckpointError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(NarrativeCheckpointError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == AtomicReplaceFault::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(NarrativeCheckpointError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(NarrativeCheckpointError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| NarrativeCheckpointError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(NarrativeCheckpointError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            NarrativeCheckpointError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), NarrativeCheckpointError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            NarrativeCheckpointError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            NarrativeCheckpointError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), NarrativeCheckpointError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            NarrativeCheckpointError::NestingDepthExceeded { depth, max_depth }
        }
        PersistError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        } => NarrativeCheckpointError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        },
        other => NarrativeCheckpointError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn compute_domain_digest(domain: &[u8], canonical_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len_u64.to_le_bytes());
    hasher.update(canonical_bytes);
    *hasher.finalize().as_bytes()
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), NarrativeCheckpointError> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(NarrativeCheckpointError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        })
    }
}

fn validate_reason_text(field: &'static str, value: &str) -> Result<(), NarrativeCheckpointError> {
    if value.is_empty()
        || value.len() > MAX_REASON_LEN
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(NarrativeCheckpointError::InvalidField {
            field,
            reason: format!("invalid diagnostic reason {value:?}"),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), NarrativeCheckpointError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(NarrativeCheckpointError::LimitExceeded {
            field: "tags",
            count: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.trim() != tag {
            return Err(NarrativeCheckpointError::InvalidField {
                field: "tags",
                reason: format!("invalid tag {tag:?}"),
            });
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(NarrativeCheckpointError::InvalidField {
                field: "tags",
                reason: format!(
                    "tag {tag:?} must contain only ASCII alphanumeric or '.', '_', '-', '/', ':'"
                ),
            });
        }
    }
    Ok(())
}

fn validate_metadata(metadata: &BTreeMap<String, String>) -> Result<(), NarrativeCheckpointError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(NarrativeCheckpointError::LimitExceeded {
            field: "metadata",
            count: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (key, value) in metadata {
        if key.is_empty()
            || key.len() > MAX_METADATA_KEY_LEN
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err(NarrativeCheckpointError::InvalidField {
                field: "metadata",
                reason: format!("invalid metadata key {key:?}"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN || value.chars().any(char::is_control) {
            return Err(NarrativeCheckpointError::InvalidField {
                field: "metadata",
                reason: format!("invalid metadata value for key {key:?}"),
            });
        }
    }
    Ok(())
}

fn write_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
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

fn write_anchors_json(
    out: &mut String,
    anchors: &BTreeMap<String, NarrativeAnchorState>,
    indent: usize,
) {
    if anchors.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = anchors.len();
    for (idx, (key, state)) in anchors.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"graph_id\": ");
        write_json_string(out, &state.graph_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"node_id\": ");
        write_json_string(out, &state.node_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"visit_count\": {}", state.visit_count);
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_orphan_audits_json(out: &mut String, entries: &[OrphanAnchorAuditEntry], indent: usize) {
    if entries.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let total = entries.len();
    for (idx, entry) in entries.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");
        write_indent(out, indent + 4);
        out.push_str("\"anchor_key\": ");
        write_json_string(out, &entry.anchor_key);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"previous_graph_id\": ");
        write_json_string(out, &entry.previous_graph_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"previous_node_id\": ");
        write_json_string(out, &entry.previous_node_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"resolved_node_id\": ");
        match &entry.resolved_node_id {
            Some(node_id) => write_json_string(out, node_id),
            None => out.push_str("null"),
        }
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"policy_applied\": ");
        write_json_string(out, entry.policy_applied.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"reason\": ");
        write_json_string(out, &entry.reason);
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_string_set_json(out: &mut String, values: &BTreeSet<String>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let total = values.len();
    for (idx, item) in values.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, item);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_string_map_json(out: &mut String, map: &BTreeMap<String, String>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = map.len();
    for (idx, (key, value)) in map.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": ");
        write_json_string(out, value);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool,
    U64(u64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'a str,
    max_depth: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(input: &'a str, context: &'a str, max_depth: usize) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            context,
            max_depth,
        }
    }

    fn err(&self, message: impl Into<String>) -> NarrativeCheckpointError {
        NarrativeCheckpointError::JsonCodec {
            context: self.context.to_owned(),
            message: format!("at byte {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, NarrativeCheckpointError> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON document"));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, NarrativeCheckpointError> {
        if depth > self.max_depth {
            return Err(NarrativeCheckpointError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool),
            b'f' => self.parse_literal(b"false", JsonValue::Bool),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'0'..=b'9' => self.parse_unsigned_integer(),
            _ => Err(self.err(format!("unexpected JSON token byte 0x{b:02x}"))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, NarrativeCheckpointError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_unsigned_integer(&mut self) -> Result<JsonValue, NarrativeCheckpointError> {
        let start = self.pos;
        let Some(&first_digit) = self.bytes.get(self.pos) else {
            return Err(self.err("expected digit in JSON integer"));
        };
        if first_digit == b'0' {
            self.pos += 1;
            if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(self.err("leading zeros are not allowed in JSON numbers"));
            }
        } else {
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in JSON integer"))?;
        slice
            .parse::<u64>()
            .map(JsonValue::U64)
            .map_err(|err| self.err(format!("invalid u64 JSON number: {err}")))
    }

    fn parse_string(&mut self) -> Result<String, NarrativeCheckpointError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected '\"' to start JSON string"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(self.err("unterminated escape sequence in JSON string"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code_unit = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code_unit) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(self.err("missing low surrogate in JSON \\u escape"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("invalid low surrogate in JSON \\u escape"));
                            }
                            let combined = 0x10000
                                + ((u32::from(code_unit) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let Some(ch) = char::from_u32(combined) else {
                                return Err(self.err("invalid Unicode scalar from surrogate pair"));
                            };
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                            return Err(self.err("unpaired low surrogate in JSON \\u escape"));
                        } else {
                            let Some(ch) = char::from_u32(u32::from(code_unit)) else {
                                return Err(self.err("invalid Unicode scalar in JSON \\u escape"));
                            };
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err(format!("invalid JSON escape byte 0x{esc:02x}"))),
                }
                continue;
            }
            if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            }
            let remaining = std::str::from_utf8(&self.bytes[self.pos..])
                .map_err(|_| self.err("invalid UTF-8 inside JSON string"))?;
            let Some(ch) = remaining.chars().next() else {
                return Err(self.err("unexpected end of JSON string"));
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, NarrativeCheckpointError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("truncated \\uXXXX escape in JSON string"));
        };
        let text = std::str::from_utf8(slice)
            .map_err(|_| self.err("non-UTF-8 hex digits in \\uXXXX escape"))?;
        let parsed = u16::from_str_radix(text, 16)
            .map_err(|_| self.err("invalid hex digits in \\uXXXX escape"))?;
        self.pos += 4;
        Ok(parsed)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, NarrativeCheckpointError> {
        if depth > self.max_depth {
            return Err(NarrativeCheckpointError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, NarrativeCheckpointError> {
        if depth > self.max_depth {
            return Err(NarrativeCheckpointError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.err("expected ':' after JSON object key"));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key {key:?}")));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn json_err(context: &str, message: impl Into<String>) -> NarrativeCheckpointError {
    NarrativeCheckpointError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
    field: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, NarrativeCheckpointError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(
            context,
            format!("expected JSON object for {field}"),
        )),
    }
}

fn take_required<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, NarrativeCheckpointError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field {key:?}")))
}

fn expect_u64(
    value: &JsonValue,
    context: &str,
    field: &str,
) -> Result<u64, NarrativeCheckpointError> {
    match value {
        JsonValue::U64(v) => Ok(*v),
        _ => Err(json_err(
            context,
            format!("expected unsigned integer for {field}"),
        )),
    }
}

fn expect_u32(
    value: &JsonValue,
    context: &str,
    field: &str,
) -> Result<u32, NarrativeCheckpointError> {
    let raw = expect_u64(value, context, field)?;
    u32::try_from(raw).map_err(|_| json_err(context, format!("u32 overflow for {field}: {raw}")))
}

fn expect_string<'a>(
    value: &'a JsonValue,
    context: &str,
    field: &str,
) -> Result<&'a str, NarrativeCheckpointError> {
    match value {
        JsonValue::String(s) => Ok(s.as_str()),
        _ => Err(json_err(context, format!("expected string for {field}"))),
    }
}

fn expect_opt_string(
    value: &JsonValue,
    context: &str,
    field: &str,
) -> Result<Option<String>, NarrativeCheckpointError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::String(s) => Ok(Some(s.clone())),
        _ => Err(json_err(
            context,
            format!("expected string or null for {field}"),
        )),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
    object_name: &str,
) -> Result<(), NarrativeCheckpointError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(
                context,
                format!("unknown field {key:?} in {object_name}"),
            ));
        }
    }
    Ok(())
}

fn decode_record_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<NarrativeCheckpointRecord, NarrativeCheckpointError> {
    let root = expect_object(value, context, "root")?;
    reject_unknown_keys(
        root,
        &[
            "schema_version",
            "generation",
            "sim_tick",
            "active_anchors",
            "active_locale",
            "locale_bundle_blake3_hex",
            "orphan_reanchor_policy",
            "orphan_audit_entries",
            "tags",
            "metadata",
            "content_blake3_hex",
        ],
        context,
        "NarrativeCheckpointRecord",
    )?;

    let schema_version = expect_u32(
        take_required(root, "schema_version", context)?,
        context,
        "schema_version",
    )?;
    let generation = expect_u64(
        take_required(root, "generation", context)?,
        context,
        "generation",
    )?;
    let sim_tick = expect_u64(
        take_required(root, "sim_tick", context)?,
        context,
        "sim_tick",
    )?;

    let anchors_obj = expect_object(
        take_required(root, "active_anchors", context)?,
        context,
        "active_anchors",
    )?;
    let mut active_anchors = BTreeMap::new();
    for (anchor_key, anchor_val) in anchors_obj {
        let obj = expect_object(anchor_val, context, "active_anchors entry")?;
        reject_unknown_keys(
            obj,
            &["graph_id", "node_id", "visit_count"],
            context,
            "NarrativeAnchorState",
        )?;
        let graph_id = expect_string(
            take_required(obj, "graph_id", context)?,
            context,
            "graph_id",
        )?
        .to_owned();
        let node_id =
            expect_string(take_required(obj, "node_id", context)?, context, "node_id")?.to_owned();
        let visit_count = expect_u64(
            take_required(obj, "visit_count", context)?,
            context,
            "visit_count",
        )?;
        active_anchors.insert(
            anchor_key.clone(),
            NarrativeAnchorState {
                graph_id,
                node_id,
                visit_count,
            },
        );
    }

    let active_locale = expect_string(
        take_required(root, "active_locale", context)?,
        context,
        "active_locale",
    )?
    .to_owned();
    let locale_bundle_blake3_hex = expect_string(
        take_required(root, "locale_bundle_blake3_hex", context)?,
        context,
        "locale_bundle_blake3_hex",
    )?
    .to_owned();
    let policy_str = expect_string(
        take_required(root, "orphan_reanchor_policy", context)?,
        context,
        "orphan_reanchor_policy",
    )?;
    let orphan_reanchor_policy = OrphanAnchorPolicy::from_json_str(policy_str, context)?;

    let audits_arr = match take_required(root, "orphan_audit_entries", context)? {
        JsonValue::Array(items) => items,
        _ => return Err(json_err(context, "expected array for orphan_audit_entries")),
    };
    let mut orphan_audit_entries = Vec::with_capacity(audits_arr.len());
    for item in audits_arr {
        let obj = expect_object(item, context, "orphan_audit_entries item")?;
        reject_unknown_keys(
            obj,
            &[
                "anchor_key",
                "previous_graph_id",
                "previous_node_id",
                "resolved_node_id",
                "policy_applied",
                "reason",
            ],
            context,
            "OrphanAnchorAuditEntry",
        )?;
        let anchor_key = expect_string(
            take_required(obj, "anchor_key", context)?,
            context,
            "anchor_key",
        )?
        .to_owned();
        let previous_graph_id = expect_string(
            take_required(obj, "previous_graph_id", context)?,
            context,
            "previous_graph_id",
        )?
        .to_owned();
        let previous_node_id = expect_string(
            take_required(obj, "previous_node_id", context)?,
            context,
            "previous_node_id",
        )?
        .to_owned();
        let resolved_node_id = expect_opt_string(
            take_required(obj, "resolved_node_id", context)?,
            context,
            "resolved_node_id",
        )?;
        let applied_str = expect_string(
            take_required(obj, "policy_applied", context)?,
            context,
            "policy_applied",
        )?;
        let policy_applied = OrphanAnchorPolicy::from_json_str(applied_str, context)?;
        let reason =
            expect_string(take_required(obj, "reason", context)?, context, "reason")?.to_owned();
        orphan_audit_entries.push(OrphanAnchorAuditEntry {
            anchor_key,
            previous_graph_id,
            previous_node_id,
            resolved_node_id,
            policy_applied,
            reason,
        });
    }

    let tags_arr = match take_required(root, "tags", context)? {
        JsonValue::Array(items) => items,
        _ => return Err(json_err(context, "expected array for tags")),
    };
    let mut tags = BTreeSet::new();
    for item in tags_arr {
        let tag = expect_string(item, context, "tags item")?;
        tags.insert(tag.to_owned());
    }

    let metadata_obj = expect_object(
        take_required(root, "metadata", context)?,
        context,
        "metadata",
    )?;
    let mut metadata = BTreeMap::new();
    for (k, v) in metadata_obj {
        let val = expect_string(v, context, "metadata value")?;
        metadata.insert(k.clone(), val.to_owned());
    }

    let content_blake3_hex = expect_string(
        take_required(root, "content_blake3_hex", context)?,
        context,
        "content_blake3_hex",
    )?
    .to_owned();

    Ok(NarrativeCheckpointRecord {
        schema_version,
        generation,
        sim_tick,
        active_anchors,
        active_locale,
        locale_bundle_blake3_hex,
        orphan_reanchor_policy,
        orphan_audit_entries,
        tags,
        metadata,
        content_blake3_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn hex_digest(ch: char) -> String {
        std::iter::repeat_n(ch, DIGEST_HEX_LEN).collect()
    }

    fn sample_record(generation: u64, sim_tick: u64, locale: &str) -> NarrativeCheckpointRecord {
        let mut anchors = BTreeMap::new();
        anchors.insert(
            String::from("quest:main_01"),
            NarrativeAnchorState::new("graph.act1", "node.bridge_guard", generation)
                .expect("anchor"),
        );
        anchors.insert(
            String::from("dlg.intro"),
            NarrativeAnchorState::new("graph.intro", "node.greeting", 1).expect("anchor"),
        );
        let audits = vec![
            OrphanAnchorAuditEntry::new(
                "quest:side_02",
                "graph.side",
                "node.removed_old",
                Some(String::from("node.entry")),
                OrphanAnchorPolicy::FallbackToEntry,
                "node removed during hot reload",
            )
            .expect("audit"),
        ];
        NarrativeCheckpointRecord::new(
            generation,
            sim_tick,
            anchors,
            locale,
            hex_digest('a'),
            OrphanAnchorPolicy::FallbackToEntry,
            audits,
        )
        .expect("record")
    }

    #[test]
    fn unit_record_validation_and_tamper_detection() {
        let mut rec = sample_record(1, 100, "zh-hans-cn");
        assert_eq!(rec.active_locale, "zh-Hans-CN");
        rec.validate().expect("valid record");

        // 篡改 sim_tick 后完整性校验必须拒绝
        rec.sim_tick = 999;
        let err = rec.validate().expect_err("tamper must fail");
        assert!(matches!(
            err,
            NarrativeCheckpointError::IntegrityMismatch { .. }
        ));

        // 拒绝非法 ID（空串、路径穿越）
        assert!(matches!(
            validate_narrative_id("anchor", ""),
            Err(NarrativeCheckpointError::InvalidIdentifier { .. })
        ));
        assert!(matches!(
            validate_narrative_id("anchor", "../escape"),
            Err(NarrativeCheckpointError::InvalidIdentifier { .. })
        ));
        assert!(matches!(
            validate_narrative_id("anchor", "dir/node"),
            Err(NarrativeCheckpointError::InvalidIdentifier { .. })
        ));
    }

    #[test]
    fn unit_ron_json_roundtrip_and_reused_buffer_byte_equality() {
        let rec = sample_record(3, 420, "en-US");
        let ron_text = to_canonical_narrative_checkpoint_ron(&rec).expect("ron");
        let mut dirty_ron = String::from("DIRTY_BUFFER_DATA_12345");
        to_canonical_narrative_checkpoint_ron_into(&rec, &mut dirty_ron).expect("ron_into");
        assert_eq!(ron_text, dirty_ron);
        assert_eq!(
            parse_narrative_checkpoint_ron_str(&ron_text, "unit").expect("parse ron"),
            rec
        );

        let json_text = to_canonical_narrative_checkpoint_json(&rec).expect("json");
        let mut dirty_json = String::from("DIRTY_JSON_DATA_99999");
        to_canonical_narrative_checkpoint_json_into(&rec, &mut dirty_json).expect("json_into");
        assert_eq!(json_text, dirty_json);
        assert_eq!(
            parse_narrative_checkpoint_json_str(&json_text, "unit").expect("parse json"),
            rec
        );
    }

    #[test]
    fn unit_ring_prune_rollback_and_idempotent_recover() {
        let dir = TempDir::new().expect("tempdir");
        let store = NarrativeCheckpointStore::with_config(
            dir.path(),
            NarrativeCheckpointStoreConfig { max_checkpoints: 2 },
        )
        .expect("store");

        store
            .save_checkpoint(&sample_record(1, 10, "en-US"))
            .expect("g1");
        store
            .save_checkpoint(&sample_record(2, 20, "zh-Hans"))
            .expect("g2");
        let rep3 = store
            .save_checkpoint(&sample_record(3, 30, "ja-JP"))
            .expect("g3");
        assert_eq!(rep3.pruned_generations, vec![1]);
        assert!(store.load_generation(1).expect("load g1").is_none());

        let rb = store.rollback_to_generation(2).expect("rollback to g2");
        assert_eq!(rb.new_generation, 4);
        assert_eq!(rb.record.active_locale, "zh-Hans");
        assert_eq!(rb.record.sim_tick, 20);

        let crash_err = store
            .save_checkpoint_with_fault(
                &sample_record(5, 50, "fr-FR"),
                NarrativeCheckpointFaultInjection::SimulateIndexHalfWriteCrash,
            )
            .expect_err("crash simulated");
        assert!(matches!(
            crash_err,
            NarrativeCheckpointError::CrashSimulated { .. }
        ));

        let rec1 = store.recover().expect("recover 1");
        assert!(rec1.index_restored);
        assert!(!rec1.removed_temp_files.is_empty());
        assert!(!rec1.removed_corrupted_or_orphaned_files.is_empty());
        assert_eq!(
            store
                .load_latest()
                .expect("latest")
                .expect("some")
                .generation,
            4
        );

        let rec2 = store.recover().expect("recover 2");
        assert!(rec2.is_clean());
    }
}

//! Mod 本地化覆写层增量补丁存储（`ModI18nOverlayDeltaPatchStore`）离线校验、差异比对、合规审计与裁剪 CLI（Spec #297）。
//!
//! 职责边界：
//! - 严格遵循 `crates/unbound-engine-hub` 零 `unbound-engine-persist` 依赖的 crate 边界，
//!   在本地实现与 `crates/unbound-engine-persist/src/mod_i18n_overlay_delta_patch_store.rs`
//!   字节级一致的数据结构、域隔离双层 BLAKE3 摘要算法、规范 LF RON 编解码与严格 RON/JSON 解析器；
//! - 提供 `inspect`、`verify`、`diff`、`audit`、`prune` 五项离线子操作；
//! - 支持 `--format text|json|ron`、`--json`、`--ron` 以及 `--out <path>` 原子写入（临时文件 + `sync_all` + `rename`）；
//! - 严格零浮点数、零墙钟时间、零新增外部依赖，所有有序映射/集合统一使用 `BTreeMap` / `BTreeSet`；
//! - 退出码严格隔离：`123`（校验失败）、`124`（审计/差异门禁违规）、`125`（I/O、缺失目录/序号或参数/格式错误）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::normalize_locale_tag;
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED, HubError,
};

// ============================================================================
// 公开常量（与 unbound-engine-persist 逐字节对齐）
// ============================================================================

/// Mod 本地化覆写层增量补丁快照 Schema 版本号。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
/// CLI 报告 JSON/RON 包装 Schema 版本号。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u64 = 1;
/// 默认存储子目录名。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_STORE_DIR_NAME: &str = "mod_i18n_overlay_delta_patches";
/// 当前活跃增量补丁快照文件名。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_mod_i18n_overlay_delta_patch_snapshot.ron";
/// 历史版本目录名。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 损坏文件隔离目录名。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 历史补丁快照文件后缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_FILE_EXTENSION: &str = ".mod_i18n_overlay_patch.ron";
/// 活跃快照热备后缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 原子写入临时文件后缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 隔离区文件后缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 业务载荷 BLAKE3 域隔离前缀（与 persist 逐字节一致）。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-i18n-overlay-delta-patch-payload:v1\0";
/// 存储信封整体完整性 BLAKE3 域隔离前缀（与 persist 逐字节一致）。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-i18n-overlay-delta-patch-snapshot:v1\0";
/// 基线/目标覆写清单快照 BLAKE3 域隔离前缀（与 persist 逐字节一致）。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-i18n-overlay-manifest-snapshot:v1\0";
/// 增量补丁差异报告 BLAKE3 域隔离前缀（与 persist 逐字节一致）。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-i18n-overlay-delta-patch-diff:v1\0";
/// Hub CLI 离线报告 BLAKE3 域隔离前缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-i18n-overlay-delta-patch-store-cli:v1\0";

/// 单份补丁允许的最大总增量条目数。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_DELTAS: usize = 8192;
/// 单条消息键允许的最大占位符数量。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PLACEHOLDERS: usize = 32;
/// 单条本地化文本最大字节长度。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_TEXT_LEN: usize = 4096;
/// 默认历史快照最大保留数量。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 16;
/// 历史快照最大保留数量硬上限。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 256;
/// 默认隔离区最大保留文件数。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离区最大保留文件数硬上限。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单份补丁文件最大字节数（8 MiB）。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
/// 补丁标识符最小长度。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MIN_PATCH_ID_LEN: usize = 2;
/// 补丁标识符最大长度。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PATCH_ID_LEN: usize = 64;
/// 预检审计发现项最大数量。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 1024;
/// RON 解析最大嵌套深度。
pub const MAX_MOD_I18N_OVERLAY_DELTA_PATCH_RON_DEPTH: usize = 64;

const MANIFEST_ID_MIN_LEN: usize = 2;
const MANIFEST_ID_MAX_LEN: usize = 64;
const MOD_ID_MIN_LEN: usize = 2;
const MOD_ID_MAX_LEN: usize = 64;
const MESSAGE_KEY_MIN_LEN: usize = 2;
const MESSAGE_KEY_MAX_LEN: usize = 128;
const PLACEHOLDER_NAME_MAX_LEN: usize = 64;
const MAX_NOTES_LEN: usize = 512;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const MAX_AUDIT_CODE_LEN: usize = 64;
const MAX_AUDIT_DETAIL_LEN: usize = 512;
const DIGEST_HEX_LEN: usize = 64;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ============================================================================
// 领域枚举与数据结构（与 persist 逐字段对齐）
// ============================================================================

/// Mod 本地化覆写锁定保护级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayLockPolicy {
    /// 允许自由覆写。
    Unlocked,
    /// 受保护键/命名空间：覆写或降级需显式审批。
    Protected,
    /// 不可变锁定键/命名空间：禁止覆写或降级。
    Immutable,
}

impl ModI18nOverlayLockPolicy {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "Unlocked",
            Self::Protected => "Protected",
            Self::Immutable => "Immutable",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Unlocked => 1,
            Self::Protected => 2,
            Self::Immutable => 3,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Unlocked" => Ok(Self::Unlocked),
            "Protected" => Ok(Self::Protected),
            "Immutable" => Ok(Self::Immutable),
            other => Err(format!("unknown ModI18nOverlayLockPolicy `{other}`")),
        }
    }
}

/// 锁定策略作用目标类型（命名空间前缀或精确消息键）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayPolicyTargetKind {
    /// 命名空间前缀（如 `ui.menu`）。
    Namespace,
    /// 精确本地化键名（如 `ui.menu.start`）。
    Key,
}

impl ModI18nOverlayPolicyTargetKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Namespace => "Namespace",
            Self::Key => "Key",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Namespace => 1,
            Self::Key => 2,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Namespace" => Ok(Self::Namespace),
            "Key" => Ok(Self::Key),
            other => Err(format!("unknown ModI18nOverlayPolicyTargetKind `{other}`")),
        }
    }
}

/// 增量补丁单项变更操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDeltaOpKind {
    /// 新增。
    Add,
    /// 修改。
    Modify,
    /// 移除。
    Remove,
}

impl ModI18nOverlayDeltaOpKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Modify => "Modify",
            Self::Remove => "Remove",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Modify => 2,
            Self::Remove => 3,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Modify" => Ok(Self::Modify),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("unknown ModI18nOverlayDeltaOpKind `{other}`")),
        }
    }
}

/// 预检审计状态与严重等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nOverlayDeltaAuditStatus {
    /// 无告警、无阻断项。
    Clean,
    /// 存在非阻断告警（例如受保护策略变更需人工审批）。
    Warning,
    /// 存在阻断性冲突或违规项。
    Blocked,
}

impl ModI18nOverlayDeltaAuditStatus {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Clean => 1,
            Self::Warning => 2,
            Self::Blocked => 3,
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!("unknown ModI18nOverlayDeltaAuditStatus `{other}`")),
        }
    }
}

/// 单条 Mod 覆写层元数据增量记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayLayerDelta {
    /// Mod 唯一标识符。
    pub mod_id: String,
    /// 增量操作类型。
    pub op: ModI18nOverlayDeltaOpKind,
    /// 基线优先级（`Add` 为 `None`）。
    pub base_priority: Option<i32>,
    /// 目标优先级（`Remove` 为 `None`）。
    pub target_priority: Option<i32>,
    /// 基线备注（`Add` 为 `None`）。
    pub base_notes: Option<String>,
    /// 目标备注（`Remove` 为 `None`）。
    pub target_notes: Option<String>,
}

impl ModI18nOverlayLayerDelta {
    /// 校验单条 Mod 覆写层增量记录。
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_i18n_overlay_mod_id(&self.mod_id)?;
        if let Some(notes) = self.base_notes.as_deref() {
            validate_notes(&self.mod_id, notes)?;
        }
        if let Some(notes) = self.target_notes.as_deref() {
            validate_notes(&self.mod_id, notes)?;
        }
        match self.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if self.base_priority.is_some()
                    || self.base_notes.is_some()
                    || self.target_priority.is_none()
                    || self.target_notes.is_none()
                {
                    return Err(format!(
                        "layer delta `{}`: Add requires base=None and target=Some",
                        self.mod_id
                    ));
                }
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                if self.base_priority.is_none()
                    || self.base_notes.is_none()
                    || self.target_priority.is_none()
                    || self.target_notes.is_none()
                {
                    return Err(format!(
                        "layer delta `{}`: Modify requires both base and target priority/notes",
                        self.mod_id
                    ));
                }
                if self.base_priority == self.target_priority
                    && self.base_notes == self.target_notes
                {
                    return Err(format!(
                        "layer delta `{}`: Modify must change priority or notes",
                        self.mod_id
                    ));
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                if self.base_priority.is_none()
                    || self.base_notes.is_none()
                    || self.target_priority.is_some()
                    || self.target_notes.is_some()
                {
                    return Err(format!(
                        "layer delta `{}`: Remove requires base=Some and target=None",
                        self.mod_id
                    ));
                }
            }
        }
        Ok(())
    }
}

/// 单条 Mod 语种本地化覆写条目增量记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayEntryDelta {
    /// 所属 Mod 标识符。
    pub mod_id: String,
    /// 规范 BCP-47 语种标签。
    pub locale: String,
    /// 本地化消息键名。
    pub message_key: String,
    /// 增量操作类型。
    pub op: ModI18nOverlayDeltaOpKind,
    /// 基线覆写文本（`Add` 为 `None`）。
    pub base_text: Option<String>,
    /// 目标覆写文本（`Remove` 为 `None`）。
    pub target_text: Option<String>,
}

impl ModI18nOverlayEntryDelta {
    /// 生成规范复合唯一键（`mod_id|locale|message_key`）。
    #[must_use]
    pub fn composite_key(&self) -> String {
        format!("{}|{}|{}", self.mod_id, self.locale, self.message_key)
    }

    /// 校验单条语种覆写条目增量记录。
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_i18n_overlay_mod_id(&self.mod_id)?;
        validate_canonical_locale("entry_delta.locale", &self.locale)?;
        validate_mod_i18n_overlay_key(&self.message_key)?;
        let ctx = format!("{}/{}", self.mod_id, self.locale);
        match self.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if self.base_text.is_some() {
                    return Err(format!(
                        "entry delta `{}`: Add requires base_text=None",
                        self.composite_key()
                    ));
                }
                let Some(target) = self.target_text.as_deref() else {
                    return Err(format!(
                        "entry delta `{}`: Add requires target_text=Some",
                        self.composite_key()
                    ));
                };
                validate_overlay_text_syntax(&self.message_key, &ctx, target)?;
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let (Some(base), Some(target)) =
                    (self.base_text.as_deref(), self.target_text.as_deref())
                else {
                    return Err(format!(
                        "entry delta `{}`: Modify requires both base_text and target_text",
                        self.composite_key()
                    ));
                };
                validate_overlay_text_syntax(&self.message_key, &ctx, base)?;
                validate_overlay_text_syntax(&self.message_key, &ctx, target)?;
                if base == target {
                    return Err(format!(
                        "entry delta `{}`: Modify base_text and target_text must differ",
                        self.composite_key()
                    ));
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                if self.target_text.is_some() {
                    return Err(format!(
                        "entry delta `{}`: Remove requires target_text=None",
                        self.composite_key()
                    ));
                }
                let Some(base) = self.base_text.as_deref() else {
                    return Err(format!(
                        "entry delta `{}`: Remove requires base_text=Some",
                        self.composite_key()
                    ));
                };
                validate_overlay_text_syntax(&self.message_key, &ctx, base)?;
            }
        }
        Ok(())
    }
}

/// 单条锁定保护策略增量记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayPolicyDelta {
    /// 策略作用目标类型（命名空间或精确键名）。
    pub target_kind: ModI18nOverlayPolicyTargetKind,
    /// 目标命名空间前缀或消息键名。
    pub target: String,
    /// 增量操作类型。
    pub op: ModI18nOverlayDeltaOpKind,
    /// 基线锁定级别（`Add` 为 `None`）。
    pub base_policy: Option<ModI18nOverlayLockPolicy>,
    /// 目标锁定级别（`Remove` 为 `None`）。
    pub target_policy: Option<ModI18nOverlayLockPolicy>,
}

impl ModI18nOverlayPolicyDelta {
    /// 生成规范复合唯一键（`Namespace:target` 或 `Key:target`）。
    #[must_use]
    pub fn composite_key(&self) -> String {
        format!("{}:{}", self.target_kind.as_str(), self.target)
    }

    /// 判断该策略增量是否属于锁定保护降级（安全收紧反向）。
    #[must_use]
    pub fn is_policy_downgrade(&self) -> bool {
        match self.op {
            ModI18nOverlayDeltaOpKind::Add => false,
            ModI18nOverlayDeltaOpKind::Modify => matches!(
                (self.base_policy, self.target_policy),
                (Some(base), Some(target)) if target < base
            ),
            ModI18nOverlayDeltaOpKind::Remove => matches!(
                self.base_policy,
                Some(ModI18nOverlayLockPolicy::Protected | ModI18nOverlayLockPolicy::Immutable)
            ),
        }
    }

    /// 校验单条锁定策略增量记录。
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_i18n_overlay_key(&self.target)?;
        match self.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if self.base_policy.is_some() || self.target_policy.is_none() {
                    return Err(format!(
                        "policy delta `{}`: Add requires base_policy=None and target_policy=Some",
                        self.composite_key()
                    ));
                }
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let (Some(base), Some(target)) = (self.base_policy, self.target_policy) else {
                    return Err(format!(
                        "policy delta `{}`: Modify requires both base_policy and target_policy",
                        self.composite_key()
                    ));
                };
                if base == target {
                    return Err(format!(
                        "policy delta `{}`: Modify must change lock policy",
                        self.composite_key()
                    ));
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                if self.base_policy.is_none() || self.target_policy.is_some() {
                    return Err(format!(
                        "policy delta `{}`: Remove requires base_policy=Some and target_policy=None",
                        self.composite_key()
                    ));
                }
            }
        }
        Ok(())
    }
}

/// 单条键名占位符契约元数据增量记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayPlaceholderContractDelta {
    /// 本地化消息键名。
    pub message_key: String,
    /// 增量操作类型。
    pub op: ModI18nOverlayDeltaOpKind,
    /// 基线占位符集合（`Add` 为 `None`）。
    pub base_placeholders: Option<BTreeSet<String>>,
    /// 目标占位符集合（`Remove` 为 `None`）。
    pub target_placeholders: Option<BTreeSet<String>>,
}

impl ModI18nOverlayPlaceholderContractDelta {
    /// 校验单条占位符契约增量记录。
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_i18n_overlay_key(&self.message_key)?;
        if let Some(base) = self.base_placeholders.as_ref() {
            validate_placeholder_contract_set(&self.message_key, base)?;
        }
        if let Some(target) = self.target_placeholders.as_ref() {
            validate_placeholder_contract_set(&self.message_key, target)?;
        }
        match self.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if self.base_placeholders.is_some() || self.target_placeholders.is_none() {
                    return Err(format!(
                        "contract delta `{}`: Add requires base=None and target=Some",
                        self.message_key
                    ));
                }
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let (Some(base), Some(target)) = (
                    self.base_placeholders.as_ref(),
                    self.target_placeholders.as_ref(),
                ) else {
                    return Err(format!(
                        "contract delta `{}`: Modify requires both base and target",
                        self.message_key
                    ));
                };
                if base == target {
                    return Err(format!(
                        "contract delta `{}`: Modify must change placeholder set",
                        self.message_key
                    ));
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                if self.base_placeholders.is_none() || self.target_placeholders.is_some() {
                    return Err(format!(
                        "contract delta `{}`: Remove requires base=Some and target=None",
                        self.message_key
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Mod 本地化覆写层增量补丁确定性统计摘要（纯整数，零浮点）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStats {
    /// 新增覆写层数量。
    pub layers_added: u64,
    /// 修改覆写层数量。
    pub layers_modified: u64,
    /// 移除覆写层数量。
    pub layers_removed: u64,
    /// 新增语种覆写条目数量。
    pub entries_added: u64,
    /// 修改语种覆写条目数量。
    pub entries_modified: u64,
    /// 移除语种覆写条目数量。
    pub entries_removed: u64,
    /// 新增锁定策略数量。
    pub policies_added: u64,
    /// 修改锁定策略数量。
    pub policies_modified: u64,
    /// 移除锁定策略数量。
    pub policies_removed: u64,
    /// 新增占位符契约数量。
    pub contracts_added: u64,
    /// 修改占位符契约数量。
    pub contracts_modified: u64,
    /// 移除占位符契约数量。
    pub contracts_removed: u64,
    /// 清单标识是否发生变化。
    pub manifest_id_changed: bool,
    /// 默认语种是否发生变化。
    pub default_locale_changed: bool,
}

impl ModI18nOverlayDeltaPatchStats {
    /// 根据四类增量明细与头字段确定性计算统计摘要。
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn compute(
        base_manifest_id: &str,
        target_manifest_id: &str,
        base_default_locale: &str,
        target_default_locale: &str,
        layer_deltas: &[ModI18nOverlayLayerDelta],
        entry_deltas: &[ModI18nOverlayEntryDelta],
        policy_deltas: &[ModI18nOverlayPolicyDelta],
        contract_deltas: &[ModI18nOverlayPlaceholderContractDelta],
    ) -> Self {
        let mut stats = Self {
            manifest_id_changed: base_manifest_id != target_manifest_id,
            default_locale_changed: base_default_locale != target_default_locale,
            ..Self::default()
        };
        for d in layer_deltas {
            match d.op {
                ModI18nOverlayDeltaOpKind::Add => stats.layers_added += 1,
                ModI18nOverlayDeltaOpKind::Modify => stats.layers_modified += 1,
                ModI18nOverlayDeltaOpKind::Remove => stats.layers_removed += 1,
            }
        }
        for d in entry_deltas {
            match d.op {
                ModI18nOverlayDeltaOpKind::Add => stats.entries_added += 1,
                ModI18nOverlayDeltaOpKind::Modify => stats.entries_modified += 1,
                ModI18nOverlayDeltaOpKind::Remove => stats.entries_removed += 1,
            }
        }
        for d in policy_deltas {
            match d.op {
                ModI18nOverlayDeltaOpKind::Add => stats.policies_added += 1,
                ModI18nOverlayDeltaOpKind::Modify => stats.policies_modified += 1,
                ModI18nOverlayDeltaOpKind::Remove => stats.policies_removed += 1,
            }
        }
        for d in contract_deltas {
            match d.op {
                ModI18nOverlayDeltaOpKind::Add => stats.contracts_added += 1,
                ModI18nOverlayDeltaOpKind::Modify => stats.contracts_modified += 1,
                ModI18nOverlayDeltaOpKind::Remove => stats.contracts_removed += 1,
            }
        }
        stats
    }

    /// 返回所有增量项总数。
    #[must_use]
    pub const fn total_delta_count(&self) -> u64 {
        self.layers_added
            + self.layers_modified
            + self.layers_removed
            + self.entries_added
            + self.entries_modified
            + self.entries_removed
            + self.policies_added
            + self.policies_modified
            + self.policies_removed
            + self.contracts_added
            + self.contracts_modified
            + self.contracts_removed
    }
}

/// 单条预检审计发现项。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModI18nOverlayDeltaAuditFinding {
    /// 机器可读审计规则代码。
    pub code: String,
    /// 发现项严重等级。
    pub severity: ModI18nOverlayDeltaAuditStatus,
    /// 关联键名或目标标识。
    pub target_key: String,
    /// 人类可读详情说明。
    pub detail: String,
}

/// 补丁预检审计报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPreflightAudit {
    /// 整体预检裁决状态。
    pub status: ModI18nOverlayDeltaAuditStatus,
    /// 规范升序排列的审计发现列表。
    pub findings: Vec<ModI18nOverlayDeltaAuditFinding>,
}

impl Default for ModI18nOverlayDeltaPreflightAudit {
    fn default() -> Self {
        Self {
            status: ModI18nOverlayDeltaAuditStatus::Clean,
            findings: Vec::new(),
        }
    }
}

impl ModI18nOverlayDeltaPreflightAudit {
    /// 校验预检审计报告字段合法性、规范顺序与状态一致性。
    pub fn validate(&self) -> Result<(), String> {
        if self.findings.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(format!(
                "preflight_audit.findings count {} exceeds max {MOD_I18N_OVERLAY_DELTA_PATCH_MAX_AUDIT_FINDINGS}",
                self.findings.len()
            ));
        }
        let mut derived = ModI18nOverlayDeltaAuditStatus::Clean;
        for (idx, finding) in self.findings.iter().enumerate() {
            if finding.code.is_empty() || finding.code.len() > MAX_AUDIT_CODE_LEN {
                return Err(format!(
                    "preflight_audit.findings[{idx}].code length must be in 1..={MAX_AUDIT_CODE_LEN}"
                ));
            }
            if finding.detail.is_empty() || finding.detail.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(format!(
                    "preflight_audit.findings[{idx}].detail length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                ));
            }
            if finding.target_key.is_empty() || finding.target_key.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(format!(
                    "preflight_audit.findings[{idx}].target_key length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                ));
            }
            if idx > 0 && self.findings[idx - 1] > *finding {
                return Err(format!(
                    "preflight_audit.findings is not in canonical ascending order at index {idx}"
                ));
            }
            if finding.severity > derived {
                derived = finding.severity;
            }
        }
        if self.status < derived {
            return Err(format!(
                "preflight_audit.status {:?} is lower than highest finding severity {:?}",
                self.status, derived
            ));
        }
        Ok(())
    }
}

/// 构造 Mod 本地化覆写层增量补丁快照的参数包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchBuildParams {
    /// 显式单调递增的逻辑快照序号（`>= 1`）。
    pub snapshot_seq: u64,
    /// 显式逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线覆写清单标识。
    pub base_manifest_id: String,
    /// 目标覆写清单标识。
    pub target_manifest_id: String,
    /// 基线默认语种（自动规范化为 BCP-47）。
    pub base_default_locale: String,
    /// 目标默认语种（自动规范化为 BCP-47）。
    pub target_default_locale: String,
    /// 基线覆写清单 BLAKE3 摘要（64 位小写十六进制）。
    pub base_manifest_blake3_hex: String,
    /// 目标覆写清单 BLAKE3 摘要（64 位小写十六进制）。
    pub target_manifest_blake3_hex: String,
    /// Mod 覆写层增量列表（构造时按 `mod_id` 规范排序）。
    pub layer_deltas: Vec<ModI18nOverlayLayerDelta>,
    /// 语种覆写条目增量列表（构造时按 `(mod_id, locale, message_key)` 规范排序）。
    pub entry_deltas: Vec<ModI18nOverlayEntryDelta>,
    /// 锁定策略增量列表（构造时按 `(target_kind, target)` 规范排序）。
    pub policy_deltas: Vec<ModI18nOverlayPolicyDelta>,
    /// 占位符契约增量列表（构造时按 `message_key` 规范排序）。
    pub contract_deltas: Vec<ModI18nOverlayPlaceholderContractDelta>,
    /// 预检审计报告（构造时对 `findings` 排序去重并校正 `status`）。
    pub preflight_audit: ModI18nOverlayDeltaPreflightAudit,
    /// 标签集合（有序去重）。
    pub tags: BTreeSet<String>,
    /// 扩展键值元数据（有序）。
    pub metadata: BTreeMap<String, String>,
}

/// Mod 本地化覆写层增量补丁持久化快照（与 `unbound-engine-persist` 逐字段对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchSnapshot {
    /// Schema 版本号（固定为 `1`）。
    pub schema_version: u32,
    /// 显式单调递增逻辑快照序号（`>= 1`）。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线覆写清单标识。
    pub base_manifest_id: String,
    /// 目标覆写清单标识。
    pub target_manifest_id: String,
    /// 基线默认语种（规范 BCP-47）。
    pub base_default_locale: String,
    /// 目标默认语种（规范 BCP-47）。
    pub target_default_locale: String,
    /// 基线覆写清单 BLAKE3 摘要。
    pub base_manifest_blake3_hex: String,
    /// 目标覆写清单 BLAKE3 摘要。
    pub target_manifest_blake3_hex: String,
    /// Mod 覆写层增量列表（按 `mod_id` 升序）。
    pub layer_deltas: Vec<ModI18nOverlayLayerDelta>,
    /// 语种覆写条目增量列表（按 `(mod_id, locale, message_key)` 升序）。
    pub entry_deltas: Vec<ModI18nOverlayEntryDelta>,
    /// 锁定保护策略增量列表（按 `(target_kind, target)` 升序）。
    pub policy_deltas: Vec<ModI18nOverlayPolicyDelta>,
    /// 占位符契约增量列表（按 `message_key` 升序）。
    pub contract_deltas: Vec<ModI18nOverlayPlaceholderContractDelta>,
    /// 确定性统计摘要。
    pub stats: ModI18nOverlayDeltaPatchStats,
    /// 预检审计报告。
    pub preflight_audit: ModI18nOverlayDeltaPreflightAudit,
    /// 信封标签集合。
    pub tags: BTreeSet<String>,
    /// 信封扩展元数据。
    pub metadata: BTreeMap<String, String>,
    /// 业务载荷域隔离 BLAKE3 摘要（64 位小写十六进制）。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要（64 位小写十六进制）。
    pub content_blake3_hex: String,
}

impl ModI18nOverlayDeltaPatchSnapshot {
    /// 从构建参数规范化、校验并生成携带双层 BLAKE3 摘要的完整补丁快照。
    pub fn build(params: ModI18nOverlayDeltaPatchBuildParams) -> Result<Self, String> {
        let base_default_locale =
            normalize_locale("base_default_locale", &params.base_default_locale)?;
        let target_default_locale =
            normalize_locale("target_default_locale", &params.target_default_locale)?;

        let mut layer_deltas = params.layer_deltas;
        layer_deltas.sort_by(|a, b| a.mod_id.cmp(&b.mod_id));

        let mut entry_deltas = params.entry_deltas;
        for d in &mut entry_deltas {
            d.locale = normalize_locale("entry_delta.locale", &d.locale)?;
        }
        entry_deltas.sort_by(|a, b| {
            (&a.mod_id, &a.locale, &a.message_key).cmp(&(&b.mod_id, &b.locale, &b.message_key))
        });

        let mut policy_deltas = params.policy_deltas;
        policy_deltas.sort_by(|a, b| (a.target_kind, &a.target).cmp(&(b.target_kind, &b.target)));

        let mut contract_deltas = params.contract_deltas;
        contract_deltas.sort_by(|a, b| a.message_key.cmp(&b.message_key));

        let mut audit = params.preflight_audit;
        audit.findings.sort();
        audit.findings.dedup();
        for f in &audit.findings {
            if f.severity > audit.status {
                audit.status = f.severity;
            }
        }

        let stats = ModI18nOverlayDeltaPatchStats::compute(
            &params.base_manifest_id,
            &params.target_manifest_id,
            &base_default_locale,
            &target_default_locale,
            &layer_deltas,
            &entry_deltas,
            &policy_deltas,
            &contract_deltas,
        );

        let mut snapshot = Self {
            schema_version: MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq: params.snapshot_seq,
            logical_patch_version: params.logical_patch_version,
            patch_id: params.patch_id,
            base_manifest_id: params.base_manifest_id,
            target_manifest_id: params.target_manifest_id,
            base_default_locale,
            target_default_locale,
            base_manifest_blake3_hex: params.base_manifest_blake3_hex,
            target_manifest_blake3_hex: params.target_manifest_blake3_hex,
            layer_deltas,
            entry_deltas,
            policy_deltas,
            contract_deltas,
            stats,
            preflight_audit: audit,
            tags: params.tags,
            metadata: params.metadata,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 计算业务载荷域隔离 BLAKE3 摘要（与 `unbound-engine-persist` 逐字节一致）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_I18N_OVERLAY_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_manifest_id);
        hash_str(&mut hasher, &self.target_manifest_id);
        hash_str(&mut hasher, &self.base_default_locale);
        hash_str(&mut hasher, &self.target_default_locale);
        hash_str(&mut hasher, &self.base_manifest_blake3_hex);
        hash_str(&mut hasher, &self.target_manifest_blake3_hex);

        hash_usize(&mut hasher, self.layer_deltas.len());
        for d in &self.layer_deltas {
            hash_str(&mut hasher, &d.mod_id);
            hasher.write_bytes(&[d.op.digest_tag()]);
            hash_opt_i32(&mut hasher, d.base_priority);
            hash_opt_i32(&mut hasher, d.target_priority);
            hash_opt_str(&mut hasher, d.base_notes.as_deref());
            hash_opt_str(&mut hasher, d.target_notes.as_deref());
        }

        hash_usize(&mut hasher, self.entry_deltas.len());
        for d in &self.entry_deltas {
            hash_str(&mut hasher, &d.mod_id);
            hash_str(&mut hasher, &d.locale);
            hash_str(&mut hasher, &d.message_key);
            hasher.write_bytes(&[d.op.digest_tag()]);
            hash_opt_str(&mut hasher, d.base_text.as_deref());
            hash_opt_str(&mut hasher, d.target_text.as_deref());
        }

        hash_usize(&mut hasher, self.policy_deltas.len());
        for d in &self.policy_deltas {
            hasher.write_bytes(&[d.target_kind.digest_tag()]);
            hash_str(&mut hasher, &d.target);
            hasher.write_bytes(&[d.op.digest_tag()]);
            hash_opt_lock_policy(&mut hasher, d.base_policy);
            hash_opt_lock_policy(&mut hasher, d.target_policy);
        }

        hash_usize(&mut hasher, self.contract_deltas.len());
        for d in &self.contract_deltas {
            hash_str(&mut hasher, &d.message_key);
            hasher.write_bytes(&[d.op.digest_tag()]);
            hash_opt_placeholder_set(&mut hasher, d.base_placeholders.as_ref());
            hash_opt_placeholder_set(&mut hasher, d.target_placeholders.as_ref());
        }

        hash_stats(&mut hasher, &self.stats);
        hash_audit(&mut hasher, &self.preflight_audit);
        hash_to_hex(&hasher.finalize())
    }

    /// 计算存储信封整体完整性 BLAKE3 摘要（与 `unbound-engine-persist` 逐字节一致）。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_I18N_OVERLAY_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.snapshot_seq);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.patch_id);
        hash_str(&mut hasher, &self.payload_blake3_hex);
        hash_usize(&mut hasher, self.tags.len());
        for tag in &self.tags {
            hash_str(&mut hasher, tag);
        }
        hash_usize(&mut hasher, self.metadata.len());
        for (k, v) in &self.metadata {
            hash_str(&mut hasher, k);
            hash_str(&mut hasher, v);
        }
        hash_to_hex(&hasher.finalize())
    }

    /// 校验快照全部结构约束、规范顺序、统计一致性及双层 BLAKE3 完整性。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported ModI18nOverlayDeltaPatchSnapshot schema_version {} (expected {MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(String::from("snapshot_seq must be >= 1"));
        }
        if self.logical_patch_version == 0 {
            return Err(String::from("logical_patch_version must be >= 1"));
        }
        let norm_patch_id = validate_mod_i18n_overlay_delta_patch_id(&self.patch_id)?;
        if norm_patch_id != self.patch_id {
            return Err(format!(
                "patch_id `{}` is not canonical (expected `{norm_patch_id}`)",
                self.patch_id
            ));
        }
        validate_mod_i18n_overlay_manifest_id("base_manifest_id", &self.base_manifest_id)?;
        validate_mod_i18n_overlay_manifest_id("target_manifest_id", &self.target_manifest_id)?;
        validate_canonical_locale("base_default_locale", &self.base_default_locale)?;
        validate_canonical_locale("target_default_locale", &self.target_default_locale)?;
        validate_digest_hex("base_manifest_blake3_hex", &self.base_manifest_blake3_hex)?;
        validate_digest_hex(
            "target_manifest_blake3_hex",
            &self.target_manifest_blake3_hex,
        )?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_tags_and_metadata(&self.tags, &self.metadata)?;

        let total_deltas = self
            .layer_deltas
            .len()
            .saturating_add(self.entry_deltas.len())
            .saturating_add(self.policy_deltas.len())
            .saturating_add(self.contract_deltas.len());
        if total_deltas > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "total_deltas count {total_deltas} exceeds max {MOD_I18N_OVERLAY_DELTA_PATCH_MAX_DELTAS}"
            ));
        }

        for d in &self.layer_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_layer_deltas(&self.layer_deltas)?;

        for d in &self.entry_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_entry_deltas(&self.entry_deltas)?;

        for d in &self.policy_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_policy_deltas(&self.policy_deltas)?;

        for d in &self.contract_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_contract_deltas(&self.contract_deltas)?;

        let expected_stats = ModI18nOverlayDeltaPatchStats::compute(
            &self.base_manifest_id,
            &self.target_manifest_id,
            &self.base_default_locale,
            &self.target_default_locale,
            &self.layer_deltas,
            &self.entry_deltas,
            &self.policy_deltas,
            &self.contract_deltas,
        );
        if self.stats != expected_stats {
            return Err(format!(
                "stats mismatch: expected {expected_stats:?}, actual {:?}",
                self.stats
            ));
        }
        self.preflight_audit.validate()?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "patch `{}` payload_blake3_hex mismatch: expected {expected_payload}, actual {}",
                self.patch_id, self.payload_blake3_hex
            ));
        }
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "patch `{}` content_blake3_hex mismatch: expected {expected_content}, actual {}",
                self.patch_id, self.content_blake3_hex
            ));
        }
        Ok(())
    }

    /// 提取轻量摘要视图。
    #[must_use]
    pub fn summary(&self) -> ModI18nOverlayDeltaPatchSummary {
        ModI18nOverlayDeltaPatchSummary {
            snapshot_seq: self.snapshot_seq,
            logical_patch_version: self.logical_patch_version,
            patch_id: self.patch_id.clone(),
            base_manifest_id: self.base_manifest_id.clone(),
            target_manifest_id: self.target_manifest_id.clone(),
            base_default_locale: self.base_default_locale.clone(),
            target_default_locale: self.target_default_locale.clone(),
            base_manifest_blake3_hex: self.base_manifest_blake3_hex.clone(),
            target_manifest_blake3_hex: self.target_manifest_blake3_hex.clone(),
            total_deltas: self.stats.total_delta_count(),
            policy_downgrades: self
                .policy_deltas
                .iter()
                .filter(|d| d.is_policy_downgrade())
                .count() as u64,
            audit_status: self.preflight_audit.status,
            audit_finding_count: self.preflight_audit.findings.len() as u64,
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 补丁快照轻量摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线覆写清单标识。
    pub base_manifest_id: String,
    /// 目标覆写清单标识。
    pub target_manifest_id: String,
    /// 基线默认语种。
    pub base_default_locale: String,
    /// 目标默认语种。
    pub target_default_locale: String,
    /// 基线覆写清单 BLAKE3 摘要。
    pub base_manifest_blake3_hex: String,
    /// 目标覆写清单 BLAKE3 摘要。
    pub target_manifest_blake3_hex: String,
    /// 增量项总数。
    pub total_deltas: u64,
    /// 策略降级增量数。
    pub policy_downgrades: u64,
    /// 预检审计状态。
    pub audit_status: ModI18nOverlayDeltaAuditStatus,
    /// 预检审计发现数量。
    pub audit_finding_count: u64,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 信封整体 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 两版补丁间单条增量项的变更方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModI18nOverlayDeltaPatchDiffChangeKind {
    /// 仅在目标补丁中新增该增量项。
    Added,
    /// 两版补丁均包含该目标键，但增量内容发生变化。
    Modified,
    /// 仅在源补丁中存在，目标补丁中已移除该增量项。
    Removed,
}

impl ModI18nOverlayDeltaPatchDiffChangeKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Modified => "Modified",
            Self::Removed => "Removed",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Modified => 2,
            Self::Removed => 3,
        }
    }
}

/// 两版补丁差异项记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchDiffEntry {
    /// 目标标识键。
    pub key: String,
    /// 变更方向。
    pub change: ModI18nOverlayDeltaPatchDiffChangeKind,
    /// 源补丁中的操作类型（新增项为 `None`）。
    pub from_op: Option<ModI18nOverlayDeltaOpKind>,
    /// 目标补丁中的操作类型（移除项为 `None`）。
    pub to_op: Option<ModI18nOverlayDeltaOpKind>,
}

/// 两版 Mod 本地化覆写层增量补丁快照的结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchDiff {
    /// 源快照序号。
    pub from_seq: u64,
    /// 目标快照序号。
    pub to_seq: u64,
    /// 源补丁标识符。
    pub from_patch_id: String,
    /// 目标补丁标识符。
    pub to_patch_id: String,
    /// 源逻辑补丁版本号。
    pub from_logical_patch_version: u64,
    /// 目标逻辑补丁版本号。
    pub to_logical_patch_version: u64,
    /// 基线清单摘要或标识是否发生变化。
    pub base_manifest_changed: bool,
    /// 目标清单摘要或标识是否发生变化。
    pub target_manifest_changed: bool,
    /// 默认语种是否发生变化。
    pub default_locale_changed: bool,
    /// 预检审计状态是否发生变化。
    pub audit_status_changed: bool,
    /// Mod 覆写层增量差异列表（按 `mod_id` 升序）。
    pub layer_delta_changes: Vec<ModI18nOverlayDeltaPatchDiffEntry>,
    /// 语种覆写条目增量差异列表（按复合键升序）。
    pub entry_delta_changes: Vec<ModI18nOverlayDeltaPatchDiffEntry>,
    /// 锁定保护策略增量差异列表（按复合键升序）。
    pub policy_delta_changes: Vec<ModI18nOverlayDeltaPatchDiffEntry>,
    /// 占位符契约增量差异列表（按 `message_key` 升序）。
    pub contract_delta_changes: Vec<ModI18nOverlayDeltaPatchDiffEntry>,
    /// 差异报告确定性 BLAKE3 摘要（与 `unbound-engine-persist` 逐字节一致）。
    pub diff_blake3_hex: String,
}

impl ModI18nOverlayDeltaPatchDiff {
    /// 判断两版补丁在业务载荷层面是否完全无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.base_manifest_changed
            && !self.target_manifest_changed
            && !self.default_locale_changed
            && !self.audit_status_changed
            && self.layer_delta_changes.is_empty()
            && self.entry_delta_changes.is_empty()
            && self.policy_delta_changes.is_empty()
            && self.contract_delta_changes.is_empty()
    }
}

/// 计算两版 Mod 本地化覆写层增量补丁快照的确定性结构化差异（与 `unbound-engine-persist` 逐字节一致）。
pub fn compute_mod_i18n_overlay_delta_patch_diff(
    from: &ModI18nOverlayDeltaPatchSnapshot,
    to: &ModI18nOverlayDeltaPatchSnapshot,
) -> Result<ModI18nOverlayDeltaPatchDiff, String> {
    from.validate()?;
    to.validate()?;

    let layer_delta_changes = diff_keyed_slice(
        &from.layer_deltas,
        &to.layer_deltas,
        |d| d.mod_id.clone(),
        |d| d.op,
    );
    let entry_delta_changes = diff_keyed_slice(
        &from.entry_deltas,
        &to.entry_deltas,
        ModI18nOverlayEntryDelta::composite_key,
        |d| d.op,
    );
    let policy_delta_changes = diff_keyed_slice(
        &from.policy_deltas,
        &to.policy_deltas,
        ModI18nOverlayPolicyDelta::composite_key,
        |d| d.op,
    );
    let contract_delta_changes = diff_keyed_slice(
        &from.contract_deltas,
        &to.contract_deltas,
        |d| d.message_key.clone(),
        |d| d.op,
    );

    let base_manifest_changed = from.base_manifest_blake3_hex != to.base_manifest_blake3_hex
        || from.base_manifest_id != to.base_manifest_id;
    let target_manifest_changed = from.target_manifest_blake3_hex != to.target_manifest_blake3_hex
        || from.target_manifest_id != to.target_manifest_id;
    let default_locale_changed = from.base_default_locale != to.base_default_locale
        || from.target_default_locale != to.target_default_locale;
    let audit_status_changed = from.preflight_audit.status != to.preflight_audit.status;

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_I18N_OVERLAY_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, from.snapshot_seq);
    hash_u64(&mut hasher, to.snapshot_seq);
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_u64(&mut hasher, from.logical_patch_version);
    hash_u64(&mut hasher, to.logical_patch_version);
    hasher.write_bytes(&[
        u8::from(base_manifest_changed),
        u8::from(target_manifest_changed),
        u8::from(default_locale_changed),
        u8::from(audit_status_changed),
    ]);
    hash_diff_entries(&mut hasher, &layer_delta_changes);
    hash_diff_entries(&mut hasher, &entry_delta_changes);
    hash_diff_entries(&mut hasher, &policy_delta_changes);
    hash_diff_entries(&mut hasher, &contract_delta_changes);
    let diff_blake3_hex = hash_to_hex(&hasher.finalize());

    Ok(ModI18nOverlayDeltaPatchDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        from_logical_patch_version: from.logical_patch_version,
        to_logical_patch_version: to.logical_patch_version,
        base_manifest_changed,
        target_manifest_changed,
        default_locale_changed,
        audit_status_changed,
        layer_delta_changes,
        entry_delta_changes,
        policy_delta_changes,
        contract_delta_changes,
        diff_blake3_hex,
    })
}

fn diff_keyed_slice<T: PartialEq>(
    from: &[T],
    to: &[T],
    key_fn: impl Fn(&T) -> String,
    op_fn: impl Fn(&T) -> ModI18nOverlayDeltaOpKind,
) -> Vec<ModI18nOverlayDeltaPatchDiffEntry> {
    let from_map: BTreeMap<String, &T> = from.iter().map(|item| (key_fn(item), item)).collect();
    let to_map: BTreeMap<String, &T> = to.iter().map(|item| (key_fn(item), item)).collect();
    let mut keys = BTreeSet::new();
    for k in from_map.keys() {
        keys.insert(k.clone());
    }
    for k in to_map.keys() {
        keys.insert(k.clone());
    }
    let mut changes = Vec::new();
    for key in keys {
        match (from_map.get(&key), to_map.get(&key)) {
            (None, Some(t)) => changes.push(ModI18nOverlayDeltaPatchDiffEntry {
                key,
                change: ModI18nOverlayDeltaPatchDiffChangeKind::Added,
                from_op: None,
                to_op: Some(op_fn(t)),
            }),
            (Some(f), None) => changes.push(ModI18nOverlayDeltaPatchDiffEntry {
                key,
                change: ModI18nOverlayDeltaPatchDiffChangeKind::Removed,
                from_op: Some(op_fn(f)),
                to_op: None,
            }),
            (Some(f), Some(t)) if *f != *t => changes.push(ModI18nOverlayDeltaPatchDiffEntry {
                key,
                change: ModI18nOverlayDeltaPatchDiffChangeKind::Modified,
                from_op: Some(op_fn(f)),
                to_op: Some(op_fn(t)),
            }),
            _ => {}
        }
    }
    changes
}

// ============================================================================
// CLI 输出格式、选项与报告数据结构
// ============================================================================

/// CLI 报告输出格式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ModI18nOverlayDeltaPatchStoreOutputFormat {
    /// 人类可读确定性纯文本格式。
    #[default]
    Text,
    /// 规范键序 JSON 格式。
    Json,
    /// 规范 LF 结尾 RON 格式。
    Ron,
}

impl ModI18nOverlayDeltaPatchStoreOutputFormat {
    /// 返回小写稳定名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    /// 解析 `--format` 参数值。
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "unsupported format `{other}` (expected `text`, `json`, or `ron`)"
            )),
        }
    }
}

/// 单个快照文件的离线校验状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModI18nOverlayDeltaPatchStoreIntegrityStatus {
    /// 完整有效。
    Ok,
    /// 缺失。
    Missing,
    /// 损坏或篡改。
    Corrupted,
}

impl ModI18nOverlayDeltaPatchStoreIntegrityStatus {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Missing => "missing",
            Self::Corrupted => "corrupted",
        }
    }
}

/// 历史快照条目巡检视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreHistoryItem {
    /// 历史文件名。
    pub file_name: String,
    /// 从文件名解析的序号（非法命名时为 `None`）。
    pub file_sequence: Option<u64>,
    /// 完整性状态。
    pub status: ModI18nOverlayDeltaPatchStoreIntegrityStatus,
    /// 有效快照摘要。
    pub summary: Option<ModI18nOverlayDeltaPatchSummary>,
    /// 错误说明（正常时为 `None`）。
    pub error: Option<String>,
}

/// 单文件离线校验结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreFileCheck {
    /// 文件角色（`active`、`backup`、`history`）。
    pub role: String,
    /// 相对或标准文件名。
    pub file_name: String,
    /// 完整性状态。
    pub status: ModI18nOverlayDeltaPatchStoreIntegrityStatus,
    /// 快照序号（有效时为 `Some`）。
    pub snapshot_seq: Option<u64>,
    /// 补丁标识符（有效时为 `Some`）。
    pub patch_id: Option<String>,
    /// 业务载荷摘要（有效时为 `Some`）。
    pub payload_blake3_hex: Option<String>,
    /// 信封整体摘要（有效时为 `Some`）。
    pub content_blake3_hex: Option<String>,
    /// 错误说明（正常时为 `None`）。
    pub error: Option<String>,
}

/// `inspect` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreInspectOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 输出格式。
    pub format: ModI18nOverlayDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `inspect` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreInspectReport {
    /// 规范化存储目录字符串。
    pub store_dir: String,
    /// 活跃快照完整性状态。
    pub active_status: ModI18nOverlayDeltaPatchStoreIntegrityStatus,
    /// 活跃快照摘要（有效时为 `Some`）。
    pub active_summary: Option<ModI18nOverlayDeltaPatchSummary>,
    /// 活跃快照错误信息。
    pub active_error: Option<String>,
    /// 备份快照完整性状态。
    pub backup_status: ModI18nOverlayDeltaPatchStoreIntegrityStatus,
    /// 备份快照摘要（有效时为 `Some`）。
    pub backup_summary: Option<ModI18nOverlayDeltaPatchSummary>,
    /// 备份快照错误信息。
    pub backup_error: Option<String>,
    /// 历史快照条目列表（按文件名升序）。
    pub history_items: Vec<ModI18nOverlayDeltaPatchStoreHistoryItem>,
    /// 隔离区文件名列表（升序）。
    pub quarantine_files: Vec<String>,
    /// 残留 `.tmp` 临时文件列表（升序）。
    pub leftover_tmp_files: Vec<String>,
    /// 报告确定性 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `verify` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreVerifyOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 严格模式：存在隔离区文件或 `.tmp` 残留时失败。
    pub strict: bool,
    /// 仅校验指定序号历史快照（`None` 表示全量校验）。
    pub target_seq: Option<u64>,
    /// 输出格式。
    pub format: ModI18nOverlayDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `verify` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreVerifyReport {
    /// 规范化存储目录字符串。
    pub store_dir: String,
    /// 是否启用严格模式。
    pub strict: bool,
    /// 目标序号（全量校验时为 `None`）。
    pub target_seq: Option<u64>,
    /// 整体校验是否通过。
    pub passed: bool,
    /// 各文件校验结果列表。
    pub checks: Vec<ModI18nOverlayDeltaPatchStoreFileCheck>,
    /// 隔离区文件列表。
    pub quarantine_files: Vec<String>,
    /// 残留 `.tmp` 文件列表。
    pub leftover_tmp_files: Vec<String>,
    /// 失败原因列表。
    pub issues: Vec<String>,
    /// 报告确定性 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `diff` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreDiffOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 源快照序号。
    pub from_seq: u64,
    /// 目标快照序号。
    pub to_seq: u64,
    /// 存在任何差异时以退出码 `124` 失败。
    pub fail_on_change: bool,
    /// 存在移除类差异项时以退出码 `124` 失败。
    pub fail_on_removed: bool,
    /// 目标补丁存在锁定策略降级时以退出码 `124` 失败。
    pub fail_on_policy_downgrade: bool,
    /// 存在占位符契约差异时以退出码 `124` 失败。
    pub fail_on_contract_change: bool,
    /// 预检审计状态退化（例如 `Clean -> Warning/Blocked`）时以退出码 `124` 失败。
    pub fail_on_audit_regression: bool,
    /// 目标补丁预检状态为 `Blocked` 时以退出码 `124` 失败。
    pub fail_on_blocked: bool,
    /// 输出格式。
    pub format: ModI18nOverlayDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `diff` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreDiffReport {
    /// 规范化存储目录字符串。
    pub store_dir: String,
    /// 结构化差异结果。
    pub diff: ModI18nOverlayDeltaPatchDiff,
    /// 源补丁预检审计状态。
    pub from_audit_status: ModI18nOverlayDeltaAuditStatus,
    /// 目标补丁预检审计状态。
    pub to_audit_status: ModI18nOverlayDeltaAuditStatus,
    /// 目标补丁中的策略降级数量。
    pub to_policy_downgrades: u64,
    /// 门禁是否全部通过。
    pub passed: bool,
    /// 触发的门禁违规列表。
    pub violations: Vec<String>,
    /// 报告确定性 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `audit` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreAuditOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 要求所有快照预检状态均为 `Clean`。
    pub require_clean: bool,
    /// 存在 `Blocked` 状态快照时判违规。
    pub fail_on_blocked: bool,
    /// 存在 `Warning` 或 `Blocked` 状态快照时判违规。
    pub fail_on_warnings: bool,
    /// 禁止任何锁定策略降级增量。
    pub disallow_policy_downgrade: bool,
    /// 禁止任何占位符契约变更增量。
    pub disallow_contract_change: bool,
    /// 禁止清单标识符变更。
    pub disallow_manifest_id_change: bool,
    /// 禁止默认语种变更。
    pub disallow_default_locale_change: bool,
    /// 单份快照允许的最大预检发现数上限。
    pub max_findings: Option<usize>,
    /// 单份快照允许的最大总增量条目数上限。
    pub max_total_deltas: Option<u64>,
    /// 输出格式。
    pub format: ModI18nOverlayDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `audit` 相邻快照跃迁记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreAuditTransition {
    /// 前一快照序号。
    pub from_seq: u64,
    /// 后一快照序号。
    pub to_seq: u64,
    /// 逻辑补丁版本号是否单调不降。
    pub logical_version_monotonic: bool,
    /// 差异报告 BLAKE3 摘要。
    pub diff_blake3_hex: String,
    /// 预检审计状态是否退化。
    pub audit_regressed: bool,
}

/// `audit` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreAuditReport {
    /// 规范化存储目录字符串。
    pub store_dir: String,
    /// 被审计的历史快照数量。
    pub audited_snapshot_count: usize,
    /// 活跃快照序号（存在且有效时为 `Some`）。
    pub active_seq: Option<u64>,
    /// 相邻快照跃迁列表。
    pub transitions: Vec<ModI18nOverlayDeltaPatchStoreAuditTransition>,
    /// 审计是否全部通过。
    pub passed: bool,
    /// 违规详情列表。
    pub violations: Vec<String>,
    /// 报告确定性 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `prune` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStorePruneOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 最大保留历史快照数（`1..=256`）。
    pub max_history: usize,
    /// 最大保留隔离区文件数（`0..=256`）。
    pub max_quarantine: usize,
    /// 是否清理残留 `.tmp` 临时文件。
    pub clean_tmp: bool,
    /// 仅预演不实际删除磁盘文件。
    pub dry_run: bool,
    /// 输出格式。
    pub format: ModI18nOverlayDeltaPatchStoreOutputFormat,
    /// 可选原子输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `prune` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStorePruneReport {
    /// 规范化存储目录字符串。
    pub store_dir: String,
    /// 是否为预演模式。
    pub dry_run: bool,
    /// 配置的最大历史保留数。
    pub max_history: usize,
    /// 配置的最大隔离区保留数。
    pub max_quarantine: usize,
    /// 受保护的当前活跃快照序号（存在时为 `Some`）。
    pub protected_active_seq: Option<u64>,
    /// 已裁剪（或预演待裁剪）的历史文件名列表。
    pub pruned_history_files: Vec<String>,
    /// 已裁剪（或预演待裁剪）的隔离区文件名列表。
    pub pruned_quarantine_files: Vec<String>,
    /// 已清理（或预演待清理）的 `.tmp` 文件列表。
    pub cleaned_tmp_files: Vec<String>,
    /// 保留的历史快照数量。
    pub remaining_history_count: usize,
    /// 保留的隔离区文件数量。
    pub remaining_quarantine_count: usize,
    /// 报告确定性 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

// ============================================================================
// 公开校验、命名与快照持久化工具函数
// ============================================================================

/// 生成规范历史快照文件名（`seq_{sequence:020}.mod_i18n_overlay_patch.ron`）。
#[must_use]
pub fn mod_i18n_overlay_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{MOD_I18N_OVERLAY_DELTA_PATCH_FILE_EXTENSION}")
}

/// 从历史快照文件名解析逻辑序号。
#[must_use]
pub fn parse_mod_i18n_overlay_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix("seq_")?;
    let digits = rest.strip_suffix(MOD_I18N_OVERLAY_DELTA_PATCH_FILE_EXTENSION)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().filter(|&seq| seq >= 1)
}

/// 校验并规范化补丁唯一标识符（2..=64 字符，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`，禁止 `..`）。
pub fn validate_mod_i18n_overlay_delta_patch_id(raw: &str) -> Result<String, String> {
    if raw.len() < MOD_I18N_OVERLAY_DELTA_PATCH_MIN_PATCH_ID_LEN
        || raw.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PATCH_ID_LEN
    {
        return Err(format!(
            "patch_id `{raw}` length must be in {MOD_I18N_OVERLAY_DELTA_PATCH_MIN_PATCH_ID_LEN}..={MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PATCH_ID_LEN}"
        ));
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "patch_id `{raw}` must start with lowercase ASCII letter or digit"
        ));
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')) {
            return Err(format!(
                "patch_id `{raw}` only allows lowercase ASCII letters, digits, '.', '_', '-'"
            ));
        }
    }
    if raw.contains("..") {
        return Err(format!(
            "patch_id `{raw}` must not contain consecutive dots `..`"
        ));
    }
    Ok(raw.to_owned())
}

/// 校验覆写清单标识符格式（2..=64 字符，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_mod_i18n_overlay_manifest_id(field: &str, value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() < MANIFEST_ID_MIN_LEN || bytes.len() > MANIFEST_ID_MAX_LEN {
        return Err(format!(
            "{field} `{value}` length must be within {MANIFEST_ID_MIN_LEN}..={MANIFEST_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "{field} `{value}` must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "{field} `{value}` contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

/// 校验 Mod 标识符格式（2..=64 字符，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`，禁止 `..`）。
pub fn validate_mod_i18n_overlay_mod_id(mod_id: &str) -> Result<(), String> {
    let bytes = mod_id.as_bytes();
    if bytes.len() < MOD_ID_MIN_LEN || bytes.len() > MOD_ID_MAX_LEN {
        return Err(format!(
            "mod_id `{mod_id}` length must be within {MOD_ID_MIN_LEN}..={MOD_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "mod_id `{mod_id}` must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "mod_id `{mod_id}` contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    if mod_id.contains("..") {
        return Err(format!(
            "mod_id `{mod_id}` must not contain consecutive dots `..`"
        ));
    }
    Ok(())
}

/// 校验本地化键名或命名空间格式（2..=128 字符，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`，禁止 `..` 与末尾 `.`）。
pub fn validate_mod_i18n_overlay_key(key: &str) -> Result<(), String> {
    let bytes = key.as_bytes();
    if bytes.len() < MESSAGE_KEY_MIN_LEN || bytes.len() > MESSAGE_KEY_MAX_LEN {
        return Err(format!(
            "message key `{key}` length must be within {MESSAGE_KEY_MIN_LEN}..={MESSAGE_KEY_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "message key `{key}` must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "message key `{key}` contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    if key.contains("..") || key.ends_with('.') {
        return Err(format!(
            "message key `{key}` must not contain consecutive dots `..` or trailing `.`"
        ));
    }
    Ok(())
}

/// 将补丁快照编码为规范 LF 结尾 RON 文本。
pub fn to_canonical_mod_i18n_overlay_delta_patch_ron(
    snapshot: &ModI18nOverlayDeltaPatchSnapshot,
) -> Result<String, String> {
    snapshot.validate()?;
    let mut out = String::new();
    write_snapshot_ron(snapshot, &mut out);
    if out.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "ron_payload_bytes {} exceeds max {MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            out.len()
        ));
    }
    Ok(out)
}

/// 严格解析并校验 RON 或 JSON 格式的 Mod 本地化覆写层增量补丁快照字符串。
pub fn parse_mod_i18n_overlay_delta_patch_snapshot_str(
    input: &str,
    context: &str,
) -> Result<ModI18nOverlayDeltaPatchSnapshot, String> {
    if input.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "{context}: payload size {} exceeds max {MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let trimmed = input.trim_start_matches('\u{feff}').trim();
    let snapshot = if trimmed.starts_with('{') {
        let parsed = ParsedJson::parse(trimmed)
            .map_err(|e| format!("{context}: invalid JSON snapshot: {e}"))?;
        decode_snapshot_from_json(&parsed, context)?
    } else {
        let mut parser = RonParser::new(trimmed, context);
        let val = parser.parse_value(0)?;
        parser.skip_ws_and_comments()?;
        if parser.pos < parser.src.len() {
            return Err(parser.err("unexpected trailing tokens after RON root value"));
        }
        decode_snapshot_from_ron(&val, context)?
    };
    snapshot.validate()?;
    Ok(snapshot)
}

/// 以原子方式将补丁快照写入存储目录（更新活跃快照、`.bak` 热备及对应历史序号文件）。
pub fn save_mod_i18n_overlay_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &ModI18nOverlayDeltaPatchSnapshot,
) -> Result<PathBuf, String> {
    snapshot.validate()?;
    let history_dir = store_dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&history_dir)
        .map_err(|e| format!("create history dir `{}`: {e}", history_dir.display()))?;
    fs::create_dir_all(&quarantine_dir)
        .map_err(|e| format!("create quarantine dir `{}`: {e}", quarantine_dir.display()))?;

    let encoded = to_canonical_mod_i18n_overlay_delta_patch_ron(snapshot)?;
    let bytes = encoded.as_bytes();

    let active_path = store_dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let existing = fs::read(&active_path)
            .map_err(|e| format!("read existing active `{}`: {e}", active_path.display()))?;
        let backup_path = backup_path_for(&active_path);
        atomic_write_bytes(&backup_path, &existing)?;
    }

    let history_path = history_dir.join(mod_i18n_overlay_delta_patch_history_file_name(
        snapshot.snapshot_seq,
    ));
    atomic_write_bytes(&history_path, bytes)?;
    atomic_write_bytes(&active_path, bytes)?;
    Ok(history_path)
}

// ============================================================================
// 五大离线核心子操作实现
// ============================================================================

/// 执行 `inspect` 子命令：离线巡检存储目录的活跃/备份/历史/隔离区与残留临时文件。
pub fn inspect_mod_i18n_overlay_delta_patch_store_cli(
    options: &ModI18nOverlayDeltaPatchStoreInspectOptions,
) -> Result<ModI18nOverlayDeltaPatchStoreInspectReport, HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_str = normalize_path_display(&options.store_dir);

    let active_path = options
        .store_dir
        .join(MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME);
    let (active_status, active_summary, active_error) = inspect_single_snapshot(&active_path);

    let backup_path = backup_path_for(&active_path);
    let (backup_status, backup_summary, backup_error) = inspect_single_snapshot(&backup_path);

    let history_dir = options
        .store_dir
        .join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME);
    let history_files = list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            options.format,
        )
    })?;
    let mut history_items = Vec::new();
    for path in history_files {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        if file_name.ends_with(MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX) {
            continue;
        }
        let file_sequence = parse_mod_i18n_overlay_delta_patch_history_sequence(&file_name);
        let (status, summary, error) = match read_and_validate_snapshot(&path) {
            Ok(snap) => {
                if let Some(expected_seq) = file_sequence {
                    if snap.snapshot_seq != expected_seq {
                        (
                            ModI18nOverlayDeltaPatchStoreIntegrityStatus::Corrupted,
                            None,
                            Some(format!(
                                "history file `{file_name}` sequence mismatch: filename seq={expected_seq}, snapshot_seq={}",
                                snap.snapshot_seq
                            )),
                        )
                    } else {
                        (
                            ModI18nOverlayDeltaPatchStoreIntegrityStatus::Ok,
                            Some(snap.summary()),
                            None,
                        )
                    }
                } else {
                    (
                        ModI18nOverlayDeltaPatchStoreIntegrityStatus::Corrupted,
                        None,
                        Some(format!("unexpected history file name `{file_name}`")),
                    )
                }
            }
            Err(err) => (
                ModI18nOverlayDeltaPatchStoreIntegrityStatus::Corrupted,
                None,
                Some(err),
            ),
        };
        history_items.push(ModI18nOverlayDeltaPatchStoreHistoryItem {
            file_name,
            file_sequence,
            status,
            summary,
            error,
        });
    }

    let quarantine_files = list_quarantine_file_names(&options.store_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            options.format,
        )
    })?;
    let leftover_tmp_files = list_leftover_tmp_files(&options.store_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            options.format,
        )
    })?;

    let mut report = ModI18nOverlayDeltaPatchStoreInspectReport {
        store_dir: store_dir_str,
        active_status,
        active_summary,
        active_error,
        backup_status,
        backup_summary,
        backup_error,
        history_items,
        quarantine_files,
        leftover_tmp_files,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_inspect_report_digest(&report);
    let rendered = render_inspect_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;
    Ok(report)
}

/// 执行 `verify` 子命令：全量或按序号离线完整性校验，支持 `--strict` 严苛残留检查。
pub fn verify_mod_i18n_overlay_delta_patch_store_cli(
    options: &ModI18nOverlayDeltaPatchStoreVerifyOptions,
) -> Result<ModI18nOverlayDeltaPatchStoreVerifyReport, HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_str = normalize_path_display(&options.store_dir);

    let mut checks = Vec::new();
    let mut issues = Vec::new();

    if let Some(seq) = options.target_seq {
        if seq == 0 {
            return Err(make_io_or_format_error(
                "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_INVALID_SEQUENCE",
                "target --seq must be >= 1",
                options.format,
            ));
        }
        let file_name = mod_i18n_overlay_delta_patch_history_file_name(seq);
        let path = options
            .store_dir
            .join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(&file_name);
        if !path.is_file() {
            return Err(make_io_or_format_error(
                "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_SEQUENCE_NOT_FOUND",
                &format!("history snapshot seq={seq} not found (`{file_name}`)"),
                options.format,
            ));
        }
        let check = check_snapshot_file("history", &file_name, &path, Some(seq));
        if let Some(err) = check.error.as_ref() {
            issues.push(format!("history/{file_name}: {err}"));
        }
        checks.push(check);
    } else {
        let active_path = options
            .store_dir
            .join(MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME);
        let active_check = check_snapshot_file(
            "active",
            MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME,
            &active_path,
            None,
        );
        if active_check.status != ModI18nOverlayDeltaPatchStoreIntegrityStatus::Ok {
            let reason = active_check
                .error
                .clone()
                .unwrap_or_else(|| String::from("active snapshot missing"));
            issues.push(format!("active: {reason}"));
        }
        let active_seq_and_digest = match (
            active_check.snapshot_seq,
            active_check.content_blake3_hex.as_ref(),
        ) {
            (Some(seq), Some(digest)) => Some((seq, digest.clone())),
            _ => None,
        };
        checks.push(active_check);

        let backup_path = backup_path_for(&active_path);
        if backup_path.exists() {
            let backup_name = format!(
                "{MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME}{MOD_I18N_OVERLAY_DELTA_PATCH_BACKUP_SUFFIX}"
            );
            let backup_check = check_snapshot_file("backup", &backup_name, &backup_path, None);
            if let Some(err) = backup_check.error.as_ref() {
                issues.push(format!("backup: {err}"));
            }
            checks.push(backup_check);
        }

        let history_dir = options
            .store_dir
            .join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME);
        let history_files = list_sorted_files(&history_dir).map_err(|e| {
            make_io_or_format_error(
                "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_ERROR",
                &e,
                options.format,
            )
        })?;
        let mut active_history_matched = false;
        for path in history_files {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_owned();
            if file_name.ends_with(MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX) {
                continue;
            }
            let expected_seq = parse_mod_i18n_overlay_delta_patch_history_sequence(&file_name);
            let check = if expected_seq.is_none() {
                ModI18nOverlayDeltaPatchStoreFileCheck {
                    role: String::from("history"),
                    file_name: file_name.clone(),
                    status: ModI18nOverlayDeltaPatchStoreIntegrityStatus::Corrupted,
                    snapshot_seq: None,
                    patch_id: None,
                    payload_blake3_hex: None,
                    content_blake3_hex: None,
                    error: Some(format!("unexpected history file name `{file_name}`")),
                }
            } else {
                check_snapshot_file("history", &file_name, &path, expected_seq)
            };
            if let Some(err) = check.error.as_ref() {
                issues.push(format!("history/{file_name}: {err}"));
            }
            if let (Some((aseq, adigest)), Some(hseq), Some(hdigest)) = (
                active_seq_and_digest.as_ref(),
                check.snapshot_seq,
                check.content_blake3_hex.as_ref(),
            ) && *aseq == hseq
            {
                active_history_matched = true;
                if adigest != hdigest {
                    issues.push(format!(
                        "active seq={aseq} content_blake3_hex `{adigest}` diverges from history `{hdigest}`"
                    ));
                }
            }
            checks.push(check);
        }
        if let Some((aseq, _)) = active_seq_and_digest
            && !active_history_matched
        {
            issues.push(format!(
                "active snapshot seq={aseq} has no matching history record"
            ));
        }
    }

    let quarantine_files = list_quarantine_file_names(&options.store_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            options.format,
        )
    })?;
    let leftover_tmp_files = list_leftover_tmp_files(&options.store_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            options.format,
        )
    })?;

    if options.strict {
        if !quarantine_files.is_empty() {
            issues.push(format!(
                "strict mode rejected {} quarantine file(s): {}",
                quarantine_files.len(),
                quarantine_files.join(", ")
            ));
        }
        if !leftover_tmp_files.is_empty() {
            issues.push(format!(
                "strict mode rejected {} leftover .tmp file(s): {}",
                leftover_tmp_files.len(),
                leftover_tmp_files.join(", ")
            ));
        }
    }

    let passed = issues.is_empty();
    let mut report = ModI18nOverlayDeltaPatchStoreVerifyReport {
        store_dir: store_dir_str,
        strict: options.strict,
        target_seq: options.target_seq,
        passed,
        checks,
        quarantine_files,
        leftover_tmp_files,
        issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_verify_report_digest(&report);
    let rendered = render_verify_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;

    if !report.passed {
        return Err(HubError::ModI18nOverlayDeltaPatchStoreVerifyFailed {
            code: "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok(report)
}

/// 执行 `diff` 子命令：比较两个历史序号补丁快照并校验差异门禁。
pub fn diff_mod_i18n_overlay_delta_patch_store_cli(
    options: &ModI18nOverlayDeltaPatchStoreDiffOptions,
) -> Result<ModI18nOverlayDeltaPatchStoreDiffReport, HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    if options.from_seq == 0 || options.to_seq == 0 {
        return Err(make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_INVALID_SEQUENCE",
            "--from and --to sequences must be >= 1",
            options.format,
        ));
    }

    let from_snap = load_sequence_snapshot(&options.store_dir, options.from_seq, options.format)?;
    let to_snap = load_sequence_snapshot(&options.store_dir, options.to_seq, options.format)?;
    let diff = compute_mod_i18n_overlay_delta_patch_diff(&from_snap, &to_snap).map_err(|e| {
        make_verify_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_DIFF_VERIFY_FAILED",
            &e,
            options.format,
        )
    })?;

    let to_policy_downgrades = to_snap
        .policy_deltas
        .iter()
        .filter(|d| d.is_policy_downgrade())
        .count() as u64;
    let removed_count = diff
        .layer_delta_changes
        .iter()
        .chain(diff.entry_delta_changes.iter())
        .chain(diff.policy_delta_changes.iter())
        .chain(diff.contract_delta_changes.iter())
        .filter(|e| e.change == ModI18nOverlayDeltaPatchDiffChangeKind::Removed)
        .count();

    let mut violations = Vec::new();
    if options.fail_on_change && !diff.is_empty() {
        violations.push(format!(
            "diff gate `--fail-on-change` triggered: seq={} -> seq={} contains payload changes (diff={})",
            options.from_seq, options.to_seq, diff.diff_blake3_hex
        ));
    }
    if options.fail_on_removed && removed_count > 0 {
        violations.push(format!(
            "diff gate `--fail-on-removed` triggered: {removed_count} delta item(s) removed"
        ));
    }
    if options.fail_on_policy_downgrade && to_policy_downgrades > 0 {
        violations.push(format!(
            "diff gate `--fail-on-policy-downgrade` triggered: target seq={} has {to_policy_downgrades} policy downgrade(s)",
            options.to_seq
        ));
    }
    if options.fail_on_contract_change && !diff.contract_delta_changes.is_empty() {
        violations.push(format!(
            "diff gate `--fail-on-contract-change` triggered: {} placeholder contract delta change(s)",
            diff.contract_delta_changes.len()
        ));
    }
    if options.fail_on_audit_regression
        && to_snap.preflight_audit.status > from_snap.preflight_audit.status
    {
        violations.push(format!(
            "diff gate `--fail-on-audit-regression` triggered: audit status regressed from {} to {}",
            from_snap.preflight_audit.status.as_str(),
            to_snap.preflight_audit.status.as_str()
        ));
    }
    if options.fail_on_blocked
        && to_snap.preflight_audit.status == ModI18nOverlayDeltaAuditStatus::Blocked
    {
        violations.push(format!(
            "diff gate `--fail-on-blocked` triggered: target seq={} preflight audit is Blocked",
            options.to_seq
        ));
    }

    let passed = violations.is_empty();
    let mut report = ModI18nOverlayDeltaPatchStoreDiffReport {
        store_dir: normalize_path_display(&options.store_dir),
        diff,
        from_audit_status: from_snap.preflight_audit.status,
        to_audit_status: to_snap.preflight_audit.status,
        to_policy_downgrades,
        passed,
        violations,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);
    let rendered = render_diff_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;

    if !report.passed {
        return Err(HubError::ModI18nOverlayDeltaPatchStoreAuditViolation {
            code: "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_DIFF_GATE_VIOLATION",
            report: rendered,
        });
    }
    Ok(report)
}

/// 执行 `audit` 子命令：全量历史时间线与活跃快照的离线合规审计。
pub fn audit_mod_i18n_overlay_delta_patch_store_cli(
    options: &ModI18nOverlayDeltaPatchStoreAuditOptions,
) -> Result<ModI18nOverlayDeltaPatchStoreAuditReport, HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;

    let active_path = options
        .store_dir
        .join(MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active_snap = if active_path.is_file() {
        Some(read_and_validate_snapshot(&active_path).map_err(|e| {
            make_verify_error(
                "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_ACTIVE_CORRUPTED",
                &e,
                options.format,
            )
        })?)
    } else {
        None
    };

    let history_dir = options
        .store_dir
        .join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME);
    let history_files = list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            options.format,
        )
    })?;

    let mut snapshots = Vec::new();
    for path in history_files {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if file_name.ends_with(MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX) {
            continue;
        }
        let Some(expected_seq) = parse_mod_i18n_overlay_delta_patch_history_sequence(file_name)
        else {
            return Err(make_verify_error(
                "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_HISTORY_CORRUPTED",
                &format!("unexpected history file name `{file_name}`"),
                options.format,
            ));
        };
        let snap = read_and_validate_snapshot(&path).map_err(|e| {
            make_verify_error(
                "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_HISTORY_CORRUPTED",
                &format!("history/{file_name}: {e}"),
                options.format,
            )
        })?;
        if snap.snapshot_seq != expected_seq {
            return Err(make_verify_error(
                "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_HISTORY_CORRUPTED",
                &format!(
                    "history/{file_name}: filename seq={expected_seq} != snapshot_seq={}",
                    snap.snapshot_seq
                ),
                options.format,
            ));
        }
        snapshots.push(snap);
    }

    if snapshots.is_empty() {
        return Err(make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_EMPTY_HISTORY",
            "no history snapshots found to audit",
            options.format,
        ));
    }

    let mut violations = Vec::new();
    let mut transitions = Vec::new();

    for snap in &snapshots {
        let seq = snap.snapshot_seq;
        let status = snap.preflight_audit.status;
        if options.require_clean && status != ModI18nOverlayDeltaAuditStatus::Clean {
            violations.push(format!(
                "seq={seq} (`{}`): `--require-clean` violated (status={})",
                snap.patch_id,
                status.as_str()
            ));
        }
        if options.fail_on_blocked && status == ModI18nOverlayDeltaAuditStatus::Blocked {
            violations.push(format!(
                "seq={seq} (`{}`): `--fail-on-blocked` violated (status=Blocked)",
                snap.patch_id
            ));
        }
        if options.fail_on_warnings && status >= ModI18nOverlayDeltaAuditStatus::Warning {
            violations.push(format!(
                "seq={seq} (`{}`): `--fail-on-warnings` violated (status={})",
                snap.patch_id,
                status.as_str()
            ));
        }
        if options.disallow_policy_downgrade {
            let downgrades: Vec<String> = snap
                .policy_deltas
                .iter()
                .filter(|d| d.is_policy_downgrade())
                .map(ModI18nOverlayPolicyDelta::composite_key)
                .collect();
            if !downgrades.is_empty() {
                violations.push(format!(
                    "seq={seq} (`{}`): `--disallow-policy-downgrade` violated on {}",
                    snap.patch_id,
                    downgrades.join(", ")
                ));
            }
        }
        if options.disallow_contract_change && !snap.contract_deltas.is_empty() {
            violations.push(format!(
                "seq={seq} (`{}`): `--disallow-contract-change` violated ({} contract delta(s))",
                snap.patch_id,
                snap.contract_deltas.len()
            ));
        }
        if options.disallow_manifest_id_change && snap.stats.manifest_id_changed {
            violations.push(format!(
                "seq={seq} (`{}`): `--disallow-manifest-id-change` violated (`{}` -> `{}`)",
                snap.patch_id, snap.base_manifest_id, snap.target_manifest_id
            ));
        }
        if options.disallow_default_locale_change && snap.stats.default_locale_changed {
            violations.push(format!(
                "seq={seq} (`{}`): `--disallow-default-locale-change` violated (`{}` -> `{}`)",
                snap.patch_id, snap.base_default_locale, snap.target_default_locale
            ));
        }
        if let Some(max_findings) = options.max_findings
            && snap.preflight_audit.findings.len() > max_findings
        {
            violations.push(format!(
                "seq={seq} (`{}`): findings count {} exceeds `--max-findings` {max_findings}",
                snap.patch_id,
                snap.preflight_audit.findings.len()
            ));
        }
        if let Some(max_total) = options.max_total_deltas
            && snap.stats.total_delta_count() > max_total
        {
            violations.push(format!(
                "seq={seq} (`{}`): total_deltas {} exceeds `--max-total-deltas` {max_total}",
                snap.patch_id,
                snap.stats.total_delta_count()
            ));
        }
    }

    for pair in snapshots.windows(2) {
        let prev = &pair[0];
        let next = &pair[1];
        let diff = compute_mod_i18n_overlay_delta_patch_diff(prev, next).map_err(|e| {
            make_verify_error(
                "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_DIFF_FAILED",
                &e,
                options.format,
            )
        })?;
        let logical_version_monotonic = next.logical_patch_version >= prev.logical_patch_version;
        let audit_regressed = next.preflight_audit.status > prev.preflight_audit.status;
        if !logical_version_monotonic {
            violations.push(format!(
                "transition seq={} -> seq={}: logical_patch_version regressed ({} -> {})",
                prev.snapshot_seq,
                next.snapshot_seq,
                prev.logical_patch_version,
                next.logical_patch_version
            ));
        }
        transitions.push(ModI18nOverlayDeltaPatchStoreAuditTransition {
            from_seq: prev.snapshot_seq,
            to_seq: next.snapshot_seq,
            logical_version_monotonic,
            diff_blake3_hex: diff.diff_blake3_hex,
            audit_regressed,
        });
    }

    let passed = violations.is_empty();
    let mut report = ModI18nOverlayDeltaPatchStoreAuditReport {
        store_dir: normalize_path_display(&options.store_dir),
        audited_snapshot_count: snapshots.len(),
        active_seq: active_snap.as_ref().map(|s| s.snapshot_seq),
        transitions,
        passed,
        violations,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_audit_report_digest(&report);
    let rendered = render_audit_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;

    if !report.passed {
        return Err(HubError::ModI18nOverlayDeltaPatchStoreAuditViolation {
            code: "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION",
            report: rendered,
        });
    }
    Ok(report)
}

/// 执行 `prune` 子命令：按上限安全裁剪最旧历史与隔离区文件（保护当前活跃快照），支持 `--clean-tmp` 与 `--dry-run`。
pub fn prune_mod_i18n_overlay_delta_patch_store_cli(
    options: &ModI18nOverlayDeltaPatchStorePruneOptions,
) -> Result<ModI18nOverlayDeltaPatchStorePruneReport, HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    if options.max_history == 0
        || options.max_history > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "--max-history must be in 1..={MOD_I18N_OVERLAY_DELTA_PATCH_MAX_HISTORY_LIMIT} (got {})",
                options.max_history
            ),
            options.format,
        ));
    }
    if options.max_quarantine > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
        return Err(make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "--max-quarantine must be in 0..={MOD_I18N_OVERLAY_DELTA_PATCH_MAX_QUARANTINE_LIMIT} (got {})",
                options.max_quarantine
            ),
            options.format,
        ));
    }

    let active_path = options
        .store_dir
        .join(MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME);
    let protected_active_seq = if active_path.is_file() {
        read_and_validate_snapshot(&active_path)
            .ok()
            .map(|s| s.snapshot_seq)
    } else {
        None
    };

    let history_dir = options
        .store_dir
        .join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME);
    let history_files: Vec<(String, PathBuf, Option<u64>)> = list_sorted_files(&history_dir)
        .map_err(|e| {
            make_io_or_format_error(
                "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_ERROR",
                &e,
                options.format,
            )
        })?
        .into_iter()
        .filter_map(|path| {
            let name = path.file_name()?.to_str()?.to_owned();
            if name.ends_with(MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX) {
                return None;
            }
            let seq = parse_mod_i18n_overlay_delta_patch_history_sequence(&name);
            Some((name, path, seq))
        })
        .collect();

    let mut pruned_history_files = Vec::new();
    let total_history = history_files.len();
    if total_history > options.max_history {
        let mut to_remove = total_history - options.max_history;
        for (name, path, seq) in &history_files {
            if to_remove == 0 {
                break;
            }
            if protected_active_seq.is_some() && *seq == protected_active_seq {
                continue;
            }
            if !options.dry_run {
                fs::remove_file(path).map_err(|e| {
                    make_io_or_format_error(
                        "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_PRUNE_IO_ERROR",
                        &format!("remove history file `{}`: {e}", path.display()),
                        options.format,
                    )
                })?;
            }
            pruned_history_files.push(name.clone());
            to_remove -= 1;
        }
    }
    let remaining_history_count = total_history.saturating_sub(pruned_history_files.len());

    let quarantine_dir = options
        .store_dir
        .join(MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let quarantine_paths: Vec<(String, PathBuf)> = list_sorted_files(&quarantine_dir)
        .map_err(|e| {
            make_io_or_format_error(
                "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_ERROR",
                &e,
                options.format,
            )
        })?
        .into_iter()
        .filter_map(|path| {
            let name = path.file_name()?.to_str()?.to_owned();
            if name.ends_with(MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX) {
                return None;
            }
            Some((name, path))
        })
        .collect();

    let mut pruned_quarantine_files = Vec::new();
    let total_quarantine = quarantine_paths.len();
    if total_quarantine > options.max_quarantine {
        let excess = total_quarantine - options.max_quarantine;
        for (name, path) in quarantine_paths.iter().take(excess) {
            if !options.dry_run {
                fs::remove_file(path).map_err(|e| {
                    make_io_or_format_error(
                        "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_PRUNE_IO_ERROR",
                        &format!("remove quarantine file `{}`: {e}", path.display()),
                        options.format,
                    )
                })?;
            }
            pruned_quarantine_files.push(name.clone());
        }
    }
    let remaining_quarantine_count = total_quarantine.saturating_sub(pruned_quarantine_files.len());

    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        let tmp_entries = list_leftover_tmp_entries(&options.store_dir).map_err(|e| {
            make_io_or_format_error(
                "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_ERROR",
                &e,
                options.format,
            )
        })?;
        for (rel_name, path) in tmp_entries {
            if !options.dry_run {
                fs::remove_file(&path).map_err(|e| {
                    make_io_or_format_error(
                        "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_PRUNE_IO_ERROR",
                        &format!("remove tmp file `{}`: {e}", path.display()),
                        options.format,
                    )
                })?;
            }
            cleaned_tmp_files.push(rel_name);
        }
    }

    let mut report = ModI18nOverlayDeltaPatchStorePruneReport {
        store_dir: normalize_path_display(&options.store_dir),
        dry_run: options.dry_run,
        max_history: options.max_history,
        max_quarantine: options.max_quarantine,
        protected_active_seq,
        pruned_history_files,
        pruned_quarantine_files,
        cleaned_tmp_files,
        remaining_history_count,
        remaining_quarantine_count,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_prune_report_digest(&report);
    let rendered = render_prune_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;
    Ok(report)
}

// ============================================================================
// CLI 帮助文本与子命令参数分发
// ============================================================================

/// 返回 `mod-i18n-overlay-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn mod_i18n_overlay_delta_patch_store_usage_text() -> String {
    [
        "unbound-engine-hub mod-i18n-overlay-delta-patch-store - offline verification, diff, audit, and prune CLI for mod i18n overlay delta patch stores (Spec #297)",
        "",
        "Usage:",
        "  unbound-engine-hub mod-i18n-overlay-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-i18n-overlay-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-i18n-overlay-delta-patch-store diff (<store_dir> | --store <store_dir>) (--from <seq> | --from-seq <seq>) (--to <seq> | --to-seq <seq>) [--fail-on-change] [--fail-on-removed] [--fail-on-policy-downgrade] [--fail-on-contract-change] [--fail-on-audit-regression] [--fail-on-blocked] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-i18n-overlay-delta-patch-store audit (<store_dir> | --store <store_dir>) [--require-clean] [--fail-on-blocked] [--fail-on-warnings] [--disallow-policy-downgrade] [--disallow-contract-change] [--disallow-manifest-id-change] [--disallow-default-locale-change] [--max-findings <usize>] [--max-total-deltas <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-i18n-overlay-delta-patch-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "",
        "Exit codes:",
        "  0   - Success (all checks and policy gates passed)",
        "  123 - Verification failure (corrupted/tampered snapshot, unknown field, float, dual-layer BLAKE3 mismatch, invalid placeholder/delta, or strict residual files)",
        "  124 - Audit violation (compliance policy gate or diff gate failure)",
        "  125 - I/O, missing store/sequence, invalid config, or format error",
    ]
    .join("\n")
}

/// 分发 `unbound-engine-hub mod-i18n-overlay-delta-patch-store` 子命令参数。
pub fn run_mod_i18n_overlay_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    let Some((action, rest)) = args.split_first() else {
        return Ok(mod_i18n_overlay_delta_patch_store_usage_text());
    };
    match action.as_str() {
        "help" | "--help" | "-h" => Ok(mod_i18n_overlay_delta_patch_store_usage_text()),
        "inspect" => run_inspect_args(rest),
        "verify" => run_verify_args(rest),
        "diff" => run_diff_args(rest),
        "audit" => run_audit_args(rest),
        "prune" => run_prune_args(rest),
        other => Err(make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_UNKNOWN_ACTION",
            &format!(
                "unknown action `{other}` for `mod-i18n-overlay-delta-patch-store` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
            detect_requested_format(rest),
        )),
    }
}

fn detect_requested_format(args: &[String]) -> ModI18nOverlayDeltaPatchStoreOutputFormat {
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            return ModI18nOverlayDeltaPatchStoreOutputFormat::Json;
        }
        if arg == "--ron" {
            return ModI18nOverlayDeltaPatchStoreOutputFormat::Ron;
        }
        if arg == "--format"
            && let Some(val) = args.get(idx + 1)
            && let Ok(fmt) = ModI18nOverlayDeltaPatchStoreOutputFormat::parse(val)
        {
            return fmt;
        }
        if let Some(val) = arg.strip_prefix("--format=")
            && let Ok(fmt) = ModI18nOverlayDeltaPatchStoreOutputFormat::parse(val)
        {
            return fmt;
        }
        idx += 1;
    }
    ModI18nOverlayDeltaPatchStoreOutputFormat::Text
}

fn parse_common_flag(
    args: &[String],
    idx: &mut usize,
    store_dir: &mut Option<PathBuf>,
    format: &mut ModI18nOverlayDeltaPatchStoreOutputFormat,
    out_path: &mut Option<PathBuf>,
    err_fmt: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> Result<bool, HubError> {
    let arg = args[*idx].as_str();
    match arg {
        "--store" => {
            let val = consume_flag_value(args, idx, "--store", err_fmt)?;
            *store_dir = Some(PathBuf::from(val));
            Ok(true)
        }
        "--json" => {
            *format = ModI18nOverlayDeltaPatchStoreOutputFormat::Json;
            *idx += 1;
            Ok(true)
        }
        "--ron" => {
            *format = ModI18nOverlayDeltaPatchStoreOutputFormat::Ron;
            *idx += 1;
            Ok(true)
        }
        "--format" => {
            let val = consume_flag_value(args, idx, "--format", err_fmt)?;
            *format = ModI18nOverlayDeltaPatchStoreOutputFormat::parse(val).map_err(|e| {
                make_io_or_format_error(
                    "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_INVALID_FORMAT",
                    &e,
                    err_fmt,
                )
            })?;
            Ok(true)
        }
        "--out" => {
            let val = consume_flag_value(args, idx, "--out", err_fmt)?;
            *out_path = Some(PathBuf::from(val));
            Ok(true)
        }
        other => {
            if let Some(val) = other.strip_prefix("--store=") {
                *store_dir = Some(PathBuf::from(val));
                *idx += 1;
                return Ok(true);
            }
            if let Some(val) = other.strip_prefix("--format=") {
                *format = ModI18nOverlayDeltaPatchStoreOutputFormat::parse(val).map_err(|e| {
                    make_io_or_format_error(
                        "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_INVALID_FORMAT",
                        &e,
                        err_fmt,
                    )
                })?;
                *idx += 1;
                return Ok(true);
            }
            if let Some(val) = other.strip_prefix("--out=") {
                *out_path = Some(PathBuf::from(val));
                *idx += 1;
                return Ok(true);
            }
            if !other.starts_with('-') && store_dir.is_none() {
                *store_dir = Some(PathBuf::from(other));
                *idx += 1;
                return Ok(true);
            }
            Ok(false)
        }
    }
}

fn require_store_dir(
    store_dir: Option<PathBuf>,
    action: &str,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> Result<PathBuf, HubError> {
    store_dir.ok_or_else(|| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_MISSING_STORE_DIR",
            &format!("missing `<store_dir>` or `--store <store_dir>` for `{action}`"),
            format,
        )
    })
}

fn run_inspect_args(args: &[String]) -> Result<String, HubError> {
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "--help" | "-h" | "help"))
    {
        return Ok(mod_i18n_overlay_delta_patch_store_usage_text());
    }
    let err_fmt = detect_requested_format(args);
    let mut store_dir = None;
    let mut format = ModI18nOverlayDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(
            args,
            &mut idx,
            &mut store_dir,
            &mut format,
            &mut out_path,
            err_fmt,
        )? {
            continue;
        }
        return Err(make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_UNKNOWN_FLAG",
            &format!("unknown argument `{}` for `inspect`", args[idx]),
            err_fmt,
        ));
    }
    let store_dir = require_store_dir(store_dir, "inspect", format)?;
    let options = ModI18nOverlayDeltaPatchStoreInspectOptions {
        store_dir,
        format,
        out_path,
    };
    let report = inspect_mod_i18n_overlay_delta_patch_store_cli(&options)?;
    Ok(render_inspect_report(&report, format))
}

fn run_verify_args(args: &[String]) -> Result<String, HubError> {
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "--help" | "-h" | "help"))
    {
        return Ok(mod_i18n_overlay_delta_patch_store_usage_text());
    }
    let err_fmt = detect_requested_format(args);
    let mut store_dir = None;
    let mut format = ModI18nOverlayDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut strict = false;
    let mut target_seq = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(
            args,
            &mut idx,
            &mut store_dir,
            &mut format,
            &mut out_path,
            err_fmt,
        )? {
            continue;
        }
        match args[idx].as_str() {
            "--strict" => {
                strict = true;
                idx += 1;
            }
            "--seq" => {
                let val = consume_flag_value(args, &mut idx, "--seq", err_fmt)?;
                target_seq = Some(parse_u64_flag("--seq", val, err_fmt)?);
            }
            other => {
                if let Some(val) = other.strip_prefix("--seq=") {
                    target_seq = Some(parse_u64_flag("--seq", val, err_fmt)?);
                    idx += 1;
                } else {
                    return Err(make_io_or_format_error(
                        "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                        &format!("unknown argument `{other}` for `verify`"),
                        err_fmt,
                    ));
                }
            }
        }
    }
    let store_dir = require_store_dir(store_dir, "verify", format)?;
    let options = ModI18nOverlayDeltaPatchStoreVerifyOptions {
        store_dir,
        strict,
        target_seq,
        format,
        out_path,
    };
    let report = verify_mod_i18n_overlay_delta_patch_store_cli(&options)?;
    Ok(render_verify_report(&report, format))
}

fn run_diff_args(args: &[String]) -> Result<String, HubError> {
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "--help" | "-h" | "help"))
    {
        return Ok(mod_i18n_overlay_delta_patch_store_usage_text());
    }
    let err_fmt = detect_requested_format(args);
    let mut store_dir = None;
    let mut format = ModI18nOverlayDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut from_seq = None;
    let mut to_seq = None;
    let mut fail_on_change = false;
    let mut fail_on_removed = false;
    let mut fail_on_policy_downgrade = false;
    let mut fail_on_contract_change = false;
    let mut fail_on_audit_regression = false;
    let mut fail_on_blocked = false;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(
            args,
            &mut idx,
            &mut store_dir,
            &mut format,
            &mut out_path,
            err_fmt,
        )? {
            continue;
        }
        match args[idx].as_str() {
            "--from" | "--from-seq" => {
                let flag = args[idx].as_str();
                let val = consume_flag_value(args, &mut idx, flag, err_fmt)?;
                from_seq = Some(parse_u64_flag(flag, val, err_fmt)?);
            }
            "--to" | "--to-seq" => {
                let flag = args[idx].as_str();
                let val = consume_flag_value(args, &mut idx, flag, err_fmt)?;
                to_seq = Some(parse_u64_flag(flag, val, err_fmt)?);
            }
            "--fail-on-change" => {
                fail_on_change = true;
                idx += 1;
            }
            "--fail-on-removed" => {
                fail_on_removed = true;
                idx += 1;
            }
            "--fail-on-policy-downgrade" => {
                fail_on_policy_downgrade = true;
                idx += 1;
            }
            "--fail-on-contract-change" => {
                fail_on_contract_change = true;
                idx += 1;
            }
            "--fail-on-audit-regression" => {
                fail_on_audit_regression = true;
                idx += 1;
            }
            "--fail-on-blocked" => {
                fail_on_blocked = true;
                idx += 1;
            }
            other => {
                if let Some(val) = other
                    .strip_prefix("--from=")
                    .or_else(|| other.strip_prefix("--from-seq="))
                {
                    from_seq = Some(parse_u64_flag("--from", val, err_fmt)?);
                    idx += 1;
                } else if let Some(val) = other
                    .strip_prefix("--to=")
                    .or_else(|| other.strip_prefix("--to-seq="))
                {
                    to_seq = Some(parse_u64_flag("--to", val, err_fmt)?);
                    idx += 1;
                } else {
                    return Err(make_io_or_format_error(
                        "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                        &format!("unknown argument `{other}` for `diff`"),
                        err_fmt,
                    ));
                }
            }
        }
    }
    let store_dir = require_store_dir(store_dir, "diff", format)?;
    let from_seq = from_seq.ok_or_else(|| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_MISSING_SEQUENCE",
            "missing required `--from <seq>` (or `--from-seq <seq>`) for `diff`",
            format,
        )
    })?;
    let to_seq = to_seq.ok_or_else(|| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_MISSING_SEQUENCE",
            "missing required `--to <seq>` (or `--to-seq <seq>`) for `diff`",
            format,
        )
    })?;
    let options = ModI18nOverlayDeltaPatchStoreDiffOptions {
        store_dir,
        from_seq,
        to_seq,
        fail_on_change,
        fail_on_removed,
        fail_on_policy_downgrade,
        fail_on_contract_change,
        fail_on_audit_regression,
        fail_on_blocked,
        format,
        out_path,
    };
    let report = diff_mod_i18n_overlay_delta_patch_store_cli(&options)?;
    Ok(render_diff_report(&report, format))
}

fn run_audit_args(args: &[String]) -> Result<String, HubError> {
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "--help" | "-h" | "help"))
    {
        return Ok(mod_i18n_overlay_delta_patch_store_usage_text());
    }
    let err_fmt = detect_requested_format(args);
    let mut store_dir = None;
    let mut format = ModI18nOverlayDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut require_clean = false;
    let mut fail_on_blocked = false;
    let mut fail_on_warnings = false;
    let mut disallow_policy_downgrade = false;
    let mut disallow_contract_change = false;
    let mut disallow_manifest_id_change = false;
    let mut disallow_default_locale_change = false;
    let mut max_findings = None;
    let mut max_total_deltas = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(
            args,
            &mut idx,
            &mut store_dir,
            &mut format,
            &mut out_path,
            err_fmt,
        )? {
            continue;
        }
        match args[idx].as_str() {
            "--require-clean" => {
                require_clean = true;
                idx += 1;
            }
            "--fail-on-blocked" => {
                fail_on_blocked = true;
                idx += 1;
            }
            "--fail-on-warnings" => {
                fail_on_warnings = true;
                idx += 1;
            }
            "--disallow-policy-downgrade" => {
                disallow_policy_downgrade = true;
                idx += 1;
            }
            "--disallow-contract-change" => {
                disallow_contract_change = true;
                idx += 1;
            }
            "--disallow-manifest-id-change" => {
                disallow_manifest_id_change = true;
                idx += 1;
            }
            "--disallow-default-locale-change" => {
                disallow_default_locale_change = true;
                idx += 1;
            }
            "--max-findings" => {
                let val = consume_flag_value(args, &mut idx, "--max-findings", err_fmt)?;
                max_findings = Some(parse_usize_flag("--max-findings", val, err_fmt)?);
            }
            "--max-total-deltas" => {
                let val = consume_flag_value(args, &mut idx, "--max-total-deltas", err_fmt)?;
                max_total_deltas = Some(parse_u64_flag("--max-total-deltas", val, err_fmt)?);
            }
            other => {
                if let Some(val) = other.strip_prefix("--max-findings=") {
                    max_findings = Some(parse_usize_flag("--max-findings", val, err_fmt)?);
                    idx += 1;
                } else if let Some(val) = other.strip_prefix("--max-total-deltas=") {
                    max_total_deltas = Some(parse_u64_flag("--max-total-deltas", val, err_fmt)?);
                    idx += 1;
                } else {
                    return Err(make_io_or_format_error(
                        "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                        &format!("unknown argument `{other}` for `audit`"),
                        err_fmt,
                    ));
                }
            }
        }
    }
    let store_dir = require_store_dir(store_dir, "audit", format)?;
    let options = ModI18nOverlayDeltaPatchStoreAuditOptions {
        store_dir,
        require_clean,
        fail_on_blocked,
        fail_on_warnings,
        disallow_policy_downgrade,
        disallow_contract_change,
        disallow_manifest_id_change,
        disallow_default_locale_change,
        max_findings,
        max_total_deltas,
        format,
        out_path,
    };
    let report = audit_mod_i18n_overlay_delta_patch_store_cli(&options)?;
    Ok(render_audit_report(&report, format))
}

fn run_prune_args(args: &[String]) -> Result<String, HubError> {
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "--help" | "-h" | "help"))
    {
        return Ok(mod_i18n_overlay_delta_patch_store_usage_text());
    }
    let err_fmt = detect_requested_format(args);
    let mut store_dir = None;
    let mut format = ModI18nOverlayDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut max_history = MOD_I18N_OVERLAY_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = MOD_I18N_OVERLAY_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(
            args,
            &mut idx,
            &mut store_dir,
            &mut format,
            &mut out_path,
            err_fmt,
        )? {
            continue;
        }
        match args[idx].as_str() {
            "--max-history" => {
                let val = consume_flag_value(args, &mut idx, "--max-history", err_fmt)?;
                max_history = parse_usize_flag("--max-history", val, err_fmt)?;
            }
            "--max-quarantine" => {
                let val = consume_flag_value(args, &mut idx, "--max-quarantine", err_fmt)?;
                max_quarantine = parse_usize_flag("--max-quarantine", val, err_fmt)?;
            }
            "--clean-tmp" => {
                clean_tmp = true;
                idx += 1;
            }
            "--dry-run" => {
                dry_run = true;
                idx += 1;
            }
            other => {
                if let Some(val) = other.strip_prefix("--max-history=") {
                    max_history = parse_usize_flag("--max-history", val, err_fmt)?;
                    idx += 1;
                } else if let Some(val) = other.strip_prefix("--max-quarantine=") {
                    max_quarantine = parse_usize_flag("--max-quarantine", val, err_fmt)?;
                    idx += 1;
                } else {
                    return Err(make_io_or_format_error(
                        "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                        &format!("unknown argument `{other}` for `prune`"),
                        err_fmt,
                    ));
                }
            }
        }
    }
    let store_dir = require_store_dir(store_dir, "prune", format)?;
    let options = ModI18nOverlayDeltaPatchStorePruneOptions {
        store_dir,
        max_history,
        max_quarantine,
        clean_tmp,
        dry_run,
        format,
        out_path,
    };
    let report = prune_mod_i18n_overlay_delta_patch_store_cli(&options)?;
    Ok(render_prune_report(&report, format))
}

fn consume_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> Result<&'a str, HubError> {
    let Some(val) = args.get(*idx + 1) else {
        return Err(make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_MISSING_FLAG_VALUE",
            &format!("flag `{flag}` requires a value"),
            format,
        ));
    };
    *idx += 2;
    Ok(val.as_str())
}

fn parse_u64_flag(
    flag: &str,
    raw: &str,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_INVALID_NUMBER",
            &format!("invalid u64 value `{raw}` for `{flag}`"),
            format,
        )
    })
}

fn parse_usize_flag(
    flag: &str,
    raw: &str,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_INVALID_NUMBER",
            &format!("invalid usize value `{raw}` for `{flag}`"),
            format,
        )
    })
}

// ============================================================================
// 内部校验、哈希与文件系统辅助函数
// ============================================================================

fn normalize_locale(field: &str, raw: &str) -> Result<String, String> {
    normalize_locale_tag(raw).map_err(|e| format!("invalid BCP-47 locale `{raw}` for {field}: {e}"))
}

fn validate_canonical_locale(field: &str, raw: &str) -> Result<(), String> {
    let normalized = normalize_locale(field, raw)?;
    if normalized != raw {
        return Err(format!(
            "{field} `{raw}` is not canonical (expected `{normalized}`)"
        ));
    }
    Ok(())
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(format!(
            "{field} `{value}` must be 64 lowercase hexadecimal characters"
        ));
    }
    Ok(())
}

fn validate_notes(context: &str, notes: &str) -> Result<(), String> {
    if notes.len() > MAX_NOTES_LEN || notes.chars().any(char::is_control) || notes.trim() != notes {
        return Err(format!(
            "notes in `{context}` must be trimmed, <= {MAX_NOTES_LEN} bytes, and contain no control characters"
        ));
    }
    Ok(())
}

fn is_valid_placeholder_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > PLACEHOLDER_NAME_MAX_LEN {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn validate_placeholder_contract_set(
    message_key: &str,
    placeholders: &BTreeSet<String>,
) -> Result<(), String> {
    if placeholders.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PLACEHOLDERS {
        return Err(format!(
            "placeholder_contracts for `{message_key}` count {} exceeds max {MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PLACEHOLDERS}",
            placeholders.len()
        ));
    }
    for name in placeholders {
        if !is_valid_placeholder_name(name) {
            return Err(format!(
                "invalid placeholder contract name `{name}` for `{message_key}`"
            ));
        }
    }
    Ok(())
}

fn extract_named_placeholders(text: &str) -> Result<BTreeSet<String>, String> {
    let mut found = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    i += 2;
                    continue;
                }
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'}' {
                    if bytes[end] == b'{' {
                        return Err(format!("nested `{{` in placeholder at byte {end}"));
                    }
                    end += 1;
                }
                if end >= bytes.len() {
                    return Err(format!("unclosed `{{` at byte {i}"));
                }
                let name = std::str::from_utf8(&bytes[start..end])
                    .map_err(|_| String::from("invalid UTF-8 inside placeholder"))?;
                if !is_valid_placeholder_name(name) {
                    return Err(format!("invalid placeholder name `{{{name}}}`"));
                }
                found.insert(name.to_owned());
                i = end + 1;
            }
            b'}' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    i += 2;
                    continue;
                }
                return Err(format!("unmatched `}}` at byte {i}"));
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok(found)
}

fn validate_overlay_text_syntax(
    message_key: &str,
    context: &str,
    text: &str,
) -> Result<BTreeSet<String>, String> {
    if text.is_empty()
        || text.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_TEXT_LEN
        || text.chars().any(char::is_control)
        || text.trim() != text
    {
        return Err(format!(
            "text for `{message_key}` in {context} must be trimmed, non-empty, <= {MOD_I18N_OVERLAY_DELTA_PATCH_MAX_TEXT_LEN} bytes, and contain no control characters"
        ));
    }
    extract_named_placeholders(text)
        .map_err(|reason| format!("malformed placeholder in `{message_key}` ({context}): {reason}"))
}

fn ensure_unique_sorted_layer_deltas(deltas: &[ModI18nOverlayLayerDelta]) -> Result<(), String> {
    for idx in 1..deltas.len() {
        let prev = &deltas[idx - 1].mod_id;
        let curr = &deltas[idx].mod_id;
        if prev == curr {
            return Err(format!("duplicate layer delta key `{curr}`"));
        }
        if prev > curr {
            return Err(format!(
                "layer_deltas not in canonical ascending order: `{prev}` > `{curr}`"
            ));
        }
    }
    Ok(())
}

fn ensure_unique_sorted_entry_deltas(deltas: &[ModI18nOverlayEntryDelta]) -> Result<(), String> {
    for idx in 1..deltas.len() {
        let prev = (
            &deltas[idx - 1].mod_id,
            &deltas[idx - 1].locale,
            &deltas[idx - 1].message_key,
        );
        let curr = (
            &deltas[idx].mod_id,
            &deltas[idx].locale,
            &deltas[idx].message_key,
        );
        if prev == curr {
            return Err(format!(
                "duplicate entry delta key `{}`",
                deltas[idx].composite_key()
            ));
        }
        if prev > curr {
            return Err(format!(
                "entry_deltas not in canonical ascending order: `{}` > `{}`",
                deltas[idx - 1].composite_key(),
                deltas[idx].composite_key()
            ));
        }
    }
    Ok(())
}

fn ensure_unique_sorted_policy_deltas(deltas: &[ModI18nOverlayPolicyDelta]) -> Result<(), String> {
    for idx in 1..deltas.len() {
        let prev = (deltas[idx - 1].target_kind, &deltas[idx - 1].target);
        let curr = (deltas[idx].target_kind, &deltas[idx].target);
        if prev == curr {
            return Err(format!(
                "duplicate policy delta key `{}`",
                deltas[idx].composite_key()
            ));
        }
        if prev > curr {
            return Err(format!(
                "policy_deltas not in canonical ascending order: `{}` > `{}`",
                deltas[idx - 1].composite_key(),
                deltas[idx].composite_key()
            ));
        }
    }
    Ok(())
}

fn ensure_unique_sorted_contract_deltas(
    deltas: &[ModI18nOverlayPlaceholderContractDelta],
) -> Result<(), String> {
    for idx in 1..deltas.len() {
        let prev = &deltas[idx - 1].message_key;
        let curr = &deltas[idx].message_key;
        if prev == curr {
            return Err(format!("duplicate contract delta key `{curr}`"));
        }
        if prev > curr {
            return Err(format!(
                "contract_deltas not in canonical ascending order: `{prev}` > `{curr}`"
            ));
        }
    }
    Ok(())
}

fn validate_tags_and_metadata(
    tags: &BTreeSet<String>,
    metadata: &BTreeMap<String, String>,
) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "tags count {} exceeds max {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.chars().any(char::is_control) {
            return Err(format!("invalid tag `{tag}`"));
        }
    }
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(format!(
            "metadata count {} exceeds max {MAX_METADATA_COUNT}",
            metadata.len()
        ));
    }
    for (k, v) in metadata {
        if k.is_empty() || k.len() > MAX_METADATA_KEY_LEN || k.chars().any(char::is_control) {
            return Err(format!("invalid metadata key `{k}`"));
        }
        if v.len() > MAX_METADATA_VALUE_LEN || v.chars().any(char::is_control) {
            return Err(format!("invalid metadata value for key `{k}`"));
        }
    }
    Ok(())
}

fn hash_u32(hasher: &mut Blake3Hasher, v: u32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_i32(hasher: &mut Blake3Hasher, v: i32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut Blake3Hasher, v: u64) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_usize(hasher: &mut Blake3Hasher, v: usize) {
    hash_u64(hasher, v as u64);
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hash_usize(hasher, s.len());
    hasher.write_bytes(s.as_bytes());
}

fn hash_opt_i32(hasher: &mut Blake3Hasher, v: Option<i32>) {
    match v {
        None => hasher.write_bytes(&[0]),
        Some(n) => {
            hasher.write_bytes(&[1]);
            hash_i32(hasher, n);
        }
    }
}

fn hash_opt_str(hasher: &mut Blake3Hasher, v: Option<&str>) {
    match v {
        None => hasher.write_bytes(&[0]),
        Some(s) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, s);
        }
    }
}

fn hash_opt_lock_policy(hasher: &mut Blake3Hasher, v: Option<ModI18nOverlayLockPolicy>) {
    match v {
        None => hasher.write_bytes(&[0]),
        Some(p) => hasher.write_bytes(&[1, p.digest_tag()]),
    }
}

fn hash_placeholder_set(hasher: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hash_usize(hasher, set.len());
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_opt_placeholder_set(hasher: &mut Blake3Hasher, set: Option<&BTreeSet<String>>) {
    match set {
        None => hasher.write_bytes(&[0]),
        Some(s) => {
            hasher.write_bytes(&[1]);
            hash_placeholder_set(hasher, s);
        }
    }
}

fn hash_stats(hasher: &mut Blake3Hasher, s: &ModI18nOverlayDeltaPatchStats) {
    hash_u64(hasher, s.layers_added);
    hash_u64(hasher, s.layers_modified);
    hash_u64(hasher, s.layers_removed);
    hash_u64(hasher, s.entries_added);
    hash_u64(hasher, s.entries_modified);
    hash_u64(hasher, s.entries_removed);
    hash_u64(hasher, s.policies_added);
    hash_u64(hasher, s.policies_modified);
    hash_u64(hasher, s.policies_removed);
    hash_u64(hasher, s.contracts_added);
    hash_u64(hasher, s.contracts_modified);
    hash_u64(hasher, s.contracts_removed);
    hasher.write_bytes(&[
        u8::from(s.manifest_id_changed),
        u8::from(s.default_locale_changed),
    ]);
}

fn hash_audit(hasher: &mut Blake3Hasher, audit: &ModI18nOverlayDeltaPreflightAudit) {
    hasher.write_bytes(&[audit.status.digest_tag()]);
    hash_usize(hasher, audit.findings.len());
    for f in &audit.findings {
        hash_str(hasher, &f.code);
        hasher.write_bytes(&[f.severity.digest_tag()]);
        hash_str(hasher, &f.target_key);
        hash_str(hasher, &f.detail);
    }
}

fn hash_diff_entries(hasher: &mut Blake3Hasher, entries: &[ModI18nOverlayDeltaPatchDiffEntry]) {
    hash_usize(hasher, entries.len());
    for e in entries {
        hash_str(hasher, &e.key);
        hasher.write_bytes(&[e.change.digest_tag()]);
        hasher.write_bytes(&[e.from_op.map_or(0, ModI18nOverlayDeltaOpKind::digest_tag)]);
        hasher.write_bytes(&[e.to_op.map_or(0, ModI18nOverlayDeltaOpKind::digest_tag)]);
    }
}

fn normalize_path_display(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_I18N_OVERLAY_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn ensure_store_dir_exists(
    store_dir: &Path,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if !store_dir.exists() || !store_dir.is_dir() {
        return Err(make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist or is not a directory",
                normalize_path_display(store_dir)
            ),
            format,
        ));
    }
    Ok(())
}

fn list_sorted_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in
        fs::read_dir(dir).map_err(|e| format!("read directory `{}`: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| format!("read dir entry `{}`: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(files)
}

fn list_quarantine_file_names(store_dir: &Path) -> Result<Vec<String>, String> {
    let quarantine_dir = store_dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let files = list_sorted_files(&quarantine_dir)?;
    Ok(files
        .into_iter()
        .filter_map(|p| {
            let name = p.file_name()?.to_str()?.to_owned();
            if name.ends_with(MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX) {
                None
            } else {
                Some(name)
            }
        })
        .collect())
}

fn list_leftover_tmp_entries(store_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    let dirs = [
        ("", store_dir.to_path_buf()),
        (
            MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME,
            store_dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME),
        ),
        (
            MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME,
            store_dir.join(MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME),
        ),
    ];
    for (prefix, dir) in dirs {
        for path in list_sorted_files(&dir)? {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.ends_with(MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX) {
                let rel = if prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{prefix}/{name}")
                };
                out.push((rel, path));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn list_leftover_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    Ok(list_leftover_tmp_entries(store_dir)?
        .into_iter()
        .map(|(rel, _)| rel)
        .collect())
}

fn read_and_validate_snapshot(path: &Path) -> Result<ModI18nOverlayDeltaPatchSnapshot, String> {
    let bytes = fs::read(path).map_err(|e| format!("read `{}`: {e}", path.display()))?;
    if bytes.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "`{}` size {} exceeds max {MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            path.display(),
            bytes.len()
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| format!("non-UTF-8 snapshot `{}`: {e}", path.display()))?;
    parse_mod_i18n_overlay_delta_patch_snapshot_str(text, &normalize_path_display(path))
}

fn inspect_single_snapshot(
    path: &Path,
) -> (
    ModI18nOverlayDeltaPatchStoreIntegrityStatus,
    Option<ModI18nOverlayDeltaPatchSummary>,
    Option<String>,
) {
    if !path.is_file() {
        return (
            ModI18nOverlayDeltaPatchStoreIntegrityStatus::Missing,
            None,
            None,
        );
    }
    match read_and_validate_snapshot(path) {
        Ok(snap) => (
            ModI18nOverlayDeltaPatchStoreIntegrityStatus::Ok,
            Some(snap.summary()),
            None,
        ),
        Err(err) => (
            ModI18nOverlayDeltaPatchStoreIntegrityStatus::Corrupted,
            None,
            Some(err),
        ),
    }
}

fn check_snapshot_file(
    role: &str,
    file_name: &str,
    path: &Path,
    expected_seq: Option<u64>,
) -> ModI18nOverlayDeltaPatchStoreFileCheck {
    if !path.is_file() {
        return ModI18nOverlayDeltaPatchStoreFileCheck {
            role: role.to_owned(),
            file_name: file_name.to_owned(),
            status: ModI18nOverlayDeltaPatchStoreIntegrityStatus::Missing,
            snapshot_seq: None,
            patch_id: None,
            payload_blake3_hex: None,
            content_blake3_hex: None,
            error: Some(format!("missing snapshot file `{file_name}`")),
        };
    }
    match read_and_validate_snapshot(path) {
        Ok(snap) => {
            if let Some(exp) = expected_seq
                && snap.snapshot_seq != exp
            {
                return ModI18nOverlayDeltaPatchStoreFileCheck {
                    role: role.to_owned(),
                    file_name: file_name.to_owned(),
                    status: ModI18nOverlayDeltaPatchStoreIntegrityStatus::Corrupted,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id),
                    payload_blake3_hex: Some(snap.payload_blake3_hex),
                    content_blake3_hex: Some(snap.content_blake3_hex),
                    error: Some(format!(
                        "filename seq={exp} does not match snapshot_seq={}",
                        snap.snapshot_seq
                    )),
                };
            }
            ModI18nOverlayDeltaPatchStoreFileCheck {
                role: role.to_owned(),
                file_name: file_name.to_owned(),
                status: ModI18nOverlayDeltaPatchStoreIntegrityStatus::Ok,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id),
                payload_blake3_hex: Some(snap.payload_blake3_hex),
                content_blake3_hex: Some(snap.content_blake3_hex),
                error: None,
            }
        }
        Err(err) => ModI18nOverlayDeltaPatchStoreFileCheck {
            role: role.to_owned(),
            file_name: file_name.to_owned(),
            status: ModI18nOverlayDeltaPatchStoreIntegrityStatus::Corrupted,
            snapshot_seq: None,
            patch_id: None,
            payload_blake3_hex: None,
            content_blake3_hex: None,
            error: Some(err),
        },
    }
}

fn load_sequence_snapshot(
    store_dir: &Path,
    seq: u64,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> Result<ModI18nOverlayDeltaPatchSnapshot, HubError> {
    let file_name = mod_i18n_overlay_delta_patch_history_file_name(seq);
    let path = store_dir
        .join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(&file_name);
    if !path.is_file() {
        return Err(make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_SEQUENCE_NOT_FOUND",
            &format!("history snapshot seq={seq} not found (`{file_name}`)"),
            format,
        ));
    }
    let snap = read_and_validate_snapshot(&path).map_err(|e| {
        make_verify_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_HISTORY_CORRUPTED",
            &format!("history/{file_name}: {e}"),
            format,
        )
    })?;
    if snap.snapshot_seq != seq {
        return Err(make_verify_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_HISTORY_CORRUPTED",
            &format!(
                "history/{file_name}: filename seq={seq} != snapshot_seq={}",
                snap.snapshot_seq
            ),
            format,
        ));
    }
    Ok(snap)
}

fn atomic_write_bytes(target_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("create parent directory `{}`: {e}", parent.display()))?;

    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let temp_path = parent.join(format!(
        ".{file_name}.{pid}.{seq}{MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX}"
    ));

    let write_res = (|| -> Result<(), String> {
        let mut file = fs::File::create(&temp_path)
            .map_err(|e| format!("create temp file `{}`: {e}", temp_path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("write temp file `{}`: {e}", temp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync temp file `{}`: {e}", temp_path.display()))?;
        drop(file);
        fs::rename(&temp_path, target_path).map_err(|e| {
            format!(
                "atomic rename `{}` -> `{}`: {e}",
                temp_path.display(),
                target_path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_res
}

fn write_optional_out(
    out_path: Option<&Path>,
    rendered: &str,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    let Some(path) = out_path else {
        return Ok(());
    };
    let mut payload = rendered.to_owned();
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    atomic_write_bytes(path, payload.as_bytes()).map_err(|e| {
        make_io_or_format_error(
            "MOD_I18N_OVERLAY_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
            &e,
            format,
        )
    })
}

fn make_verify_error(
    code: &'static str,
    message: &str,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::ModI18nOverlayDeltaPatchStoreVerifyFailed {
        code,
        report: render_error_payload(
            code,
            EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED,
            message,
            format,
        ),
    }
}

fn make_io_or_format_error(
    code: &'static str,
    message: &str,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::ModI18nOverlayDeltaPatchStoreIoOrFormatError {
        code,
        report: render_error_payload(
            code,
            EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            message,
            format,
        ),
    }
}

fn render_error_payload(
    code: &str,
    exit_code: u8,
    message: &str,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModI18nOverlayDeltaPatchStoreOutputFormat::Text => format!("[{code}] {message}"),
        ModI18nOverlayDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            (
                "command",
                JsonValue::string("mod-i18n-overlay-delta-patch-store"),
            ),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        ModI18nOverlayDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-i18n-overlay-delta-patch-store\",\n");
            out.push_str("    status: \"failed\",\n");
            out.push_str("    error_code: ");
            write_ron_str(&mut out, code);
            let _ = writeln!(out, ",\n    exit_code: {exit_code},");
            out.push_str("    message: ");
            write_ron_str(&mut out, message);
            out.push_str(",\n)");
            out
        }
    }
}

// ============================================================================
// 报告确定性摘要计算与三格式渲染（Text / Json / Ron）
// ============================================================================

fn compute_inspect_report_digest(r: &ModI18nOverlayDeltaPatchStoreInspectReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_I18N_OVERLAY_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "inspect");
    hash_str(&mut h, r.active_status.as_str());
    hash_opt_str(
        &mut h,
        r.active_summary
            .as_ref()
            .map(|s| s.content_blake3_hex.as_str()),
    );
    hash_str(&mut h, r.backup_status.as_str());
    hash_opt_str(
        &mut h,
        r.backup_summary
            .as_ref()
            .map(|s| s.content_blake3_hex.as_str()),
    );
    hash_usize(&mut h, r.history_items.len());
    for item in &r.history_items {
        hash_str(&mut h, &item.file_name);
        hash_str(&mut h, item.status.as_str());
        hash_opt_str(
            &mut h,
            item.summary.as_ref().map(|s| s.content_blake3_hex.as_str()),
        );
    }
    hash_usize(&mut h, r.quarantine_files.len());
    for q in &r.quarantine_files {
        hash_str(&mut h, q);
    }
    hash_usize(&mut h, r.leftover_tmp_files.len());
    for t in &r.leftover_tmp_files {
        hash_str(&mut h, t);
    }
    hash_to_hex(&h.finalize())
}

fn compute_verify_report_digest(r: &ModI18nOverlayDeltaPatchStoreVerifyReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_I18N_OVERLAY_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "verify");
    h.write_bytes(&[u8::from(r.strict), u8::from(r.passed)]);
    hash_u64(&mut h, r.target_seq.unwrap_or(0));
    hash_usize(&mut h, r.checks.len());
    for c in &r.checks {
        hash_str(&mut h, &c.role);
        hash_str(&mut h, &c.file_name);
        hash_str(&mut h, c.status.as_str());
        hash_opt_str(&mut h, c.content_blake3_hex.as_deref());
    }
    hash_usize(&mut h, r.issues.len());
    for i in &r.issues {
        hash_str(&mut h, i);
    }
    hash_to_hex(&h.finalize())
}

fn compute_diff_report_digest(r: &ModI18nOverlayDeltaPatchStoreDiffReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_I18N_OVERLAY_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "diff");
    hash_str(&mut h, &r.diff.diff_blake3_hex);
    h.write_bytes(&[
        r.from_audit_status.digest_tag(),
        r.to_audit_status.digest_tag(),
        u8::from(r.passed),
    ]);
    hash_u64(&mut h, r.to_policy_downgrades);
    hash_usize(&mut h, r.violations.len());
    for v in &r.violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_audit_report_digest(r: &ModI18nOverlayDeltaPatchStoreAuditReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_I18N_OVERLAY_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "audit");
    hash_usize(&mut h, r.audited_snapshot_count);
    hash_u64(&mut h, r.active_seq.unwrap_or(0));
    h.write_bytes(&[u8::from(r.passed)]);
    hash_usize(&mut h, r.transitions.len());
    for t in &r.transitions {
        hash_u64(&mut h, t.from_seq);
        hash_u64(&mut h, t.to_seq);
        h.write_bytes(&[
            u8::from(t.logical_version_monotonic),
            u8::from(t.audit_regressed),
        ]);
        hash_str(&mut h, &t.diff_blake3_hex);
    }
    hash_usize(&mut h, r.violations.len());
    for v in &r.violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_prune_report_digest(r: &ModI18nOverlayDeltaPatchStorePruneReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_I18N_OVERLAY_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "prune");
    h.write_bytes(&[u8::from(r.dry_run)]);
    hash_usize(&mut h, r.max_history);
    hash_usize(&mut h, r.max_quarantine);
    hash_u64(&mut h, r.protected_active_seq.unwrap_or(0));
    hash_usize(&mut h, r.pruned_history_files.len());
    for f in &r.pruned_history_files {
        hash_str(&mut h, f);
    }
    hash_usize(&mut h, r.pruned_quarantine_files.len());
    for f in &r.pruned_quarantine_files {
        hash_str(&mut h, f);
    }
    hash_usize(&mut h, r.cleaned_tmp_files.len());
    for f in &r.cleaned_tmp_files {
        hash_str(&mut h, f);
    }
    hash_usize(&mut h, r.remaining_history_count);
    hash_usize(&mut h, r.remaining_quarantine_count);
    hash_to_hex(&h.finalize())
}

fn summary_to_json(s: &ModI18nOverlayDeltaPatchSummary) -> JsonValue {
    JsonValue::object([
        ("audit_finding_count", JsonValue::U64(s.audit_finding_count)),
        ("audit_status", JsonValue::string(s.audit_status.as_str())),
        (
            "base_default_locale",
            JsonValue::string(&s.base_default_locale),
        ),
        (
            "base_manifest_blake3_hex",
            JsonValue::string(&s.base_manifest_blake3_hex),
        ),
        ("base_manifest_id", JsonValue::string(&s.base_manifest_id)),
        (
            "content_blake3_hex",
            JsonValue::string(&s.content_blake3_hex),
        ),
        (
            "logical_patch_version",
            JsonValue::U64(s.logical_patch_version),
        ),
        ("patch_id", JsonValue::string(&s.patch_id)),
        (
            "payload_blake3_hex",
            JsonValue::string(&s.payload_blake3_hex),
        ),
        ("policy_downgrades", JsonValue::U64(s.policy_downgrades)),
        ("snapshot_seq", JsonValue::U64(s.snapshot_seq)),
        (
            "target_default_locale",
            JsonValue::string(&s.target_default_locale),
        ),
        (
            "target_manifest_blake3_hex",
            JsonValue::string(&s.target_manifest_blake3_hex),
        ),
        (
            "target_manifest_id",
            JsonValue::string(&s.target_manifest_id),
        ),
        ("total_deltas", JsonValue::U64(s.total_deltas)),
    ])
}

fn diff_entry_to_json(e: &ModI18nOverlayDeltaPatchDiffEntry) -> JsonValue {
    JsonValue::object([
        ("change", JsonValue::string(e.change.as_str())),
        (
            "from_op",
            e.from_op
                .map_or(JsonValue::Null, |op| JsonValue::string(op.as_str())),
        ),
        ("key", JsonValue::string(&e.key)),
        (
            "to_op",
            e.to_op
                .map_or(JsonValue::Null, |op| JsonValue::string(op.as_str())),
        ),
    ])
}

fn render_inspect_report(
    r: &ModI18nOverlayDeltaPatchStoreInspectReport,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModI18nOverlayDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-i18n-overlay-delta-patch-store inspect: ok");
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  active_status: {}", r.active_status.as_str());
            if let Some(s) = r.active_summary.as_ref() {
                let _ = writeln!(
                    out,
                    "  active_snapshot: seq={} version={} patch_id={} deltas={} audit={}",
                    s.snapshot_seq,
                    s.logical_patch_version,
                    s.patch_id,
                    s.total_deltas,
                    s.audit_status.as_str()
                );
            }
            let _ = writeln!(out, "  backup_status: {}", r.backup_status.as_str());
            let _ = writeln!(out, "  history_count: {}", r.history_items.len());
            let _ = writeln!(out, "  quarantine_count: {}", r.quarantine_files.len());
            let _ = writeln!(out, "  leftover_tmp_count: {}", r.leftover_tmp_files.len());
            let _ = write!(out, "  report_blake3_hex: {}", r.report_blake3_hex);
            out
        }
        ModI18nOverlayDeltaPatchStoreOutputFormat::Json => {
            let history_json: Vec<JsonValue> = r
                .history_items
                .iter()
                .map(|item| {
                    JsonValue::object([
                        (
                            "error",
                            item.error
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::string),
                        ),
                        ("file_name", JsonValue::string(&item.file_name)),
                        (
                            "file_sequence",
                            item.file_sequence.map_or(JsonValue::Null, JsonValue::U64),
                        ),
                        ("status", JsonValue::string(item.status.as_str())),
                        (
                            "summary",
                            item.summary
                                .as_ref()
                                .map_or(JsonValue::Null, summary_to_json),
                        ),
                    ])
                })
                .collect();
            JsonValue::object([
                ("action", JsonValue::string("inspect")),
                (
                    "active_error",
                    r.active_error
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                ("active_status", JsonValue::string(r.active_status.as_str())),
                (
                    "active_summary",
                    r.active_summary
                        .as_ref()
                        .map_or(JsonValue::Null, summary_to_json),
                ),
                (
                    "backup_error",
                    r.backup_error
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                ("backup_status", JsonValue::string(r.backup_status.as_str())),
                (
                    "backup_summary",
                    r.backup_summary
                        .as_ref()
                        .map_or(JsonValue::Null, summary_to_json),
                ),
                (
                    "command",
                    JsonValue::string("mod-i18n-overlay-delta-patch-store"),
                ),
                ("history_items", JsonValue::Array(history_json)),
                (
                    "leftover_tmp_files",
                    JsonValue::Array(r.leftover_tmp_files.iter().map(JsonValue::string).collect()),
                ),
                (
                    "quarantine_files",
                    JsonValue::Array(r.quarantine_files.iter().map(JsonValue::string).collect()),
                ),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string("ok")),
                ("store_dir", JsonValue::string(&r.store_dir)),
            ])
            .to_pretty_string()
        }
        ModI18nOverlayDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-i18n-overlay-delta-patch-store\",\n");
            out.push_str("    action: \"inspect\",\n");
            out.push_str("    status: \"ok\",\n");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            out.push_str(",\n    active_status: ");
            write_ron_str(&mut out, r.active_status.as_str());
            out.push_str(",\n    backup_status: ");
            write_ron_str(&mut out, r.backup_status.as_str());
            let _ = writeln!(out, ",\n    history_count: {},", r.history_items.len());
            let _ = writeln!(out, "    quarantine_count: {},", r.quarantine_files.len());
            let _ = writeln!(
                out,
                "    leftover_tmp_count: {},",
                r.leftover_tmp_files.len()
            );
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_verify_report(
    r: &ModI18nOverlayDeltaPatchStoreVerifyReport,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModI18nOverlayDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-i18n-overlay-delta-patch-store verify: {}",
                if r.passed { "passed" } else { "failed" }
            );
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  strict: {}", r.strict);
            let _ = writeln!(out, "  checked_files: {}", r.checks.len());
            let _ = writeln!(out, "  issue_count: {}", r.issues.len());
            for issue in &r.issues {
                let _ = writeln!(out, "  issue: {issue}");
            }
            let _ = write!(out, "  report_blake3_hex: {}", r.report_blake3_hex);
            out
        }
        ModI18nOverlayDeltaPatchStoreOutputFormat::Json => {
            let checks_json: Vec<JsonValue> = r
                .checks
                .iter()
                .map(|c| {
                    JsonValue::object([
                        (
                            "content_blake3_hex",
                            c.content_blake3_hex
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::string),
                        ),
                        (
                            "error",
                            c.error
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::string),
                        ),
                        ("file_name", JsonValue::string(&c.file_name)),
                        (
                            "patch_id",
                            c.patch_id
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::string),
                        ),
                        (
                            "payload_blake3_hex",
                            c.payload_blake3_hex
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::string),
                        ),
                        ("role", JsonValue::string(&c.role)),
                        (
                            "snapshot_seq",
                            c.snapshot_seq.map_or(JsonValue::Null, JsonValue::U64),
                        ),
                        ("status", JsonValue::string(c.status.as_str())),
                    ])
                })
                .collect();
            let exit_code = if r.passed {
                0
            } else {
                u64::from(EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED)
            };
            let error_code = if r.passed {
                JsonValue::Null
            } else {
                JsonValue::string("MOD_I18N_OVERLAY_DELTA_PATCH_STORE_VERIFY_FAILED")
            };
            JsonValue::object([
                ("action", JsonValue::string("verify")),
                ("checks", JsonValue::Array(checks_json)),
                (
                    "command",
                    JsonValue::string("mod-i18n-overlay-delta-patch-store"),
                ),
                ("error_code", error_code),
                ("exit_code", JsonValue::U64(exit_code)),
                (
                    "issues",
                    JsonValue::Array(r.issues.iter().map(JsonValue::string).collect()),
                ),
                (
                    "leftover_tmp_files",
                    JsonValue::Array(r.leftover_tmp_files.iter().map(JsonValue::string).collect()),
                ),
                ("passed", JsonValue::Bool(r.passed)),
                (
                    "quarantine_files",
                    JsonValue::Array(r.quarantine_files.iter().map(JsonValue::string).collect()),
                ),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                (
                    "status",
                    JsonValue::string(if r.passed { "ok" } else { "failed" }),
                ),
                ("store_dir", JsonValue::string(&r.store_dir)),
                ("strict", JsonValue::Bool(r.strict)),
                (
                    "target_seq",
                    r.target_seq.map_or(JsonValue::Null, JsonValue::U64),
                ),
            ])
            .to_pretty_string()
        }
        ModI18nOverlayDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-i18n-overlay-delta-patch-store\",\n");
            out.push_str("    action: \"verify\",\n");
            let _ = writeln!(out, "    passed: {},", r.passed);
            let _ = writeln!(out, "    strict: {},", r.strict);
            let _ = writeln!(out, "    checked_files: {},", r.checks.len());
            let _ = writeln!(out, "    issue_count: {},", r.issues.len());
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_diff_report(
    r: &ModI18nOverlayDeltaPatchStoreDiffReport,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModI18nOverlayDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-i18n-overlay-delta-patch-store diff: {}",
                if r.passed { "passed" } else { "failed" }
            );
            let _ = writeln!(
                out,
                "  range: seq={} ({}) -> seq={} ({})",
                r.diff.from_seq, r.diff.from_patch_id, r.diff.to_seq, r.diff.to_patch_id
            );
            let _ = writeln!(
                out,
                "  changes: layers={} entries={} policies={} contracts={}",
                r.diff.layer_delta_changes.len(),
                r.diff.entry_delta_changes.len(),
                r.diff.policy_delta_changes.len(),
                r.diff.contract_delta_changes.len()
            );
            let _ = writeln!(out, "  diff_blake3_hex: {}", r.diff.diff_blake3_hex);
            for v in &r.violations {
                let _ = writeln!(out, "  violation: {v}");
            }
            let _ = write!(out, "  report_blake3_hex: {}", r.report_blake3_hex);
            out
        }
        ModI18nOverlayDeltaPatchStoreOutputFormat::Json => {
            let exit_code = if r.passed {
                0
            } else {
                u64::from(EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION)
            };
            let error_code = if r.passed {
                JsonValue::Null
            } else {
                JsonValue::string("MOD_I18N_OVERLAY_DELTA_PATCH_STORE_DIFF_GATE_VIOLATION")
            };
            JsonValue::object([
                ("action", JsonValue::string("diff")),
                (
                    "audit_status_changed",
                    JsonValue::Bool(r.diff.audit_status_changed),
                ),
                (
                    "base_manifest_changed",
                    JsonValue::Bool(r.diff.base_manifest_changed),
                ),
                (
                    "command",
                    JsonValue::string("mod-i18n-overlay-delta-patch-store"),
                ),
                (
                    "contract_delta_changes",
                    JsonValue::Array(
                        r.diff
                            .contract_delta_changes
                            .iter()
                            .map(diff_entry_to_json)
                            .collect(),
                    ),
                ),
                (
                    "default_locale_changed",
                    JsonValue::Bool(r.diff.default_locale_changed),
                ),
                (
                    "diff_blake3_hex",
                    JsonValue::string(&r.diff.diff_blake3_hex),
                ),
                (
                    "entry_delta_changes",
                    JsonValue::Array(
                        r.diff
                            .entry_delta_changes
                            .iter()
                            .map(diff_entry_to_json)
                            .collect(),
                    ),
                ),
                ("error_code", error_code),
                ("exit_code", JsonValue::U64(exit_code)),
                (
                    "from_audit_status",
                    JsonValue::string(r.from_audit_status.as_str()),
                ),
                (
                    "from_logical_patch_version",
                    JsonValue::U64(r.diff.from_logical_patch_version),
                ),
                ("from_patch_id", JsonValue::string(&r.diff.from_patch_id)),
                ("from_seq", JsonValue::U64(r.diff.from_seq)),
                ("is_empty", JsonValue::Bool(r.diff.is_empty())),
                (
                    "layer_delta_changes",
                    JsonValue::Array(
                        r.diff
                            .layer_delta_changes
                            .iter()
                            .map(diff_entry_to_json)
                            .collect(),
                    ),
                ),
                ("passed", JsonValue::Bool(r.passed)),
                (
                    "policy_delta_changes",
                    JsonValue::Array(
                        r.diff
                            .policy_delta_changes
                            .iter()
                            .map(diff_entry_to_json)
                            .collect(),
                    ),
                ),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                (
                    "status",
                    JsonValue::string(if r.passed { "ok" } else { "failed" }),
                ),
                ("store_dir", JsonValue::string(&r.store_dir)),
                (
                    "target_manifest_changed",
                    JsonValue::Bool(r.diff.target_manifest_changed),
                ),
                (
                    "to_audit_status",
                    JsonValue::string(r.to_audit_status.as_str()),
                ),
                (
                    "to_logical_patch_version",
                    JsonValue::U64(r.diff.to_logical_patch_version),
                ),
                ("to_patch_id", JsonValue::string(&r.diff.to_patch_id)),
                (
                    "to_policy_downgrades",
                    JsonValue::U64(r.to_policy_downgrades),
                ),
                ("to_seq", JsonValue::U64(r.diff.to_seq)),
                (
                    "violations",
                    JsonValue::Array(r.violations.iter().map(JsonValue::string).collect()),
                ),
            ])
            .to_pretty_string()
        }
        ModI18nOverlayDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-i18n-overlay-delta-patch-store\",\n");
            out.push_str("    action: \"diff\",\n");
            let _ = writeln!(out, "    passed: {},", r.passed);
            let _ = writeln!(out, "    from_seq: {},", r.diff.from_seq);
            let _ = writeln!(out, "    to_seq: {},", r.diff.to_seq);
            let _ = writeln!(out, "    is_empty: {},", r.diff.is_empty());
            out.push_str("    diff_blake3_hex: ");
            write_ron_str(&mut out, &r.diff.diff_blake3_hex);
            let _ = writeln!(out, ",\n    violation_count: {},", r.violations.len());
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_audit_report(
    r: &ModI18nOverlayDeltaPatchStoreAuditReport,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModI18nOverlayDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-i18n-overlay-delta-patch-store audit: {}",
                if r.passed { "passed" } else { "failed" }
            );
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  audited_snapshots: {}", r.audited_snapshot_count);
            let _ = writeln!(out, "  transitions: {}", r.transitions.len());
            let _ = writeln!(out, "  violation_count: {}", r.violations.len());
            for v in &r.violations {
                let _ = writeln!(out, "  violation: {v}");
            }
            let _ = write!(out, "  report_blake3_hex: {}", r.report_blake3_hex);
            out
        }
        ModI18nOverlayDeltaPatchStoreOutputFormat::Json => {
            let exit_code = if r.passed {
                0
            } else {
                u64::from(EXIT_MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION)
            };
            let error_code = if r.passed {
                JsonValue::Null
            } else {
                JsonValue::string("MOD_I18N_OVERLAY_DELTA_PATCH_STORE_AUDIT_VIOLATION")
            };
            let transitions_json: Vec<JsonValue> = r
                .transitions
                .iter()
                .map(|t| {
                    JsonValue::object([
                        ("audit_regressed", JsonValue::Bool(t.audit_regressed)),
                        ("diff_blake3_hex", JsonValue::string(&t.diff_blake3_hex)),
                        ("from_seq", JsonValue::U64(t.from_seq)),
                        (
                            "logical_version_monotonic",
                            JsonValue::Bool(t.logical_version_monotonic),
                        ),
                        ("to_seq", JsonValue::U64(t.to_seq)),
                    ])
                })
                .collect();
            JsonValue::object([
                ("action", JsonValue::string("audit")),
                (
                    "active_seq",
                    r.active_seq.map_or(JsonValue::Null, JsonValue::U64),
                ),
                (
                    "audited_snapshot_count",
                    JsonValue::U64(r.audited_snapshot_count as u64),
                ),
                (
                    "command",
                    JsonValue::string("mod-i18n-overlay-delta-patch-store"),
                ),
                ("error_code", error_code),
                ("exit_code", JsonValue::U64(exit_code)),
                ("passed", JsonValue::Bool(r.passed)),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                (
                    "status",
                    JsonValue::string(if r.passed { "ok" } else { "failed" }),
                ),
                ("store_dir", JsonValue::string(&r.store_dir)),
                ("transitions", JsonValue::Array(transitions_json)),
                (
                    "violations",
                    JsonValue::Array(r.violations.iter().map(JsonValue::string).collect()),
                ),
            ])
            .to_pretty_string()
        }
        ModI18nOverlayDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-i18n-overlay-delta-patch-store\",\n");
            out.push_str("    action: \"audit\",\n");
            let _ = writeln!(out, "    passed: {},", r.passed);
            let _ = writeln!(
                out,
                "    audited_snapshot_count: {},",
                r.audited_snapshot_count
            );
            let _ = writeln!(out, "    violation_count: {},", r.violations.len());
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_prune_report(
    r: &ModI18nOverlayDeltaPatchStorePruneReport,
    format: ModI18nOverlayDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModI18nOverlayDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "mod-i18n-overlay-delta-patch-store prune: ok");
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  dry_run: {}", r.dry_run);
            let _ = writeln!(
                out,
                "  pruned_history: {} (remaining={})",
                r.pruned_history_files.len(),
                r.remaining_history_count
            );
            let _ = writeln!(
                out,
                "  pruned_quarantine: {} (remaining={})",
                r.pruned_quarantine_files.len(),
                r.remaining_quarantine_count
            );
            let _ = writeln!(out, "  cleaned_tmp: {}", r.cleaned_tmp_files.len());
            let _ = write!(out, "  report_blake3_hex: {}", r.report_blake3_hex);
            out
        }
        ModI18nOverlayDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            ("action", JsonValue::string("prune")),
            (
                "cleaned_tmp_files",
                JsonValue::Array(r.cleaned_tmp_files.iter().map(JsonValue::string).collect()),
            ),
            (
                "command",
                JsonValue::string("mod-i18n-overlay-delta-patch-store"),
            ),
            ("dry_run", JsonValue::Bool(r.dry_run)),
            ("max_history", JsonValue::U64(r.max_history as u64)),
            ("max_quarantine", JsonValue::U64(r.max_quarantine as u64)),
            (
                "protected_active_seq",
                r.protected_active_seq
                    .map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "pruned_history_files",
                JsonValue::Array(
                    r.pruned_history_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "pruned_quarantine_files",
                JsonValue::Array(
                    r.pruned_quarantine_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "remaining_history_count",
                JsonValue::U64(r.remaining_history_count as u64),
            ),
            (
                "remaining_quarantine_count",
                JsonValue::U64(r.remaining_quarantine_count as u64),
            ),
            ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
            (
                "schema_version",
                JsonValue::U64(MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("store_dir", JsonValue::string(&r.store_dir)),
        ])
        .to_pretty_string(),
        ModI18nOverlayDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_I18N_OVERLAY_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-i18n-overlay-delta-patch-store\",\n");
            out.push_str("    action: \"prune\",\n");
            out.push_str("    status: \"ok\",\n");
            let _ = writeln!(out, "    dry_run: {},", r.dry_run);
            let _ = writeln!(
                out,
                "    pruned_history_count: {},",
                r.pruned_history_files.len()
            );
            let _ = writeln!(
                out,
                "    pruned_quarantine_count: {},",
                r.pruned_quarantine_files.len()
            );
            let _ = writeln!(out, "    cleaned_tmp_count: {},", r.cleaned_tmp_files.len());
            let _ = writeln!(
                out,
                "    remaining_history_count: {},",
                r.remaining_history_count
            );
            let _ = writeln!(
                out,
                "    remaining_quarantine_count: {},",
                r.remaining_quarantine_count
            );
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

// ============================================================================
// 规范 LF RON 编码器（与 ron::ser::to_string_pretty 兼容）
// ============================================================================

fn write_ron_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_opt_ron_str(out: &mut String, opt: Option<&str>) {
    match opt {
        None => out.push_str("None"),
        Some(s) => {
            out.push_str("Some(");
            write_ron_str(out, s);
            out.push(')');
        }
    }
}

fn write_opt_ron_i32(out: &mut String, opt: Option<i32>) {
    match opt {
        None => out.push_str("None"),
        Some(v) => {
            let _ = write!(out, "Some({v})");
        }
    }
}

fn write_opt_ron_lock_policy(out: &mut String, opt: Option<ModI18nOverlayLockPolicy>) {
    match opt {
        None => out.push_str("None"),
        Some(p) => {
            let _ = write!(out, "Some({})", p.as_str());
        }
    }
}

fn write_opt_ron_str_set(out: &mut String, opt: Option<&BTreeSet<String>>) {
    match opt {
        None => out.push_str("None"),
        Some(set) => {
            out.push_str("Some([");
            for (idx, item) in set.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                write_ron_str(out, item);
            }
            out.push_str("])");
        }
    }
}

fn write_snapshot_ron(s: &ModI18nOverlayDeltaPatchSnapshot, out: &mut String) {
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", s.schema_version);
    let _ = writeln!(out, "    snapshot_seq: {},", s.snapshot_seq);
    let _ = writeln!(
        out,
        "    logical_patch_version: {},",
        s.logical_patch_version
    );
    out.push_str("    patch_id: ");
    write_ron_str(out, &s.patch_id);
    out.push_str(",\n    base_manifest_id: ");
    write_ron_str(out, &s.base_manifest_id);
    out.push_str(",\n    target_manifest_id: ");
    write_ron_str(out, &s.target_manifest_id);
    out.push_str(",\n    base_default_locale: ");
    write_ron_str(out, &s.base_default_locale);
    out.push_str(",\n    target_default_locale: ");
    write_ron_str(out, &s.target_default_locale);
    out.push_str(",\n    base_manifest_blake3_hex: ");
    write_ron_str(out, &s.base_manifest_blake3_hex);
    out.push_str(",\n    target_manifest_blake3_hex: ");
    write_ron_str(out, &s.target_manifest_blake3_hex);
    out.push_str(",\n");

    if s.layer_deltas.is_empty() {
        out.push_str("    layer_deltas: [],\n");
    } else {
        out.push_str("    layer_deltas: [\n");
        for d in &s.layer_deltas {
            out.push_str("        (\n");
            out.push_str("            mod_id: ");
            write_ron_str(out, &d.mod_id);
            let _ = writeln!(out, ",\n            op: {},", d.op.as_str());
            out.push_str("            base_priority: ");
            write_opt_ron_i32(out, d.base_priority);
            out.push_str(",\n            target_priority: ");
            write_opt_ron_i32(out, d.target_priority);
            out.push_str(",\n            base_notes: ");
            write_opt_ron_str(out, d.base_notes.as_deref());
            out.push_str(",\n            target_notes: ");
            write_opt_ron_str(out, d.target_notes.as_deref());
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ],\n");
    }

    if s.entry_deltas.is_empty() {
        out.push_str("    entry_deltas: [],\n");
    } else {
        out.push_str("    entry_deltas: [\n");
        for d in &s.entry_deltas {
            out.push_str("        (\n");
            out.push_str("            mod_id: ");
            write_ron_str(out, &d.mod_id);
            out.push_str(",\n            locale: ");
            write_ron_str(out, &d.locale);
            out.push_str(",\n            message_key: ");
            write_ron_str(out, &d.message_key);
            let _ = writeln!(out, ",\n            op: {},", d.op.as_str());
            out.push_str("            base_text: ");
            write_opt_ron_str(out, d.base_text.as_deref());
            out.push_str(",\n            target_text: ");
            write_opt_ron_str(out, d.target_text.as_deref());
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ],\n");
    }

    if s.policy_deltas.is_empty() {
        out.push_str("    policy_deltas: [],\n");
    } else {
        out.push_str("    policy_deltas: [\n");
        for d in &s.policy_deltas {
            out.push_str("        (\n");
            let _ = writeln!(out, "            target_kind: {},", d.target_kind.as_str());
            out.push_str("            target: ");
            write_ron_str(out, &d.target);
            let _ = writeln!(out, ",\n            op: {},", d.op.as_str());
            out.push_str("            base_policy: ");
            write_opt_ron_lock_policy(out, d.base_policy);
            out.push_str(",\n            target_policy: ");
            write_opt_ron_lock_policy(out, d.target_policy);
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ],\n");
    }

    if s.contract_deltas.is_empty() {
        out.push_str("    contract_deltas: [],\n");
    } else {
        out.push_str("    contract_deltas: [\n");
        for d in &s.contract_deltas {
            out.push_str("        (\n");
            out.push_str("            message_key: ");
            write_ron_str(out, &d.message_key);
            let _ = writeln!(out, ",\n            op: {},", d.op.as_str());
            out.push_str("            base_placeholders: ");
            write_opt_ron_str_set(out, d.base_placeholders.as_ref());
            out.push_str(",\n            target_placeholders: ");
            write_opt_ron_str_set(out, d.target_placeholders.as_ref());
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ],\n");
    }

    out.push_str("    stats: (\n");
    let _ = writeln!(out, "        layers_added: {},", s.stats.layers_added);
    let _ = writeln!(out, "        layers_modified: {},", s.stats.layers_modified);
    let _ = writeln!(out, "        layers_removed: {},", s.stats.layers_removed);
    let _ = writeln!(out, "        entries_added: {},", s.stats.entries_added);
    let _ = writeln!(
        out,
        "        entries_modified: {},",
        s.stats.entries_modified
    );
    let _ = writeln!(out, "        entries_removed: {},", s.stats.entries_removed);
    let _ = writeln!(out, "        policies_added: {},", s.stats.policies_added);
    let _ = writeln!(
        out,
        "        policies_modified: {},",
        s.stats.policies_modified
    );
    let _ = writeln!(
        out,
        "        policies_removed: {},",
        s.stats.policies_removed
    );
    let _ = writeln!(out, "        contracts_added: {},", s.stats.contracts_added);
    let _ = writeln!(
        out,
        "        contracts_modified: {},",
        s.stats.contracts_modified
    );
    let _ = writeln!(
        out,
        "        contracts_removed: {},",
        s.stats.contracts_removed
    );
    let _ = writeln!(
        out,
        "        manifest_id_changed: {},",
        s.stats.manifest_id_changed
    );
    let _ = writeln!(
        out,
        "        default_locale_changed: {},",
        s.stats.default_locale_changed
    );
    out.push_str("    ),\n");

    out.push_str("    preflight_audit: (\n");
    let _ = writeln!(
        out,
        "        status: {},",
        s.preflight_audit.status.as_str()
    );
    if s.preflight_audit.findings.is_empty() {
        out.push_str("        findings: [],\n");
    } else {
        out.push_str("        findings: [\n");
        for f in &s.preflight_audit.findings {
            out.push_str("            (\n");
            out.push_str("                code: ");
            write_ron_str(out, &f.code);
            let _ = writeln!(out, ",\n                severity: {},", f.severity.as_str());
            out.push_str("                target_key: ");
            write_ron_str(out, &f.target_key);
            out.push_str(",\n                detail: ");
            write_ron_str(out, &f.detail);
            out.push_str(",\n            ),\n");
        }
        out.push_str("        ],\n");
    }
    out.push_str("    ),\n");

    if s.tags.is_empty() {
        out.push_str("    tags: [],\n");
    } else {
        out.push_str("    tags: [\n");
        for tag in &s.tags {
            out.push_str("        ");
            write_ron_str(out, tag);
            out.push_str(",\n");
        }
        out.push_str("    ],\n");
    }

    if s.metadata.is_empty() {
        out.push_str("    metadata: {},\n");
    } else {
        out.push_str("    metadata: {\n");
        for (k, v) in &s.metadata {
            out.push_str("        ");
            write_ron_str(out, k);
            out.push_str(": ");
            write_ron_str(out, v);
            out.push_str(",\n");
        }
        out.push_str("    },\n");
    }

    out.push_str("    payload_blake3_hex: ");
    write_ron_str(out, &s.payload_blake3_hex);
    out.push_str(",\n    content_blake3_hex: ");
    write_ron_str(out, &s.content_blake3_hex);
    out.push_str(",\n)\n");
}

// ============================================================================
// 严格 RON 解析器（拒绝未知字段、浮点数与超深嵌套）
// ============================================================================

enum RonValue {
    Ident(String),
    EnumTuple(String, Vec<RonValue>),
    Int(i128),
    Str(String),
    List(Vec<RonValue>),
    Struct(BTreeMap<String, RonValue>),
    Map(Vec<(RonValue, RonValue)>),
}

struct RonParser<'a> {
    src: &'a [u8],
    pos: usize,
    context: &'a str,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str, context: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            context,
        }
    }

    fn err(&self, msg: impl Into<String>) -> String {
        format!(
            "{}: RON parse error at byte {}: {}",
            self.context,
            self.pos,
            msg.into()
        )
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'/'
            {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'*'
            {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.src.len() {
                    if self.src[self.pos] == b'*' && self.src[self.pos + 1] == b'/' {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(self.err("unterminated block comment"));
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<RonValue, String> {
        if depth > MAX_MOD_I18N_OVERLAY_DELTA_PATCH_RON_DEPTH {
            return Err(self.err(format!(
                "RON nesting depth exceeds max {MAX_MOD_I18N_OVERLAY_DELTA_PATCH_RON_DEPTH}"
            )));
        }
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected EOF"));
        };
        match b {
            b'(' => self.parse_struct(depth + 1),
            b'[' => self.parse_list(depth + 1),
            b'{' => self.parse_map(depth + 1),
            b'"' => self.parse_string().map(RonValue::Str),
            b'-' | b'0'..=b'9' => self.parse_int().map(RonValue::Int),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.parse_ident_or_tuple(depth + 1),
            other => Err(self.err(format!("unexpected byte 0x{other:02x}"))),
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected identifier"));
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|_| self.err("invalid UTF-8 in identifier"))
    }

    fn parse_ident_or_tuple(&mut self, depth: usize) -> Result<RonValue, String> {
        let ident = self.parse_ident()?;
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b'(') {
            self.pos += 1;
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonValue::EnumTuple(ident, Vec::new()));
            }
            // 判断是命名结构体 `TypeName(field: val)` 还是元组枚举 `Some(val)`
            let save_pos = self.pos;
            if self
                .peek()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
            {
                let _ = self.parse_ident();
                let _ = self.skip_ws_and_comments();
                let is_named_struct = self.peek() == Some(b':');
                self.pos = save_pos;
                if is_named_struct {
                    self.pos -= 1; // 回退到 '('，复用 parse_struct
                    return self.parse_struct(depth);
                }
            }
            let mut items = Vec::new();
            loop {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b')') {
                    self.pos += 1;
                    break;
                }
                items.push(self.parse_value(depth)?);
                self.skip_ws_and_comments()?;
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b')') => {
                        self.pos += 1;
                        break;
                    }
                    _ => return Err(self.err("expected `,` or `)` in enum tuple")),
                }
            }
            Ok(RonValue::EnumTuple(ident, items))
        } else {
            Ok(RonValue::Ident(ident))
        }
    }

    fn parse_struct(&mut self, depth: usize) -> Result<RonValue, String> {
        if self.peek() != Some(b'(') {
            return Err(self.err("expected `(`"));
        }
        self.pos += 1;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(self.err(format!("expected `:` after field `{key}`")));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate RON field `{key}`")));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected `,` or `)` in struct")),
            }
        }
        Ok(RonValue::Struct(fields))
    }

    fn parse_list(&mut self, depth: usize) -> Result<RonValue, String> {
        if self.peek() != Some(b'[') {
            return Err(self.err("expected `[`"));
        }
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected `,` or `]` in list")),
            }
        }
        Ok(RonValue::List(items))
    }

    fn parse_map(&mut self, depth: usize) -> Result<RonValue, String> {
        if self.peek() != Some(b'{') {
            return Err(self.err("expected `{`"));
        }
        self.pos += 1;
        let mut pairs = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let k = self.parse_value(depth)?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(self.err("expected `:` in map entry"));
            }
            self.pos += 1;
            let v = self.parse_value(depth)?;
            pairs.push((k, v));
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected `,` or `}` in map")),
            }
        }
        Ok(RonValue::Map(pairs))
    }

    fn parse_int(&mut self) -> Result<i128, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err(self.err("expected integer digits"));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating-point literals are strictly forbidden"));
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?
            .replace('_', "");
        raw.parse::<i128>()
            .map_err(|e| self.err(format!("invalid integer `{raw}`: {e}")))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected `\"`"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(self.err("unterminated escape sequence"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        if self.peek() != Some(b'{') {
                            return Err(self.err("expected `{` after `\\u`"));
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while let Some(hb) = self.peek() {
                            if hb == b'}' {
                                break;
                            }
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(self.err("unterminated `\\u{...}` escape"));
                        }
                        let hex = std::str::from_utf8(&self.src[hex_start..self.pos])
                            .map_err(|_| self.err("invalid UTF-8 in unicode escape"))?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| self.err(format!("invalid unicode escape `{hex}`")))?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            self.err(format!("invalid unicode scalar 0x{code:x}"))
                        })?;
                        out.push(ch);
                    }
                    other => {
                        return Err(self.err(format!("unsupported escape `\\{}`", other as char)));
                    }
                }
            } else {
                let s = std::str::from_utf8(&self.src[self.pos..])
                    .map_err(|_| self.err("invalid UTF-8 in string literal"))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| self.err("unexpected EOF in string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated string literal"))
    }
}

fn ron_expect_struct<'a>(
    v: &'a RonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, RonValue>, String> {
    match v {
        RonValue::Struct(m) => Ok(m),
        _ => Err(format!("{context}: expected RON struct")),
    }
}

fn ron_check_allowed_keys(
    m: &BTreeMap<String, RonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for k in m.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{context}: unknown RON field `{k}`"));
        }
    }
    Ok(())
}

fn ron_req<'a>(
    m: &'a BTreeMap<String, RonValue>,
    key: &str,
    context: &str,
) -> Result<&'a RonValue, String> {
    m.get(key)
        .ok_or_else(|| format!("{context}: missing required RON field `{key}`"))
}

fn ron_str(v: &RonValue, context: &str) -> Result<String, String> {
    match v {
        RonValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("{context}: expected RON string")),
    }
}

fn ron_ident(v: &RonValue, context: &str) -> Result<String, String> {
    match v {
        RonValue::Ident(s) => Ok(s.clone()),
        RonValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("{context}: expected RON identifier")),
    }
}

fn ron_bool(v: &RonValue, context: &str) -> Result<bool, String> {
    match v {
        RonValue::Ident(s) if s == "true" => Ok(true),
        RonValue::Ident(s) if s == "false" => Ok(false),
        _ => Err(format!("{context}: expected RON bool")),
    }
}

fn ron_u32(v: &RonValue, context: &str) -> Result<u32, String> {
    match v {
        RonValue::Int(n) => u32::try_from(*n).map_err(|_| format!("{context}: u32 out of range")),
        _ => Err(format!("{context}: expected RON u32")),
    }
}

fn ron_i32(v: &RonValue, context: &str) -> Result<i32, String> {
    match v {
        RonValue::Int(n) => i32::try_from(*n).map_err(|_| format!("{context}: i32 out of range")),
        _ => Err(format!("{context}: expected RON i32")),
    }
}

fn ron_u64(v: &RonValue, context: &str) -> Result<u64, String> {
    match v {
        RonValue::Int(n) => u64::try_from(*n).map_err(|_| format!("{context}: u64 out of range")),
        _ => Err(format!("{context}: expected RON u64")),
    }
}

fn ron_list<'a>(v: &'a RonValue, context: &str) -> Result<&'a [RonValue], String> {
    match v {
        RonValue::List(items) => Ok(items.as_slice()),
        _ => Err(format!("{context}: expected RON list")),
    }
}

fn ron_opt<'a>(v: &'a RonValue, context: &str) -> Result<Option<&'a RonValue>, String> {
    match v {
        RonValue::Ident(s) if s == "None" => Ok(None),
        RonValue::EnumTuple(tag, items) if tag == "Some" && items.len() == 1 => Ok(Some(&items[0])),
        _ => Err(format!(
            "{context}: expected RON Option (`None` or `Some(...)`)"
        )),
    }
}

fn ron_string_set(v: &RonValue, context: &str) -> Result<BTreeSet<String>, String> {
    let mut set = BTreeSet::new();
    for item in ron_list(v, context)? {
        set.insert(ron_str(item, context)?);
    }
    Ok(set)
}

fn ron_string_map(v: &RonValue, context: &str) -> Result<BTreeMap<String, String>, String> {
    match v {
        RonValue::Map(pairs) => {
            let mut map = BTreeMap::new();
            for (k, val) in pairs {
                let key = ron_str(k, context)?;
                let value = ron_str(val, context)?;
                if map.insert(key.clone(), value).is_some() {
                    return Err(format!("{context}: duplicate map key `{key}`"));
                }
            }
            Ok(map)
        }
        _ => Err(format!("{context}: expected RON map")),
    }
}

fn decode_snapshot_from_ron(
    root: &RonValue,
    context: &str,
) -> Result<ModI18nOverlayDeltaPatchSnapshot, String> {
    let m = ron_expect_struct(root, context)?;
    ron_check_allowed_keys(
        m,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_manifest_id",
            "target_manifest_id",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_blake3_hex",
            "target_manifest_blake3_hex",
            "layer_deltas",
            "entry_deltas",
            "policy_deltas",
            "contract_deltas",
            "stats",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let mut layer_deltas = Vec::new();
    for item in ron_list(ron_req(m, "layer_deltas", context)?, "layer_deltas")? {
        let lm = ron_expect_struct(item, "layer_delta")?;
        ron_check_allowed_keys(
            lm,
            &[
                "mod_id",
                "op",
                "base_priority",
                "target_priority",
                "base_notes",
                "target_notes",
            ],
            "layer_delta",
        )?;
        layer_deltas.push(ModI18nOverlayLayerDelta {
            mod_id: ron_str(ron_req(lm, "mod_id", "layer_delta")?, "layer_delta.mod_id")?,
            op: ModI18nOverlayDeltaOpKind::parse_str(&ron_ident(
                ron_req(lm, "op", "layer_delta")?,
                "layer_delta.op",
            )?)?,
            base_priority: match ron_opt(
                ron_req(lm, "base_priority", "layer_delta")?,
                "layer_delta.base_priority",
            )? {
                None => None,
                Some(v) => Some(ron_i32(v, "layer_delta.base_priority")?),
            },
            target_priority: match ron_opt(
                ron_req(lm, "target_priority", "layer_delta")?,
                "layer_delta.target_priority",
            )? {
                None => None,
                Some(v) => Some(ron_i32(v, "layer_delta.target_priority")?),
            },
            base_notes: match ron_opt(
                ron_req(lm, "base_notes", "layer_delta")?,
                "layer_delta.base_notes",
            )? {
                None => None,
                Some(v) => Some(ron_str(v, "layer_delta.base_notes")?),
            },
            target_notes: match ron_opt(
                ron_req(lm, "target_notes", "layer_delta")?,
                "layer_delta.target_notes",
            )? {
                None => None,
                Some(v) => Some(ron_str(v, "layer_delta.target_notes")?),
            },
        });
    }

    let mut entry_deltas = Vec::new();
    for item in ron_list(ron_req(m, "entry_deltas", context)?, "entry_deltas")? {
        let em = ron_expect_struct(item, "entry_delta")?;
        ron_check_allowed_keys(
            em,
            &[
                "mod_id",
                "locale",
                "message_key",
                "op",
                "base_text",
                "target_text",
            ],
            "entry_delta",
        )?;
        entry_deltas.push(ModI18nOverlayEntryDelta {
            mod_id: ron_str(ron_req(em, "mod_id", "entry_delta")?, "entry_delta.mod_id")?,
            locale: ron_str(ron_req(em, "locale", "entry_delta")?, "entry_delta.locale")?,
            message_key: ron_str(
                ron_req(em, "message_key", "entry_delta")?,
                "entry_delta.message_key",
            )?,
            op: ModI18nOverlayDeltaOpKind::parse_str(&ron_ident(
                ron_req(em, "op", "entry_delta")?,
                "entry_delta.op",
            )?)?,
            base_text: match ron_opt(
                ron_req(em, "base_text", "entry_delta")?,
                "entry_delta.base_text",
            )? {
                None => None,
                Some(v) => Some(ron_str(v, "entry_delta.base_text")?),
            },
            target_text: match ron_opt(
                ron_req(em, "target_text", "entry_delta")?,
                "entry_delta.target_text",
            )? {
                None => None,
                Some(v) => Some(ron_str(v, "entry_delta.target_text")?),
            },
        });
    }

    let mut policy_deltas = Vec::new();
    for item in ron_list(ron_req(m, "policy_deltas", context)?, "policy_deltas")? {
        let pm = ron_expect_struct(item, "policy_delta")?;
        ron_check_allowed_keys(
            pm,
            &[
                "target_kind",
                "target",
                "op",
                "base_policy",
                "target_policy",
            ],
            "policy_delta",
        )?;
        policy_deltas.push(ModI18nOverlayPolicyDelta {
            target_kind: ModI18nOverlayPolicyTargetKind::parse_str(&ron_ident(
                ron_req(pm, "target_kind", "policy_delta")?,
                "policy_delta.target_kind",
            )?)?,
            target: ron_str(
                ron_req(pm, "target", "policy_delta")?,
                "policy_delta.target",
            )?,
            op: ModI18nOverlayDeltaOpKind::parse_str(&ron_ident(
                ron_req(pm, "op", "policy_delta")?,
                "policy_delta.op",
            )?)?,
            base_policy: match ron_opt(
                ron_req(pm, "base_policy", "policy_delta")?,
                "policy_delta.base_policy",
            )? {
                None => None,
                Some(v) => Some(ModI18nOverlayLockPolicy::parse_str(&ron_ident(
                    v,
                    "policy_delta.base_policy",
                )?)?),
            },
            target_policy: match ron_opt(
                ron_req(pm, "target_policy", "policy_delta")?,
                "policy_delta.target_policy",
            )? {
                None => None,
                Some(v) => Some(ModI18nOverlayLockPolicy::parse_str(&ron_ident(
                    v,
                    "policy_delta.target_policy",
                )?)?),
            },
        });
    }

    let mut contract_deltas = Vec::new();
    for item in ron_list(ron_req(m, "contract_deltas", context)?, "contract_deltas")? {
        let cm = ron_expect_struct(item, "contract_delta")?;
        ron_check_allowed_keys(
            cm,
            &[
                "message_key",
                "op",
                "base_placeholders",
                "target_placeholders",
            ],
            "contract_delta",
        )?;
        contract_deltas.push(ModI18nOverlayPlaceholderContractDelta {
            message_key: ron_str(
                ron_req(cm, "message_key", "contract_delta")?,
                "contract_delta.message_key",
            )?,
            op: ModI18nOverlayDeltaOpKind::parse_str(&ron_ident(
                ron_req(cm, "op", "contract_delta")?,
                "contract_delta.op",
            )?)?,
            base_placeholders: match ron_opt(
                ron_req(cm, "base_placeholders", "contract_delta")?,
                "contract_delta.base_placeholders",
            )? {
                None => None,
                Some(v) => Some(ron_string_set(v, "contract_delta.base_placeholders")?),
            },
            target_placeholders: match ron_opt(
                ron_req(cm, "target_placeholders", "contract_delta")?,
                "contract_delta.target_placeholders",
            )? {
                None => None,
                Some(v) => Some(ron_string_set(v, "contract_delta.target_placeholders")?),
            },
        });
    }

    let sm = ron_expect_struct(ron_req(m, "stats", context)?, "stats")?;
    ron_check_allowed_keys(
        sm,
        &[
            "layers_added",
            "layers_modified",
            "layers_removed",
            "entries_added",
            "entries_modified",
            "entries_removed",
            "policies_added",
            "policies_modified",
            "policies_removed",
            "contracts_added",
            "contracts_modified",
            "contracts_removed",
            "manifest_id_changed",
            "default_locale_changed",
        ],
        "stats",
    )?;
    let stats = ModI18nOverlayDeltaPatchStats {
        layers_added: ron_u64(ron_req(sm, "layers_added", "stats")?, "stats.layers_added")?,
        layers_modified: ron_u64(
            ron_req(sm, "layers_modified", "stats")?,
            "stats.layers_modified",
        )?,
        layers_removed: ron_u64(
            ron_req(sm, "layers_removed", "stats")?,
            "stats.layers_removed",
        )?,
        entries_added: ron_u64(
            ron_req(sm, "entries_added", "stats")?,
            "stats.entries_added",
        )?,
        entries_modified: ron_u64(
            ron_req(sm, "entries_modified", "stats")?,
            "stats.entries_modified",
        )?,
        entries_removed: ron_u64(
            ron_req(sm, "entries_removed", "stats")?,
            "stats.entries_removed",
        )?,
        policies_added: ron_u64(
            ron_req(sm, "policies_added", "stats")?,
            "stats.policies_added",
        )?,
        policies_modified: ron_u64(
            ron_req(sm, "policies_modified", "stats")?,
            "stats.policies_modified",
        )?,
        policies_removed: ron_u64(
            ron_req(sm, "policies_removed", "stats")?,
            "stats.policies_removed",
        )?,
        contracts_added: ron_u64(
            ron_req(sm, "contracts_added", "stats")?,
            "stats.contracts_added",
        )?,
        contracts_modified: ron_u64(
            ron_req(sm, "contracts_modified", "stats")?,
            "stats.contracts_modified",
        )?,
        contracts_removed: ron_u64(
            ron_req(sm, "contracts_removed", "stats")?,
            "stats.contracts_removed",
        )?,
        manifest_id_changed: ron_bool(
            ron_req(sm, "manifest_id_changed", "stats")?,
            "stats.manifest_id_changed",
        )?,
        default_locale_changed: ron_bool(
            ron_req(sm, "default_locale_changed", "stats")?,
            "stats.default_locale_changed",
        )?,
    };

    let am = ron_expect_struct(ron_req(m, "preflight_audit", context)?, "preflight_audit")?;
    ron_check_allowed_keys(am, &["status", "findings"], "preflight_audit")?;
    let mut findings = Vec::new();
    for item in ron_list(
        ron_req(am, "findings", "preflight_audit")?,
        "preflight_audit.findings",
    )? {
        let fm = ron_expect_struct(item, "preflight_audit.finding")?;
        ron_check_allowed_keys(
            fm,
            &["code", "severity", "target_key", "detail"],
            "preflight_audit.finding",
        )?;
        findings.push(ModI18nOverlayDeltaAuditFinding {
            code: ron_str(
                ron_req(fm, "code", "preflight_audit.finding")?,
                "finding.code",
            )?,
            severity: ModI18nOverlayDeltaAuditStatus::parse_str(&ron_ident(
                ron_req(fm, "severity", "preflight_audit.finding")?,
                "finding.severity",
            )?)?,
            target_key: ron_str(
                ron_req(fm, "target_key", "preflight_audit.finding")?,
                "finding.target_key",
            )?,
            detail: ron_str(
                ron_req(fm, "detail", "preflight_audit.finding")?,
                "finding.detail",
            )?,
        });
    }
    let preflight_audit = ModI18nOverlayDeltaPreflightAudit {
        status: ModI18nOverlayDeltaAuditStatus::parse_str(&ron_ident(
            ron_req(am, "status", "preflight_audit")?,
            "preflight_audit.status",
        )?)?,
        findings,
    };

    Ok(ModI18nOverlayDeltaPatchSnapshot {
        schema_version: ron_u32(ron_req(m, "schema_version", context)?, "schema_version")?,
        snapshot_seq: ron_u64(ron_req(m, "snapshot_seq", context)?, "snapshot_seq")?,
        logical_patch_version: ron_u64(
            ron_req(m, "logical_patch_version", context)?,
            "logical_patch_version",
        )?,
        patch_id: ron_str(ron_req(m, "patch_id", context)?, "patch_id")?,
        base_manifest_id: ron_str(ron_req(m, "base_manifest_id", context)?, "base_manifest_id")?,
        target_manifest_id: ron_str(
            ron_req(m, "target_manifest_id", context)?,
            "target_manifest_id",
        )?,
        base_default_locale: ron_str(
            ron_req(m, "base_default_locale", context)?,
            "base_default_locale",
        )?,
        target_default_locale: ron_str(
            ron_req(m, "target_default_locale", context)?,
            "target_default_locale",
        )?,
        base_manifest_blake3_hex: ron_str(
            ron_req(m, "base_manifest_blake3_hex", context)?,
            "base_manifest_blake3_hex",
        )?,
        target_manifest_blake3_hex: ron_str(
            ron_req(m, "target_manifest_blake3_hex", context)?,
            "target_manifest_blake3_hex",
        )?,
        layer_deltas,
        entry_deltas,
        policy_deltas,
        contract_deltas,
        stats,
        preflight_audit,
        tags: ron_string_set(ron_req(m, "tags", context)?, "tags")?,
        metadata: ron_string_map(ron_req(m, "metadata", context)?, "metadata")?,
        payload_blake3_hex: ron_str(
            ron_req(m, "payload_blake3_hex", context)?,
            "payload_blake3_hex",
        )?,
        content_blake3_hex: ron_str(
            ron_req(m, "content_blake3_hex", context)?,
            "content_blake3_hex",
        )?,
    })
}

// ============================================================================
// 严格 JSON 解析器（兼容 persist JSON 快照，拒绝未知字段）
// ============================================================================

fn json_check_allowed_keys(
    m: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for k in m.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("{context}: unknown JSON field `{k}`"));
        }
    }
    Ok(())
}

fn json_req<'a>(
    m: &'a BTreeMap<String, ParsedJson>,
    key: &str,
    context: &str,
) -> Result<&'a ParsedJson, String> {
    m.get(key)
        .ok_or_else(|| format!("{context}: missing required JSON field `{key}`"))
}

fn json_obj<'a>(
    v: &'a ParsedJson,
    context: &str,
) -> Result<&'a BTreeMap<String, ParsedJson>, String> {
    v.as_object()
        .map_err(|_| format!("{context}: expected JSON object"))
}

fn json_arr<'a>(v: &'a ParsedJson, context: &str) -> Result<&'a [ParsedJson], String> {
    v.as_array()
        .map_err(|_| format!("{context}: expected JSON array"))
}

fn json_str(v: &ParsedJson, context: &str) -> Result<String, String> {
    v.as_str()
        .map(ToOwned::to_owned)
        .map_err(|_| format!("{context}: expected JSON string"))
}

fn json_bool(v: &ParsedJson, context: &str) -> Result<bool, String> {
    v.as_bool()
        .map_err(|_| format!("{context}: expected JSON bool"))
}

fn json_u32(v: &ParsedJson, context: &str) -> Result<u32, String> {
    let n = v
        .as_u64()
        .map_err(|_| format!("{context}: expected JSON u32"))?;
    u32::try_from(n).map_err(|_| format!("{context}: u32 out of range"))
}

fn json_i32(v: &ParsedJson, context: &str) -> Result<i32, String> {
    let n = v
        .as_i64()
        .map_err(|_| format!("{context}: expected JSON i32"))?;
    i32::try_from(n).map_err(|_| format!("{context}: i32 out of range"))
}

fn json_u64(v: &ParsedJson, context: &str) -> Result<u64, String> {
    v.as_u64()
        .map_err(|_| format!("{context}: expected JSON u64"))
}

fn json_opt_str(v: &ParsedJson, context: &str) -> Result<Option<String>, String> {
    if matches!(v, ParsedJson::Null) {
        Ok(None)
    } else {
        json_str(v, context).map(Some)
    }
}

fn json_opt_i32(v: &ParsedJson, context: &str) -> Result<Option<i32>, String> {
    if matches!(v, ParsedJson::Null) {
        Ok(None)
    } else {
        json_i32(v, context).map(Some)
    }
}

fn json_string_set(v: &ParsedJson, context: &str) -> Result<BTreeSet<String>, String> {
    let mut set = BTreeSet::new();
    for item in json_arr(v, context)? {
        set.insert(json_str(item, context)?);
    }
    Ok(set)
}

fn json_string_map(v: &ParsedJson, context: &str) -> Result<BTreeMap<String, String>, String> {
    let obj = json_obj(v, context)?;
    let mut map = BTreeMap::new();
    for (k, val) in obj {
        map.insert(k.clone(), json_str(val, context)?);
    }
    Ok(map)
}

fn decode_snapshot_from_json(
    root: &ParsedJson,
    context: &str,
) -> Result<ModI18nOverlayDeltaPatchSnapshot, String> {
    let m = json_obj(root, context)?;
    json_check_allowed_keys(
        m,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_manifest_id",
            "target_manifest_id",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_blake3_hex",
            "target_manifest_blake3_hex",
            "layer_deltas",
            "entry_deltas",
            "policy_deltas",
            "contract_deltas",
            "stats",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let mut layer_deltas = Vec::new();
    for item in json_arr(json_req(m, "layer_deltas", context)?, "layer_deltas")? {
        let lm = json_obj(item, "layer_delta")?;
        json_check_allowed_keys(
            lm,
            &[
                "mod_id",
                "op",
                "base_priority",
                "target_priority",
                "base_notes",
                "target_notes",
            ],
            "layer_delta",
        )?;
        layer_deltas.push(ModI18nOverlayLayerDelta {
            mod_id: json_str(json_req(lm, "mod_id", "layer_delta")?, "layer_delta.mod_id")?,
            op: ModI18nOverlayDeltaOpKind::parse_str(&json_str(
                json_req(lm, "op", "layer_delta")?,
                "layer_delta.op",
            )?)?,
            base_priority: json_opt_i32(
                json_req(lm, "base_priority", "layer_delta")?,
                "layer_delta.base_priority",
            )?,
            target_priority: json_opt_i32(
                json_req(lm, "target_priority", "layer_delta")?,
                "layer_delta.target_priority",
            )?,
            base_notes: json_opt_str(
                json_req(lm, "base_notes", "layer_delta")?,
                "layer_delta.base_notes",
            )?,
            target_notes: json_opt_str(
                json_req(lm, "target_notes", "layer_delta")?,
                "layer_delta.target_notes",
            )?,
        });
    }

    let mut entry_deltas = Vec::new();
    for item in json_arr(json_req(m, "entry_deltas", context)?, "entry_deltas")? {
        let em = json_obj(item, "entry_delta")?;
        json_check_allowed_keys(
            em,
            &[
                "mod_id",
                "locale",
                "message_key",
                "op",
                "base_text",
                "target_text",
            ],
            "entry_delta",
        )?;
        entry_deltas.push(ModI18nOverlayEntryDelta {
            mod_id: json_str(json_req(em, "mod_id", "entry_delta")?, "entry_delta.mod_id")?,
            locale: json_str(json_req(em, "locale", "entry_delta")?, "entry_delta.locale")?,
            message_key: json_str(
                json_req(em, "message_key", "entry_delta")?,
                "entry_delta.message_key",
            )?,
            op: ModI18nOverlayDeltaOpKind::parse_str(&json_str(
                json_req(em, "op", "entry_delta")?,
                "entry_delta.op",
            )?)?,
            base_text: json_opt_str(
                json_req(em, "base_text", "entry_delta")?,
                "entry_delta.base_text",
            )?,
            target_text: json_opt_str(
                json_req(em, "target_text", "entry_delta")?,
                "entry_delta.target_text",
            )?,
        });
    }

    let mut policy_deltas = Vec::new();
    for item in json_arr(json_req(m, "policy_deltas", context)?, "policy_deltas")? {
        let pm = json_obj(item, "policy_delta")?;
        json_check_allowed_keys(
            pm,
            &[
                "target_kind",
                "target",
                "op",
                "base_policy",
                "target_policy",
            ],
            "policy_delta",
        )?;
        policy_deltas.push(ModI18nOverlayPolicyDelta {
            target_kind: ModI18nOverlayPolicyTargetKind::parse_str(&json_str(
                json_req(pm, "target_kind", "policy_delta")?,
                "policy_delta.target_kind",
            )?)?,
            target: json_str(
                json_req(pm, "target", "policy_delta")?,
                "policy_delta.target",
            )?,
            op: ModI18nOverlayDeltaOpKind::parse_str(&json_str(
                json_req(pm, "op", "policy_delta")?,
                "policy_delta.op",
            )?)?,
            base_policy: match json_opt_str(
                json_req(pm, "base_policy", "policy_delta")?,
                "policy_delta.base_policy",
            )? {
                None => None,
                Some(s) => Some(ModI18nOverlayLockPolicy::parse_str(&s)?),
            },
            target_policy: match json_opt_str(
                json_req(pm, "target_policy", "policy_delta")?,
                "policy_delta.target_policy",
            )? {
                None => None,
                Some(s) => Some(ModI18nOverlayLockPolicy::parse_str(&s)?),
            },
        });
    }

    let mut contract_deltas = Vec::new();
    for item in json_arr(json_req(m, "contract_deltas", context)?, "contract_deltas")? {
        let cm = json_obj(item, "contract_delta")?;
        json_check_allowed_keys(
            cm,
            &[
                "message_key",
                "op",
                "base_placeholders",
                "target_placeholders",
            ],
            "contract_delta",
        )?;
        let bp = json_req(cm, "base_placeholders", "contract_delta")?;
        let tp = json_req(cm, "target_placeholders", "contract_delta")?;
        contract_deltas.push(ModI18nOverlayPlaceholderContractDelta {
            message_key: json_str(
                json_req(cm, "message_key", "contract_delta")?,
                "contract_delta.message_key",
            )?,
            op: ModI18nOverlayDeltaOpKind::parse_str(&json_str(
                json_req(cm, "op", "contract_delta")?,
                "contract_delta.op",
            )?)?,
            base_placeholders: if matches!(bp, ParsedJson::Null) {
                None
            } else {
                Some(json_string_set(bp, "contract_delta.base_placeholders")?)
            },
            target_placeholders: if matches!(tp, ParsedJson::Null) {
                None
            } else {
                Some(json_string_set(tp, "contract_delta.target_placeholders")?)
            },
        });
    }

    let sm = json_obj(json_req(m, "stats", context)?, "stats")?;
    json_check_allowed_keys(
        sm,
        &[
            "layers_added",
            "layers_modified",
            "layers_removed",
            "entries_added",
            "entries_modified",
            "entries_removed",
            "policies_added",
            "policies_modified",
            "policies_removed",
            "contracts_added",
            "contracts_modified",
            "contracts_removed",
            "manifest_id_changed",
            "default_locale_changed",
        ],
        "stats",
    )?;
    let stats = ModI18nOverlayDeltaPatchStats {
        layers_added: json_u64(json_req(sm, "layers_added", "stats")?, "stats.layers_added")?,
        layers_modified: json_u64(
            json_req(sm, "layers_modified", "stats")?,
            "stats.layers_modified",
        )?,
        layers_removed: json_u64(
            json_req(sm, "layers_removed", "stats")?,
            "stats.layers_removed",
        )?,
        entries_added: json_u64(
            json_req(sm, "entries_added", "stats")?,
            "stats.entries_added",
        )?,
        entries_modified: json_u64(
            json_req(sm, "entries_modified", "stats")?,
            "stats.entries_modified",
        )?,
        entries_removed: json_u64(
            json_req(sm, "entries_removed", "stats")?,
            "stats.entries_removed",
        )?,
        policies_added: json_u64(
            json_req(sm, "policies_added", "stats")?,
            "stats.policies_added",
        )?,
        policies_modified: json_u64(
            json_req(sm, "policies_modified", "stats")?,
            "stats.policies_modified",
        )?,
        policies_removed: json_u64(
            json_req(sm, "policies_removed", "stats")?,
            "stats.policies_removed",
        )?,
        contracts_added: json_u64(
            json_req(sm, "contracts_added", "stats")?,
            "stats.contracts_added",
        )?,
        contracts_modified: json_u64(
            json_req(sm, "contracts_modified", "stats")?,
            "stats.contracts_modified",
        )?,
        contracts_removed: json_u64(
            json_req(sm, "contracts_removed", "stats")?,
            "stats.contracts_removed",
        )?,
        manifest_id_changed: json_bool(
            json_req(sm, "manifest_id_changed", "stats")?,
            "stats.manifest_id_changed",
        )?,
        default_locale_changed: json_bool(
            json_req(sm, "default_locale_changed", "stats")?,
            "stats.default_locale_changed",
        )?,
    };

    let am = json_obj(json_req(m, "preflight_audit", context)?, "preflight_audit")?;
    json_check_allowed_keys(am, &["status", "findings"], "preflight_audit")?;
    let mut findings = Vec::new();
    for item in json_arr(
        json_req(am, "findings", "preflight_audit")?,
        "preflight_audit.findings",
    )? {
        let fm = json_obj(item, "preflight_audit.finding")?;
        json_check_allowed_keys(
            fm,
            &["code", "severity", "target_key", "detail"],
            "preflight_audit.finding",
        )?;
        findings.push(ModI18nOverlayDeltaAuditFinding {
            code: json_str(
                json_req(fm, "code", "preflight_audit.finding")?,
                "finding.code",
            )?,
            severity: ModI18nOverlayDeltaAuditStatus::parse_str(&json_str(
                json_req(fm, "severity", "preflight_audit.finding")?,
                "finding.severity",
            )?)?,
            target_key: json_str(
                json_req(fm, "target_key", "preflight_audit.finding")?,
                "finding.target_key",
            )?,
            detail: json_str(
                json_req(fm, "detail", "preflight_audit.finding")?,
                "finding.detail",
            )?,
        });
    }
    let preflight_audit = ModI18nOverlayDeltaPreflightAudit {
        status: ModI18nOverlayDeltaAuditStatus::parse_str(&json_str(
            json_req(am, "status", "preflight_audit")?,
            "preflight_audit.status",
        )?)?,
        findings,
    };

    Ok(ModI18nOverlayDeltaPatchSnapshot {
        schema_version: json_u32(json_req(m, "schema_version", context)?, "schema_version")?,
        snapshot_seq: json_u64(json_req(m, "snapshot_seq", context)?, "snapshot_seq")?,
        logical_patch_version: json_u64(
            json_req(m, "logical_patch_version", context)?,
            "logical_patch_version",
        )?,
        patch_id: json_str(json_req(m, "patch_id", context)?, "patch_id")?,
        base_manifest_id: json_str(
            json_req(m, "base_manifest_id", context)?,
            "base_manifest_id",
        )?,
        target_manifest_id: json_str(
            json_req(m, "target_manifest_id", context)?,
            "target_manifest_id",
        )?,
        base_default_locale: json_str(
            json_req(m, "base_default_locale", context)?,
            "base_default_locale",
        )?,
        target_default_locale: json_str(
            json_req(m, "target_default_locale", context)?,
            "target_default_locale",
        )?,
        base_manifest_blake3_hex: json_str(
            json_req(m, "base_manifest_blake3_hex", context)?,
            "base_manifest_blake3_hex",
        )?,
        target_manifest_blake3_hex: json_str(
            json_req(m, "target_manifest_blake3_hex", context)?,
            "target_manifest_blake3_hex",
        )?,
        layer_deltas,
        entry_deltas,
        policy_deltas,
        contract_deltas,
        stats,
        preflight_audit,
        tags: json_string_set(json_req(m, "tags", context)?, "tags")?,
        metadata: json_string_map(json_req(m, "metadata", context)?, "metadata")?,
        payload_blake3_hex: json_str(
            json_req(m, "payload_blake3_hex", context)?,
            "payload_blake3_hex",
        )?,
        content_blake3_hex: json_str(
            json_req(m, "content_blake3_hex", context)?,
            "content_blake3_hex",
        )?,
    })
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_seed(seed: &str) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(seed.as_bytes());
        hash_to_hex(&h.finalize())
    }

    fn sample_snapshot(seq: u64, version: u64) -> ModI18nOverlayDeltaPatchSnapshot {
        ModI18nOverlayDeltaPatchSnapshot::build(ModI18nOverlayDeltaPatchBuildParams {
            snapshot_seq: seq,
            logical_patch_version: version,
            patch_id: format!("overlay-patch-{seq:04}"),
            base_manifest_id: String::from("core-i18n-manifest"),
            target_manifest_id: String::from("core-i18n-manifest"),
            base_default_locale: String::from("en-US"),
            target_default_locale: String::from("en-US"),
            base_manifest_blake3_hex: hex_seed("base-manifest"),
            target_manifest_blake3_hex: hex_seed(&format!("target-manifest-{seq}")),
            layer_deltas: vec![ModI18nOverlayLayerDelta {
                mod_id: String::from("mod.zh-pack"),
                op: ModI18nOverlayDeltaOpKind::Add,
                base_priority: None,
                target_priority: Some(10),
                base_notes: None,
                target_notes: Some(String::from("Simplified Chinese community pack")),
            }],
            entry_deltas: vec![ModI18nOverlayEntryDelta {
                mod_id: String::from("mod.zh-pack"),
                locale: String::from("zh-CN"),
                message_key: String::from("ui.menu.welcome"),
                op: ModI18nOverlayDeltaOpKind::Add,
                base_text: None,
                target_text: Some(format!("Welcome {{player}} v{seq}")),
            }],
            policy_deltas: vec![ModI18nOverlayPolicyDelta {
                target_kind: ModI18nOverlayPolicyTargetKind::Namespace,
                target: String::from("ui.legal"),
                op: ModI18nOverlayDeltaOpKind::Add,
                base_policy: None,
                target_policy: Some(ModI18nOverlayLockPolicy::Protected),
            }],
            contract_deltas: vec![ModI18nOverlayPlaceholderContractDelta {
                message_key: String::from("ui.menu.welcome"),
                op: ModI18nOverlayDeltaOpKind::Add,
                base_placeholders: None,
                target_placeholders: Some(BTreeSet::from([String::from("player")])),
            }],
            preflight_audit: ModI18nOverlayDeltaPreflightAudit::default(),
            tags: BTreeSet::from([String::from("spec-297"), String::from("i18n")]),
            metadata: BTreeMap::from([(String::from("channel"), String::from("stable"))]),
        })
        .expect("build sample snapshot")
    }

    #[test]
    fn ron_roundtrip_and_dual_digest_determinism() {
        let snap = sample_snapshot(1, 1);
        let ron = to_canonical_mod_i18n_overlay_delta_patch_ron(&snap).expect("encode ron");
        assert!(ron.ends_with('\n'));
        assert!(!ron.contains('\r'));
        let parsed =
            parse_mod_i18n_overlay_delta_patch_snapshot_str(&ron, "unit_test").expect("parse ron");
        assert_eq!(parsed, snap);
        assert_eq!(parsed.compute_payload_blake3_hex(), snap.payload_blake3_hex);
        assert_eq!(parsed.compute_content_blake3_hex(), snap.content_blake3_hex);
    }

    #[test]
    fn parser_rejects_unknown_field_and_float() {
        let snap = sample_snapshot(1, 1);
        let ron = to_canonical_mod_i18n_overlay_delta_patch_ron(&snap).expect("encode ron");
        let with_unknown =
            ron.replacen("schema_version: 1,", "schema_version: 1,\n    rogue: 1,", 1);
        let err = parse_mod_i18n_overlay_delta_patch_snapshot_str(&with_unknown, "unknown")
            .expect_err("must reject unknown field");
        assert!(err.contains("unknown RON field"));

        let with_float = ron.replacen(
            "target_priority: Some(10)",
            "target_priority: Some(10.5)",
            1,
        );
        let err_float = parse_mod_i18n_overlay_delta_patch_snapshot_str(&with_float, "float")
            .expect_err("must reject float");
        assert!(err_float.contains("floating-point"));
    }

    #[test]
    fn history_file_name_roundtrip() {
        let name = mod_i18n_overlay_delta_patch_history_file_name(42);
        assert_eq!(name, "seq_00000000000000000042.mod_i18n_overlay_patch.ron");
        assert_eq!(
            parse_mod_i18n_overlay_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_mod_i18n_overlay_delta_patch_history_sequence(
                "seq_00000000000000000000.mod_i18n_overlay_patch.ron"
            ),
            None
        );
    }

    #[test]
    fn diff_between_two_snapshots_is_deterministic() {
        let s1 = sample_snapshot(1, 1);
        let s2 = sample_snapshot(2, 2);
        let d_a = compute_mod_i18n_overlay_delta_patch_diff(&s1, &s2).expect("diff a");
        let d_b = compute_mod_i18n_overlay_delta_patch_diff(&s1, &s2).expect("diff b");
        assert_eq!(d_a, d_b);
        assert!(!d_a.is_empty());
        assert_eq!(d_a.entry_delta_changes.len(), 1);
        assert_eq!(
            d_a.entry_delta_changes[0].change,
            ModI18nOverlayDeltaPatchDiffChangeKind::Modified
        );
    }
}

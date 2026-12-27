//! Mod 配置文件集存储离线校验与审计 CLI 模块（Spec #293 · Hub 轨道）。
//!
//! 本模块与 `unbound-engine-persist::mod_profile_store` 保持 100% 线协议与域隔离 BLAKE3
//! 完整性摘要同构，提供 `unbound-engine-hub mod-profile-store` 子命令，覆盖以下五项确定性离线操作：
//! - `inspect`：检视配置档存储目录布局、激活指针、全部配置档主文件、历史世代快照、隔离区与残留 `.tmp`；
//! - `verify`：逐文件校验结构合法性、未知字段拒绝、路径与 `profile_id`/世代绑定、激活指针一致性及域隔离 BLAKE3 摘要（支持 `--strict` 与 `--seq <u64>`）；
//! - `diff`：对比同一配置档任意两个世代快照的结构化差异并可选执行差异门禁；
//! - `audit`：对配置档演进链与启用/禁用/固定项、锁文件绑定、预发布版本及黑/白名单策略执行离线合规审计；
//! - `prune`：安全修剪超限历史快照、隔离区坏文件与残留 `.tmp` 临时文件（始终保护当前激活配置档与激活世代，支持 `--dry-run`）。
//!
//! ## 专属退出码约定（与既有退出码严格不冲突）
//! - `0`（`EXIT_OK`）：操作成功且全部校验/审计门禁通过；
//! - `114`（`EXIT_MOD_PROFILE_STORE_VERIFY_FAILED`）：离线完整性校验失败（文件损坏、未知字段、BLAKE3 摘要篡改、激活绑定不匹配或 `--strict` 残留文件）；
//! - `115`（`EXIT_MOD_PROFILE_STORE_AUDIT_VIOLATION`）：配置策略审计或差异门禁违规；
//! - `116`（`EXIT_MOD_PROFILE_STORE_IO_OR_FORMAT_ERROR`）：存储目录/配置档/世代缺失、读写 I/O 错误、参数非法或输出格式错误。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::{ModSemVer, is_valid_hex_digest, is_valid_mod_id};
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_MOD_PROFILE_STORE_IO_OR_FORMAT_ERROR, EXIT_MOD_PROFILE_STORE_VERIFY_FAILED, HubError,
};

/// CLI 结构化 JSON/RON 报告模式版本号。
pub const MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION: u64 = 1;

/// 持久化 Mod 配置档文档模式版本号（与 `unbound-engine-persist::mod_profile_store` 对齐）。
pub const MOD_PROFILE_DOCUMENT_SCHEMA_VERSION: u32 = 1;

/// 持久化激活配置档指针模式版本号（与 `unbound-engine-persist::mod_profile_store` 对齐）。
pub const MOD_PROFILE_ACTIVE_SCHEMA_VERSION: u32 = 1;

/// 默认配置档存储根目录名。
pub const MOD_PROFILE_STORE_DIR_NAME: &str = "mod_profiles";

/// 配置档当前主文件子目录名。
pub const MOD_PROFILE_PROFILES_DIR_NAME: &str = "profiles";

/// 配置档历史世代快照子目录名。
pub const MOD_PROFILE_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const MOD_PROFILE_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 当前激活配置档指针文件名。
pub const MOD_PROFILE_ACTIVE_FILE_NAME: &str = "active_profile.ron";

/// 配置档文件标准扩展名。
pub const MOD_PROFILE_FILE_EXTENSION: &str = ".profile.ron";

/// 配置档原子替换备份文件后缀。
pub const MOD_PROFILE_BACKUP_SUFFIX: &str = ".bak";

/// 配置档原子写入临时文件后缀。
pub const MOD_PROFILE_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const MOD_PROFILE_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 配置档文档内容完整性 BLAKE3 摘要域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const MOD_PROFILE_DOCUMENT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-profile-document:v1\0";

/// 激活配置档指针完整性 BLAKE3 摘要域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const MOD_PROFILE_ACTIVE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-profile-active-pointer:v1\0";

/// 两版配置档差异报告 BLAKE3 域隔离前缀。
pub const MOD_PROFILE_DIFF_DIGEST_DOMAIN: &[u8] = b"unbound-engine-hub:mod-profile-diff:v1\0";

/// Hub CLI 报告确定性 BLAKE3 域隔离前缀。
pub const MOD_PROFILE_STORE_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-profile-store-cli:v1\0";

/// `profile_id` 允许的最小长度（字节）。
pub const MOD_PROFILE_ID_MIN_LEN: usize = 1;

/// `profile_id` 允许的最大长度（字节）。
pub const MOD_PROFILE_ID_MAX_LEN: usize = 64;

/// 配置档显示名称允许的最大长度（字节）。
pub const MOD_PROFILE_NAME_MAX_LEN: usize = 128;

/// 单个配置档允许的最大 Mod 条目数量。
pub const MOD_PROFILE_MAX_ENTRIES: usize = 256;

/// 默认有界历史快照保留上限。
pub const MOD_PROFILE_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史快照保留上限。
pub const MOD_PROFILE_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区坏文件保留上限。
pub const MOD_PROFILE_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件保留上限。
pub const MOD_PROFILE_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const MOD_PROFILE_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// 最大 RON/JSON 嵌套深度。
pub const MAX_MOD_PROFILE_STORE_RON_DEPTH: usize = 64;

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModProfileStoreOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl ModProfileStoreOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "unsupported output format `{other}` (expected `text`, `json`, or `ron`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModProfileStoreIntegrityStatus {
    Healthy,
    Empty,
    Corrupted,
}

impl ModProfileStoreIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Empty => "empty",
            Self::Corrupted => "corrupted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModProfileAuditRiskLevel {
    Clean,
    Advisory,
    Elevated,
    Blocked,
}

impl ModProfileAuditRiskLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Advisory => "advisory",
            Self::Elevated => "elevated",
            Self::Blocked => "blocked",
        }
    }

    #[must_use]
    pub const fn ron_variant(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Advisory => "Advisory",
            Self::Elevated => "Elevated",
            Self::Blocked => "Blocked",
        }
    }

    pub fn parse_cli(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "clean" => Ok(Self::Clean),
            "advisory" => Ok(Self::Advisory),
            "elevated" => Ok(Self::Elevated),
            "blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "unsupported risk level `{other}` (expected `clean`, `advisory`, `elevated`, or `blocked`)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModProfileStoreEntry {
    pub mod_id: String,
    pub enabled: bool,
    pub pinned: bool,
    pub declared_version: String,
}

impl ModProfileStoreEntry {
    pub fn new(
        mod_id: impl Into<String>,
        enabled: bool,
        pinned: bool,
        declared_version: impl Into<String>,
    ) -> Result<Self, String> {
        let entry = Self {
            mod_id: mod_id.into(),
            enabled,
            pinned,
            declared_version: declared_version.into(),
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_mod_id(&self.mod_id) {
            return Err(format!("invalid mod_id `{}`", self.mod_id));
        }
        ModSemVer::parse(&self.declared_version).map_err(|err| {
            format!(
                "invalid declared_version `{}` for mod `{}`: {err}",
                self.declared_version, self.mod_id
            )
        })?;
        Ok(())
    }

    #[must_use]
    pub fn is_prerelease(&self) -> bool {
        self.declared_version.contains('-')
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreDocument {
    pub schema_version: u32,
    pub profile_id: String,
    pub name: String,
    pub entries: Vec<ModProfileStoreEntry>,
    pub lockfile_blake3_hex: Option<String>,
    pub generation: u64,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub content_blake3_hex: String,
}

impl ModProfileStoreDocument {
    pub fn new(
        profile_id: impl Into<String>,
        name: impl Into<String>,
        entries: Vec<ModProfileStoreEntry>,
        lockfile_blake3_hex: Option<String>,
        generation: u64,
    ) -> Result<Self, String> {
        Self::with_metadata(
            profile_id,
            name,
            entries,
            lockfile_blake3_hex,
            generation,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    pub fn with_metadata(
        profile_id: impl Into<String>,
        name: impl Into<String>,
        entries: Vec<ModProfileStoreEntry>,
        lockfile_blake3_hex: Option<String>,
        generation: u64,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let mut doc = Self {
            schema_version: MOD_PROFILE_DOCUMENT_SCHEMA_VERSION,
            profile_id: profile_id.into(),
            name: name.into(),
            entries,
            lockfile_blake3_hex,
            generation,
            tags,
            metadata,
            content_blake3_hex: String::new(),
        };
        doc.validate_fields()?;
        doc.content_blake3_hex = doc.compute_content_blake3_hex();
        Ok(doc)
    }

    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut payload = String::with_capacity(512);
        write_profile_payload_ron(self, &mut payload);
        let digest = compute_persist_domain_digest(MOD_PROFILE_DOCUMENT_DIGEST_DOMAIN, &payload);
        hash_to_hex(&digest)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_fields()?;
        if !is_valid_hex_digest(&self.content_blake3_hex) {
            return Err(format!(
                "invalid 64-char lowercase BLAKE3 hex in content_blake3_hex: `{}`",
                self.content_blake3_hex
            ));
        }
        let actual = self.compute_content_blake3_hex();
        if actual != self.content_blake3_hex {
            return Err(format!(
                "integrity mismatch in mod profile `{}` gen {}: expected {}, got {actual}",
                self.profile_id, self.generation, self.content_blake3_hex
            ));
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != MOD_PROFILE_DOCUMENT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported mod_profile schema_version {} (expected {MOD_PROFILE_DOCUMENT_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        validate_mod_profile_id(&self.profile_id)?;
        validate_mod_profile_name(&self.name)?;
        if self.generation == 0 {
            return Err(String::from("invalid profile generation 0 (must be >= 1)"));
        }
        if self.entries.len() > MOD_PROFILE_MAX_ENTRIES {
            return Err(format!(
                "mod profile entry count {} exceeds maximum allowed {MOD_PROFILE_MAX_ENTRIES}",
                self.entries.len()
            ));
        }
        let mut seen_mods = BTreeSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !seen_mods.insert(entry.mod_id.as_str()) {
                return Err(format!(
                    "duplicate mod_id `{}` in mod profile `{}`",
                    entry.mod_id, self.profile_id
                ));
            }
        }
        if let Some(lockfile_hex) = &self.lockfile_blake3_hex
            && !is_valid_hex_digest(lockfile_hex)
        {
            return Err(format!(
                "invalid 64-char lowercase BLAKE3 hex in lockfile_blake3_hex: `{lockfile_hex}`"
            ));
        }
        validate_profile_tags(&self.tags)?;
        validate_profile_metadata(&self.metadata)?;
        Ok(())
    }

    #[must_use]
    pub fn enabled_mod_count(&self) -> usize {
        self.entries.iter().filter(|e| e.enabled).count()
    }

    #[must_use]
    pub fn disabled_mod_count(&self) -> usize {
        self.entries.iter().filter(|e| !e.enabled).count()
    }

    #[must_use]
    pub fn pinned_mod_count(&self) -> usize {
        self.entries.iter().filter(|e| e.pinned).count()
    }

    #[must_use]
    pub fn unpinned_enabled_mod_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.enabled && !e.pinned)
            .count()
    }

    #[must_use]
    pub fn prerelease_enabled_mod_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.enabled && e.is_prerelease())
            .count()
    }

    pub fn to_canonical_ron(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = String::with_capacity(512);
        write_profile_document_ron(self, &mut out);
        out.push('\n');
        Ok(out)
    }

    pub fn to_canonical_json(&self) -> Result<String, String> {
        self.validate()?;
        let entries_json: Vec<JsonValue> = self
            .entries
            .iter()
            .map(|entry| {
                JsonValue::object([
                    (
                        "declared_version",
                        JsonValue::string(&entry.declared_version),
                    ),
                    ("enabled", JsonValue::Bool(entry.enabled)),
                    ("mod_id", JsonValue::string(&entry.mod_id)),
                    ("pinned", JsonValue::Bool(entry.pinned)),
                ])
            })
            .collect();
        let tags_json: Vec<JsonValue> = self.tags.iter().map(JsonValue::string).collect();
        let meta_json = JsonValue::object(
            self.metadata
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::string(v))),
        );
        let lockfile_hex = match &self.lockfile_blake3_hex {
            Some(hex) => JsonValue::string(hex),
            None => JsonValue::Null,
        };
        let mut rendered = JsonValue::object([
            (
                "content_blake3_hex",
                JsonValue::string(&self.content_blake3_hex),
            ),
            ("entries", JsonValue::Array(entries_json)),
            ("generation", JsonValue::U64(self.generation)),
            ("lockfile_blake3_hex", lockfile_hex),
            ("metadata", meta_json),
            ("name", JsonValue::string(&self.name)),
            ("profile_id", JsonValue::string(&self.profile_id)),
            (
                "schema_version",
                JsonValue::U64(u64::from(self.schema_version)),
            ),
            ("tags", JsonValue::Array(tags_json)),
        ])
        .to_pretty_string();
        rendered.push('\n');
        Ok(rendered)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreActivePointer {
    pub schema_version: u32,
    pub active_profile_id: String,
    pub active_generation: u64,
    pub profile_content_blake3_hex: String,
    pub pointer_blake3_hex: String,
}

impl ModProfileStoreActivePointer {
    pub fn from_document(doc: &ModProfileStoreDocument) -> Result<Self, String> {
        doc.validate()?;
        let mut ptr = Self {
            schema_version: MOD_PROFILE_ACTIVE_SCHEMA_VERSION,
            active_profile_id: doc.profile_id.clone(),
            active_generation: doc.generation,
            profile_content_blake3_hex: doc.content_blake3_hex.clone(),
            pointer_blake3_hex: String::new(),
        };
        ptr.pointer_blake3_hex = ptr.compute_pointer_blake3_hex();
        Ok(ptr)
    }

    #[must_use]
    pub fn compute_pointer_blake3_hex(&self) -> String {
        let mut payload = String::with_capacity(256);
        payload.push_str("(\n");
        let _ = writeln!(payload, "    schema_version: {},", self.schema_version);
        let _ = writeln!(
            payload,
            "    active_profile_id: \"{}\",",
            escape_ron_str(&self.active_profile_id)
        );
        let _ = writeln!(
            payload,
            "    active_generation: {},",
            self.active_generation
        );
        let _ = writeln!(
            payload,
            "    profile_content_blake3_hex: \"{}\",",
            escape_ron_str(&self.profile_content_blake3_hex)
        );
        payload.push(')');
        let digest = compute_persist_domain_digest(MOD_PROFILE_ACTIVE_DIGEST_DOMAIN, &payload);
        hash_to_hex(&digest)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != MOD_PROFILE_ACTIVE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported mod_profile_active_pointer schema_version {} (expected {MOD_PROFILE_ACTIVE_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        validate_mod_profile_id(&self.active_profile_id)?;
        if self.active_generation == 0 {
            return Err(String::from("invalid active_generation 0 (must be >= 1)"));
        }
        if !is_valid_hex_digest(&self.profile_content_blake3_hex) {
            return Err(format!(
                "invalid 64-char lowercase BLAKE3 hex in profile_content_blake3_hex: `{}`",
                self.profile_content_blake3_hex
            ));
        }
        if !is_valid_hex_digest(&self.pointer_blake3_hex) {
            return Err(format!(
                "invalid 64-char lowercase BLAKE3 hex in pointer_blake3_hex: `{}`",
                self.pointer_blake3_hex
            ));
        }
        let actual = self.compute_pointer_blake3_hex();
        if actual != self.pointer_blake3_hex {
            return Err(format!(
                "integrity mismatch in active_profile pointer: expected {}, got {actual}",
                self.pointer_blake3_hex
            ));
        }
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, String> {
        self.validate()?;
        let mut out = String::with_capacity(256);
        out.push_str("(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(
            out,
            "    active_profile_id: \"{}\",",
            escape_ron_str(&self.active_profile_id)
        );
        let _ = writeln!(out, "    active_generation: {},", self.active_generation);
        let _ = writeln!(
            out,
            "    profile_content_blake3_hex: \"{}\",",
            escape_ron_str(&self.profile_content_blake3_hex)
        );
        let _ = writeln!(
            out,
            "    pointer_blake3_hex: \"{}\",",
            escape_ron_str(&self.pointer_blake3_hex)
        );
        out.push_str(")\n");
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreSummary {
    pub profile_id: String,
    pub name: String,
    pub generation: u64,
    pub entry_count: usize,
    pub enabled_count: usize,
    pub disabled_count: usize,
    pub pinned_count: usize,
    pub unpinned_enabled_count: usize,
    pub prerelease_enabled_count: usize,
    pub has_lockfile: bool,
    pub lockfile_blake3_hex: Option<String>,
    pub content_blake3_hex: String,
    pub is_active: bool,
}

impl ModProfileStoreSummary {
    #[must_use]
    pub fn from_document(doc: &ModProfileStoreDocument, is_active: bool) -> Self {
        Self {
            profile_id: doc.profile_id.clone(),
            name: doc.name.clone(),
            generation: doc.generation,
            entry_count: doc.entries.len(),
            enabled_count: doc.enabled_mod_count(),
            disabled_count: doc.disabled_mod_count(),
            pinned_count: doc.pinned_mod_count(),
            unpinned_enabled_count: doc.unpinned_enabled_mod_count(),
            prerelease_enabled_count: doc.prerelease_enabled_mod_count(),
            has_lockfile: doc.lockfile_blake3_hex.is_some(),
            lockfile_blake3_hex: doc.lockfile_blake3_hex.clone(),
            content_blake3_hex: doc.content_blake3_hex.clone(),
            is_active,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreProfileItem {
    pub profile_id: String,
    pub file_name: String,
    pub valid: bool,
    pub backup_present: bool,
    pub backup_valid: bool,
    pub summary: Option<ModProfileStoreSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreHistoryItem {
    pub profile_id: String,
    pub file_name: String,
    pub file_generation: u64,
    pub valid: bool,
    pub summary: Option<ModProfileStoreSummary>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModProfileStoreDiffKind {
    Added,
    Removed,
    Modified,
}

impl ModProfileStoreDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreEntryDiff {
    pub mod_id: String,
    pub kind: ModProfileStoreDiffKind,
    pub before_enabled: Option<bool>,
    pub after_enabled: Option<bool>,
    pub before_pinned: Option<bool>,
    pub after_pinned: Option<bool>,
    pub before_version: Option<String>,
    pub after_version: Option<String>,
    pub before_load_order: Option<usize>,
    pub after_load_order: Option<usize>,
    pub load_order_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreDiff {
    pub profile_id: String,
    pub from_generation: u64,
    pub to_generation: u64,
    pub from_name: String,
    pub to_name: String,
    pub from_content_blake3_hex: String,
    pub to_content_blake3_hex: String,
    pub name_changed: bool,
    pub lockfile_changed: bool,
    pub before_lockfile_blake3_hex: Option<String>,
    pub after_lockfile_blake3_hex: Option<String>,
    pub enabled_count_delta: i64,
    pub disabled_count_delta: i64,
    pub pinned_count_delta: i64,
    pub unpinned_enabled_delta: i64,
    pub entry_diffs: Vec<ModProfileStoreEntryDiff>,
    pub added_tags: BTreeSet<String>,
    pub removed_tags: BTreeSet<String>,
    pub changed_metadata_keys: BTreeSet<String>,
    pub diff_blake3_hex: String,
}

impl ModProfileStoreDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.name_changed
            && !self.lockfile_changed
            && self.entry_diffs.is_empty()
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
            && self.changed_metadata_keys.is_empty()
    }

    #[must_use]
    pub fn has_load_order_change(&self) -> bool {
        self.entry_diffs.iter().any(|d| d.load_order_changed)
    }

    #[must_use]
    pub fn has_unpin_regression(&self) -> bool {
        self.unpinned_enabled_delta > 0
            || self.entry_diffs.iter().any(|d| {
                (d.before_pinned == Some(true) && d.after_pinned == Some(false))
                    || (d.kind == ModProfileStoreDiffKind::Added
                        && d.after_enabled == Some(true)
                        && d.after_pinned == Some(false))
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreInspectOptions {
    pub store_dir: PathBuf,
    pub profile_id: Option<String>,
    pub format: ModProfileStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreInspectReport {
    pub store_dir: String,
    pub integrity_status: ModProfileStoreIntegrityStatus,
    pub active_pointer_present: bool,
    pub active_pointer_valid: bool,
    pub active_profile_id: Option<String>,
    pub active_generation: Option<u64>,
    pub active_pointer_error: Option<String>,
    pub active_backup_present: bool,
    pub active_backup_valid: bool,
    pub profiles: Vec<ModProfileStoreProfileItem>,
    pub valid_profile_count: usize,
    pub corrupted_profile_count: usize,
    pub history_items: Vec<ModProfileStoreHistoryItem>,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_files: Vec<String>,
    pub residual_tmp_files: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub profile_id: Option<String>,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub format: ModProfileStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreVerifyReport {
    pub store_dir: String,
    pub profile_id: Option<String>,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub verified: bool,
    pub checked_file_count: usize,
    pub valid_file_count: usize,
    pub failed_file_count: usize,
    pub stale_backup_count: usize,
    pub quarantine_file_count: usize,
    pub residual_tmp_count: usize,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreDiffOptions {
    pub store_dir: PathBuf,
    pub profile_id: Option<String>,
    pub from_seq: u64,
    pub to_seq: u64,
    pub fail_on_change: bool,
    pub fail_on_unpin: bool,
    pub fail_on_lockfile_change: bool,
    pub fail_on_order_change: bool,
    pub format: ModProfileStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreDiffReport {
    pub store_dir: String,
    pub fail_on_change: bool,
    pub fail_on_unpin: bool,
    pub fail_on_lockfile_change: bool,
    pub fail_on_order_change: bool,
    pub changed: bool,
    pub unpin_regressed: bool,
    pub lockfile_changed: bool,
    pub order_changed: bool,
    pub diff: ModProfileStoreDiff,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreAuditTransition {
    pub profile_id: String,
    pub from_generation: u64,
    pub to_generation: u64,
    pub added_mod_count: usize,
    pub removed_mod_count: usize,
    pub modified_mod_count: usize,
    pub lockfile_changed: bool,
    pub order_changed: bool,
    pub unpin_regressed: bool,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreAuditOptions {
    pub store_dir: PathBuf,
    pub profile_id: Option<String>,
    pub max_risk: Option<ModProfileAuditRiskLevel>,
    pub require_active: bool,
    pub require_lockfile: bool,
    pub require_all_pinned: bool,
    pub disallow_disabled: bool,
    pub disallow_prerelease: bool,
    pub max_enabled: Option<usize>,
    pub max_entries: Option<usize>,
    pub forbidden_mods: BTreeSet<String>,
    pub required_mods: BTreeSet<String>,
    pub format: ModProfileStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStoreAuditReport {
    pub store_dir: String,
    pub integrity_status: ModProfileStoreIntegrityStatus,
    pub risk_level: ModProfileAuditRiskLevel,
    pub audited_profile_ids: Vec<String>,
    pub active_profile_id: Option<String>,
    pub active_generation: Option<u64>,
    pub policy_gate_passed: bool,
    pub total_profile_count: usize,
    pub total_history_count: usize,
    pub valid_history_count: usize,
    pub corrupted_history_count: usize,
    pub quarantine_file_count: usize,
    pub transitions: Vec<ModProfileStoreAuditTransition>,
    pub findings: Vec<String>,
    pub gate_violations: Vec<String>,
    pub issues: Vec<String>,
    pub report_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStorePruneOptions {
    pub store_dir: PathBuf,
    pub profile_id: Option<String>,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub dry_run: bool,
    pub format: ModProfileStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStorePruneReport {
    pub store_dir: String,
    pub dry_run: bool,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub clean_tmp: bool,
    pub protected_active_profile_id: Option<String>,
    pub protected_active_generation: Option<u64>,
    pub pruned_history_files: Vec<String>,
    pub retained_history_count: usize,
    pub pruned_quarantine_files: Vec<String>,
    pub retained_quarantine_count: usize,
    pub cleaned_tmp_files: Vec<String>,
    pub report_blake3_hex: String,
}

#[must_use]
pub fn mod_profile_store_usage_text() -> String {
    [
        "unbound-engine-hub mod-profile-store - offline verification, diff, policy audit, and retention pruning for Mod profile stores (Spec #293)",
        "",
        "USAGE:",
        "  unbound-engine-hub mod-profile-store inspect (<store_dir> | --store <store_dir>) [--profile <id>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-profile-store verify (<store_dir> | --store <store_dir>) [--profile <id>] [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-profile-store diff (<store_dir> | --store <store_dir>) [--profile <id>] --from <seq> --to <seq> [--fail-on-change] [--fail-on-unpin] [--fail-on-lockfile-change] [--fail-on-order-change] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-profile-store audit (<store_dir> | --store <store_dir>) [--profile <id>] [--max-risk clean|advisory|elevated|blocked] [--require-active] [--require-lockfile] [--require-all-pinned] [--disallow-disabled] [--disallow-prerelease] [--max-enabled <usize>] [--max-entries <usize>] [--forbid-mod <mod_id>]... [--require-mod <mod_id>]... [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-profile-store prune (<store_dir> | --store <store_dir>) [--profile <id>] [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "",
        "EXIT CODES:",
        "  0   - Success (all integrity checks and policy gates passed)",
        "  114 - Verification failure (corrupted/tampered profile or active pointer, BLAKE3 mismatch, or strict residual files)",
        "  115 - Audit/diff policy gate violation",
        "  116 - Missing store/profile/generation, I/O error, invalid arguments/config, or format error",
    ]
    .join("\n")
}

#[must_use]
pub fn mod_profile_history_file_name(generation: u64) -> String {
    format!("gen_{generation:020}{MOD_PROFILE_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_mod_profile_history_generation(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix("gen_")?;
    let digits = rest.strip_suffix(MOD_PROFILE_FILE_EXTENSION)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let generation = digits.parse::<u64>().ok()?;
    if generation == 0 {
        None
    } else {
        Some(generation)
    }
}

pub fn validate_mod_profile_id(profile_id: &str) -> Result<(), String> {
    let bytes = profile_id.as_bytes();
    if bytes.len() < MOD_PROFILE_ID_MIN_LEN || bytes.len() > MOD_PROFILE_ID_MAX_LEN {
        return Err(format!(
            "invalid profile_id `{profile_id}`: length must be within {MOD_PROFILE_ID_MIN_LEN}..={MOD_PROFILE_ID_MAX_LEN} bytes"
        ));
    }
    if profile_id.contains("..")
        || profile_id.contains('/')
        || profile_id.contains('\\')
        || profile_id.contains('\0')
    {
        return Err(format!(
            "invalid profile_id `{profile_id}`: must not contain path traversal or separator characters"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "invalid profile_id `{profile_id}`: must start with a lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid profile_id `{profile_id}`: allowed characters are lowercase ASCII [a-z0-9_-]"
        ));
    }
    Ok(())
}

fn validate_mod_profile_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err(String::from("profile name must not be empty"));
    }
    if name.len() > MOD_PROFILE_NAME_MAX_LEN {
        return Err(format!(
            "profile name exceeds maximum length of {MOD_PROFILE_NAME_MAX_LEN} bytes"
        ));
    }
    if name.trim() != name {
        return Err(String::from(
            "profile name must not have leading or trailing whitespace",
        ));
    }
    if name.chars().any(char::is_control) {
        return Err(String::from(
            "profile name must not contain control characters",
        ));
    }
    Ok(())
}

fn validate_profile_tags(tags: &BTreeSet<String>) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "tags count {} exceeds maximum allowed {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.trim() != tag {
            return Err(format!("invalid tag `{tag}`"));
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(format!(
                "tag `{tag}` must contain only ASCII alphanumeric or '.', '_', '-', '/', ':'"
            ));
        }
    }
    Ok(())
}

fn validate_profile_metadata(metadata: &BTreeMap<String, String>) -> Result<(), String> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(format!(
            "metadata entry count {} exceeds maximum allowed {MAX_METADATA_COUNT}",
            metadata.len()
        ));
    }
    for (key, value) in metadata {
        if key.is_empty()
            || key.len() > MAX_METADATA_KEY_LEN
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err(format!("invalid metadata key `{key}`"));
        }
        if value.len() > MAX_METADATA_VALUE_LEN || value.chars().any(char::is_control) {
            return Err(format!("invalid metadata value for key `{key}`"));
        }
    }
    Ok(())
}

/// 原子写入一份 Mod 配置档至存储目录（自动归档上一世代至 `history/<profile_id>/` 并按需更新激活指针）。
pub fn save_mod_profile_store_document(
    store_dir: &Path,
    document: &ModProfileStoreDocument,
    set_active: bool,
) -> Result<(), String> {
    document.validate()?;
    let profiles_dir = store_dir.join(MOD_PROFILE_PROFILES_DIR_NAME);
    let hist_dir = store_dir
        .join(MOD_PROFILE_HISTORY_DIR_NAME)
        .join(&document.profile_id);
    fs::create_dir_all(&profiles_dir).map_err(|err| {
        format!(
            "failed to create profiles dir `{}`: {err}",
            normalize_display_path(&profiles_dir)
        )
    })?;
    fs::create_dir_all(&hist_dir).map_err(|err| {
        format!(
            "failed to create history dir `{}`: {err}",
            normalize_display_path(&hist_dir)
        )
    })?;

    let target_path = profiles_dir.join(format!(
        "{}{MOD_PROFILE_FILE_EXTENSION}",
        document.profile_id
    ));
    if target_path.exists() {
        let prev_bytes = fs::read(&target_path).map_err(|err| {
            format!(
                "failed to read existing profile `{}`: {err}",
                normalize_display_path(&target_path)
            )
        })?;
        let prev_text = std::str::from_utf8(&prev_bytes)
            .map_err(|err| format!("existing profile is not valid UTF-8: {err}"))?;
        let prev_doc = parse_mod_profile_store_document_str(prev_text)?;
        if document.generation <= prev_doc.generation {
            return Err(format!(
                "non-monotonic generation for profile `{}`: current={}, proposed={}",
                document.profile_id, prev_doc.generation, document.generation
            ));
        }
        let hist_path = hist_dir.join(mod_profile_history_file_name(prev_doc.generation));
        write_file_atomic(&hist_path, prev_text)?;
    }

    let canonical = document.to_canonical_ron()?;
    write_file_atomic(&target_path, &canonical)?;

    let active_path = store_dir.join(MOD_PROFILE_ACTIVE_FILE_NAME);
    let currently_active = if active_path.exists() {
        fs::read_to_string(&active_path)
            .ok()
            .and_then(|raw| parse_mod_profile_active_pointer_str(&raw).ok())
            .is_some_and(|ptr| ptr.active_profile_id == document.profile_id)
    } else {
        false
    };
    if set_active || currently_active {
        let ptr = ModProfileStoreActivePointer::from_document(document)?;
        let ptr_ron = ptr.to_canonical_ron()?;
        write_file_atomic(&active_path, &ptr_ron)?;
    }
    Ok(())
}

/// 切换存储中的当前激活配置档指针（写入 `active_profile.ron`）。
pub fn set_mod_profile_store_active_profile(
    store_dir: &Path,
    profile_id: &str,
) -> Result<ModProfileStoreActivePointer, String> {
    validate_mod_profile_id(profile_id)?;
    let profile_path = store_dir
        .join(MOD_PROFILE_PROFILES_DIR_NAME)
        .join(format!("{profile_id}{MOD_PROFILE_FILE_EXTENSION}"));
    if !profile_path.exists() {
        return Err(format!("mod profile `{profile_id}` not found"));
    }
    let doc = read_and_validate_profile_file(&profile_path, Some(profile_id), None)?;
    let ptr = ModProfileStoreActivePointer::from_document(&doc)?;
    let ptr_ron = ptr.to_canonical_ron()?;
    write_file_atomic(&store_dir.join(MOD_PROFILE_ACTIVE_FILE_NAME), &ptr_ron)?;
    Ok(ptr)
}

pub fn run_mod_profile_store_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some((action, rest)) = args.split_first() else {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_MISSING_SUBCOMMAND",
            ModProfileStoreOutputFormat::Text,
            &format!(
                "missing mod-profile-store action\n\n{}",
                mod_profile_store_usage_text()
            ),
        ));
    };

    match action.as_str() {
        "help" | "-h" | "--help" => Ok(mod_profile_store_usage_text()),
        "inspect" => run_inspect_cli(rest),
        "verify" => run_verify_cli(rest),
        "diff" => run_diff_cli(rest),
        "audit" => run_audit_cli(rest),
        "prune" => run_prune_cli(rest),
        other => Err(io_or_format_error(
            "MOD_PROFILE_STORE_UNKNOWN_ACTION",
            detect_requested_format(rest),
            &format!(
                "unknown mod-profile-store action `{other}` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
        )),
    }
}

pub fn inspect_mod_profile_store_cli(
    options: &ModProfileStoreInspectOptions,
) -> Result<(ModProfileStoreInspectReport, String), HubError> {
    if let Some(pid) = &options.profile_id {
        validate_mod_profile_id(pid).map_err(|msg| {
            io_or_format_error("MOD_PROFILE_STORE_INVALID_PROFILE_ID", options.format, &msg)
        })?;
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_inspect_report(&store_dir, options.profile_id.as_deref())
        .map_err(|msg| io_or_format_error("MOD_PROFILE_STORE_IO_ERROR", options.format, &msg))?;
    let rendered = render_inspect_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_file_atomic(out_path, &rendered).map_err(|msg| {
            io_or_format_error("MOD_PROFILE_STORE_OUT_WRITE_FAILED", options.format, &msg)
        })?;
    }
    if report.integrity_status == ModProfileStoreIntegrityStatus::Corrupted {
        return Err(HubError::ModProfileStoreVerifyFailed {
            code: "MOD_PROFILE_STORE_CORRUPTED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn verify_mod_profile_store_cli(
    options: &ModProfileStoreVerifyOptions,
) -> Result<(ModProfileStoreVerifyReport, String), HubError> {
    if let Some(pid) = &options.profile_id {
        validate_mod_profile_id(pid).map_err(|msg| {
            io_or_format_error("MOD_PROFILE_STORE_INVALID_PROFILE_ID", options.format, &msg)
        })?;
    }
    if options.target_seq == Some(0) {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_INVALID_SEQUENCE",
            options.format,
            "`--seq` must be >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let (report, missing_target) = build_verify_report(
        &store_dir,
        options.profile_id.as_deref(),
        options.strict,
        options.target_seq,
    )
    .map_err(|msg| io_or_format_error("MOD_PROFILE_STORE_IO_ERROR", options.format, &msg))?;
    let rendered = render_verify_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_file_atomic(out_path, &rendered).map_err(|msg| {
            io_or_format_error("MOD_PROFILE_STORE_OUT_WRITE_FAILED", options.format, &msg)
        })?;
    }
    if missing_target {
        return Err(HubError::ModProfileStoreIoOrFormatError {
            code: "MOD_PROFILE_STORE_TARGET_NOT_FOUND",
            report: rendered,
        });
    }
    if !report.verified {
        return Err(HubError::ModProfileStoreVerifyFailed {
            code: "MOD_PROFILE_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn diff_mod_profile_store_cli(
    options: &ModProfileStoreDiffOptions,
) -> Result<(ModProfileStoreDiffReport, String), HubError> {
    if let Some(pid) = &options.profile_id {
        validate_mod_profile_id(pid).map_err(|msg| {
            io_or_format_error("MOD_PROFILE_STORE_INVALID_PROFILE_ID", options.format, &msg)
        })?;
    }
    if options.from_seq == 0 || options.to_seq == 0 {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_INVALID_SEQUENCE",
            options.format,
            "`--from` and `--to` must both be >= 1",
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }

    let profile_id =
        resolve_target_profile_id(&store_dir, options.profile_id.as_deref(), options.format)?;
    let before =
        load_profile_for_generation(&store_dir, &profile_id, options.from_seq, options.format)?;
    let after =
        load_profile_for_generation(&store_dir, &profile_id, options.to_seq, options.format)?;
    let diff = compute_mod_profile_store_diff(&before, &after).map_err(|msg| {
        verify_failed_error(
            "MOD_PROFILE_STORE_DIFF_INVALID_DOCUMENT",
            options.format,
            &msg,
        )
    })?;

    let changed = !diff.is_empty();
    let unpin_regressed = diff.has_unpin_regression();
    let lockfile_changed = diff.lockfile_changed;
    let order_changed = diff.has_load_order_change();
    let mut report = ModProfileStoreDiffReport {
        store_dir: normalize_display_path(&store_dir),
        fail_on_change: options.fail_on_change,
        fail_on_unpin: options.fail_on_unpin,
        fail_on_lockfile_change: options.fail_on_lockfile_change,
        fail_on_order_change: options.fail_on_order_change,
        changed,
        unpin_regressed,
        lockfile_changed,
        order_changed,
        diff,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);
    let rendered = render_diff_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_file_atomic(out_path, &rendered).map_err(|msg| {
            io_or_format_error("MOD_PROFILE_STORE_OUT_WRITE_FAILED", options.format, &msg)
        })?;
    }

    let failed = (options.fail_on_change && changed)
        || (options.fail_on_unpin && unpin_regressed)
        || (options.fail_on_lockfile_change && lockfile_changed)
        || (options.fail_on_order_change && order_changed);
    if failed {
        return Err(HubError::ModProfileStoreAuditViolation {
            code: "MOD_PROFILE_STORE_DIFF_GATE_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn audit_mod_profile_store_cli(
    options: &ModProfileStoreAuditOptions,
) -> Result<(ModProfileStoreAuditReport, String), HubError> {
    if let Some(pid) = &options.profile_id {
        validate_mod_profile_id(pid).map_err(|msg| {
            io_or_format_error("MOD_PROFILE_STORE_INVALID_PROFILE_ID", options.format, &msg)
        })?;
    }
    for mod_id in options
        .forbidden_mods
        .iter()
        .chain(options.required_mods.iter())
    {
        if !is_valid_mod_id(mod_id) {
            return Err(io_or_format_error(
                "MOD_PROFILE_STORE_INVALID_MOD_ID",
                options.format,
                &format!("invalid mod_id `{mod_id}` in audit policy"),
            ));
        }
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = build_audit_report(&store_dir, options)
        .map_err(|msg| io_or_format_error("MOD_PROFILE_STORE_IO_ERROR", options.format, &msg))?;
    let rendered = render_audit_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_file_atomic(out_path, &rendered).map_err(|msg| {
            io_or_format_error("MOD_PROFILE_STORE_OUT_WRITE_FAILED", options.format, &msg)
        })?;
    }
    if report.integrity_status == ModProfileStoreIntegrityStatus::Corrupted {
        return Err(HubError::ModProfileStoreVerifyFailed {
            code: "MOD_PROFILE_STORE_CORRUPTED",
            report: rendered,
        });
    }
    if !report.policy_gate_passed {
        return Err(HubError::ModProfileStoreAuditViolation {
            code: "MOD_PROFILE_STORE_AUDIT_GATE_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

pub fn prune_mod_profile_store_cli(
    options: &ModProfileStorePruneOptions,
) -> Result<(ModProfileStorePruneReport, String), HubError> {
    if let Some(pid) = &options.profile_id {
        validate_mod_profile_id(pid).map_err(|msg| {
            io_or_format_error("MOD_PROFILE_STORE_INVALID_PROFILE_ID", options.format, &msg)
        })?;
    }
    if options.max_history == 0 || options.max_history > MOD_PROFILE_MAX_HISTORY_LIMIT {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-history must be in 1..={MOD_PROFILE_MAX_HISTORY_LIMIT}, got {}",
                options.max_history
            ),
        ));
    }
    if options.max_quarantine == 0 || options.max_quarantine > MOD_PROFILE_MAX_QUARANTINE_LIMIT {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_INVALID_CONFIG",
            options.format,
            &format!(
                "--max-quarantine must be in 1..={MOD_PROFILE_MAX_QUARANTINE_LIMIT}, got {}",
                options.max_quarantine
            ),
        ));
    }
    let store_dir = resolve_store_dir(&options.store_dir);
    if !store_dir.exists() {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_DIR_NOT_FOUND",
            options.format,
            &format!(
                "store directory `{}` does not exist",
                normalize_display_path(&store_dir)
            ),
        ));
    }
    let report = execute_prune(&store_dir, options).map_err(|msg| {
        io_or_format_error("MOD_PROFILE_STORE_PRUNE_FAILED", options.format, &msg)
    })?;
    let rendered = render_prune_report(&report, options.format);
    if let Some(out_path) = &options.out_path {
        write_file_atomic(out_path, &rendered).map_err(|msg| {
            io_or_format_error("MOD_PROFILE_STORE_OUT_WRITE_FAILED", options.format, &msg)
        })?;
    }
    Ok((report, rendered))
}

pub fn compute_mod_profile_store_diff(
    before: &ModProfileStoreDocument,
    after: &ModProfileStoreDocument,
) -> Result<ModProfileStoreDiff, String> {
    before.validate()?;
    after.validate()?;
    if before.profile_id != after.profile_id {
        return Err(format!(
            "cannot diff different profiles: `{}` vs `{}`",
            before.profile_id, after.profile_id
        ));
    }

    let before_map: BTreeMap<&str, (&ModProfileStoreEntry, usize)> = before
        .entries
        .iter()
        .enumerate()
        .map(|(idx, e)| (e.mod_id.as_str(), (e, idx)))
        .collect();
    let after_map: BTreeMap<&str, (&ModProfileStoreEntry, usize)> = after
        .entries
        .iter()
        .enumerate()
        .map(|(idx, e)| (e.mod_id.as_str(), (e, idx)))
        .collect();

    let mut all_mods: BTreeSet<&str> = BTreeSet::new();
    all_mods.extend(before_map.keys().copied());
    all_mods.extend(after_map.keys().copied());

    let mut entry_diffs = Vec::new();
    for mod_id in all_mods {
        match (before_map.get(mod_id), after_map.get(mod_id)) {
            (None, Some((after_entry, after_idx))) => {
                entry_diffs.push(ModProfileStoreEntryDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModProfileStoreDiffKind::Added,
                    before_enabled: None,
                    after_enabled: Some(after_entry.enabled),
                    before_pinned: None,
                    after_pinned: Some(after_entry.pinned),
                    before_version: None,
                    after_version: Some(after_entry.declared_version.clone()),
                    before_load_order: None,
                    after_load_order: Some(*after_idx),
                    load_order_changed: false,
                });
            }
            (Some((before_entry, before_idx)), None) => {
                entry_diffs.push(ModProfileStoreEntryDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModProfileStoreDiffKind::Removed,
                    before_enabled: Some(before_entry.enabled),
                    after_enabled: None,
                    before_pinned: Some(before_entry.pinned),
                    after_pinned: None,
                    before_version: Some(before_entry.declared_version.clone()),
                    after_version: None,
                    before_load_order: Some(*before_idx),
                    after_load_order: None,
                    load_order_changed: false,
                });
            }
            (Some((before_entry, before_idx)), Some((after_entry, after_idx))) => {
                let load_order_changed = before_idx != after_idx;
                if before_entry != after_entry || load_order_changed {
                    entry_diffs.push(ModProfileStoreEntryDiff {
                        mod_id: mod_id.to_owned(),
                        kind: ModProfileStoreDiffKind::Modified,
                        before_enabled: Some(before_entry.enabled),
                        after_enabled: Some(after_entry.enabled),
                        before_pinned: Some(before_entry.pinned),
                        after_pinned: Some(after_entry.pinned),
                        before_version: Some(before_entry.declared_version.clone()),
                        after_version: Some(after_entry.declared_version.clone()),
                        before_load_order: Some(*before_idx),
                        after_load_order: Some(*after_idx),
                        load_order_changed,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let added_tags: BTreeSet<String> = after.tags.difference(&before.tags).cloned().collect();
    let removed_tags: BTreeSet<String> = before.tags.difference(&after.tags).cloned().collect();
    let mut all_meta_keys: BTreeSet<&str> = BTreeSet::new();
    all_meta_keys.extend(before.metadata.keys().map(String::as_str));
    all_meta_keys.extend(after.metadata.keys().map(String::as_str));
    let mut changed_metadata_keys = BTreeSet::new();
    for key in all_meta_keys {
        if before.metadata.get(key) != after.metadata.get(key) {
            changed_metadata_keys.insert(key.to_owned());
        }
    }

    let name_changed = before.name != after.name;
    let lockfile_changed = before.lockfile_blake3_hex != after.lockfile_blake3_hex;
    let enabled_count_delta =
        usize_delta_i64(after.enabled_mod_count(), before.enabled_mod_count());
    let disabled_count_delta =
        usize_delta_i64(after.disabled_mod_count(), before.disabled_mod_count());
    let pinned_count_delta = usize_delta_i64(after.pinned_mod_count(), before.pinned_mod_count());
    let unpinned_enabled_delta = usize_delta_i64(
        after.unpinned_enabled_mod_count(),
        before.unpinned_enabled_mod_count(),
    );

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, &before.profile_id);
    hash_u64(&mut hasher, before.generation);
    hash_u64(&mut hasher, after.generation);
    hash_str(&mut hasher, &before.name);
    hash_str(&mut hasher, &after.name);
    hash_str(&mut hasher, &before.content_blake3_hex);
    hash_str(&mut hasher, &after.content_blake3_hex);
    hash_bool(&mut hasher, name_changed);
    hash_bool(&mut hasher, lockfile_changed);
    hash_opt_str(&mut hasher, before.lockfile_blake3_hex.as_deref());
    hash_opt_str(&mut hasher, after.lockfile_blake3_hex.as_deref());
    hasher.write_bytes(&enabled_count_delta.to_le_bytes());
    hasher.write_bytes(&disabled_count_delta.to_le_bytes());
    hasher.write_bytes(&pinned_count_delta.to_le_bytes());
    hasher.write_bytes(&unpinned_enabled_delta.to_le_bytes());
    hash_usize(&mut hasher, entry_diffs.len());
    for item in &entry_diffs {
        hash_str(&mut hasher, &item.mod_id);
        hash_str(&mut hasher, item.kind.as_str());
        hash_opt_bool(&mut hasher, item.before_enabled);
        hash_opt_bool(&mut hasher, item.after_enabled);
        hash_opt_bool(&mut hasher, item.before_pinned);
        hash_opt_bool(&mut hasher, item.after_pinned);
        hash_opt_str(&mut hasher, item.before_version.as_deref());
        hash_opt_str(&mut hasher, item.after_version.as_deref());
        hash_opt_usize(&mut hasher, item.before_load_order);
        hash_opt_usize(&mut hasher, item.after_load_order);
        hash_bool(&mut hasher, item.load_order_changed);
    }
    hash_usize(&mut hasher, added_tags.len());
    for tag in &added_tags {
        hash_str(&mut hasher, tag);
    }
    hash_usize(&mut hasher, removed_tags.len());
    for tag in &removed_tags {
        hash_str(&mut hasher, tag);
    }
    hash_usize(&mut hasher, changed_metadata_keys.len());
    for key in &changed_metadata_keys {
        hash_str(&mut hasher, key);
    }
    let diff_blake3_hex = hash_to_hex(&hasher.finalize());

    Ok(ModProfileStoreDiff {
        profile_id: before.profile_id.clone(),
        from_generation: before.generation,
        to_generation: after.generation,
        from_name: before.name.clone(),
        to_name: after.name.clone(),
        from_content_blake3_hex: before.content_blake3_hex.clone(),
        to_content_blake3_hex: after.content_blake3_hex.clone(),
        name_changed,
        lockfile_changed,
        before_lockfile_blake3_hex: before.lockfile_blake3_hex.clone(),
        after_lockfile_blake3_hex: after.lockfile_blake3_hex.clone(),
        enabled_count_delta,
        disabled_count_delta,
        pinned_count_delta,
        unpinned_enabled_delta,
        entry_diffs,
        added_tags,
        removed_tags,
        changed_metadata_keys,
        diff_blake3_hex,
    })
}

pub fn parse_mod_profile_store_document_str(
    input: &str,
) -> Result<ModProfileStoreDocument, String> {
    if input.len() > MOD_PROFILE_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "profile payload size {} exceeds maximum allowed {MOD_PROFILE_MAX_PAYLOAD_BYTES} bytes",
            input.len()
        ));
    }
    let normalized = normalize_lf(input);
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return Err(String::from("mod profile document is empty"));
    }
    let doc = if trimmed.starts_with('{') {
        decode_profile_json(&normalized)?
    } else {
        decode_profile_ron(&normalized)?
    };
    doc.validate()?;
    Ok(doc)
}

pub fn parse_mod_profile_active_pointer_str(
    input: &str,
) -> Result<ModProfileStoreActivePointer, String> {
    if input.len() > MOD_PROFILE_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "active pointer payload size {} exceeds maximum allowed {MOD_PROFILE_MAX_PAYLOAD_BYTES} bytes",
            input.len()
        ));
    }
    let normalized = normalize_lf(input);
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return Err(String::from("active_profile pointer is empty"));
    }
    let mut parser = RonParser::new(&normalized);
    let root = parser.parse_root()?;
    let RonValue::Struct(fields) = root else {
        return Err(String::from(
            "expected RON struct for active_profile pointer",
        ));
    };
    const ALLOWED_KEYS: &[&str] = &[
        "schema_version",
        "active_profile_id",
        "active_generation",
        "profile_content_blake3_hex",
        "pointer_blake3_hex",
    ];
    for key in fields.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in active_profile pointer"));
        }
    }
    let ptr = ModProfileStoreActivePointer {
        schema_version: u32::try_from(ron_require_u64(&fields, "schema_version")?)
            .map_err(|_| String::from("`schema_version` out of range"))?,
        active_profile_id: ron_require_string(&fields, "active_profile_id")?,
        active_generation: ron_require_u64(&fields, "active_generation")?,
        profile_content_blake3_hex: ron_require_string(&fields, "profile_content_blake3_hex")?,
        pointer_blake3_hex: ron_require_string(&fields, "pointer_blake3_hex")?,
    };
    ptr.validate()?;
    Ok(ptr)
}

// ============================================================================
// CLI Argument Parsing
// ============================================================================

fn detect_requested_format(args: &[String]) -> ModProfileStoreOutputFormat {
    let mut format = ModProfileStoreOutputFormat::Text;
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            format = ModProfileStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModProfileStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--format" {
            if let Some(val) = args.get(idx + 1)
                && let Ok(parsed) = ModProfileStoreOutputFormat::parse(val)
            {
                format = parsed;
            }
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            if let Ok(parsed) = ModProfileStoreOutputFormat::parse(val) {
                format = parsed;
            }
            idx += 1;
        } else {
            idx += 1;
        }
    }
    format
}

fn take_arg_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    format: ModProfileStoreOutputFormat,
) -> Result<&'a str, HubError> {
    let Some(val) = args.get(*idx + 1).map(String::as_str) else {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_INVALID_ARGS",
            format,
            &format!("missing value for `{flag}`"),
        ));
    };
    *idx += 2;
    Ok(val)
}

fn run_inspect_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut profile_id: Option<String> = None;
    let mut format = ModProfileStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let detected = detect_requested_format(args);

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_profile_store_usage_text());
        } else if arg == "--store" {
            let val = take_arg_value(args, &mut idx, "--store", detected)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--profile" {
            let val = take_arg_value(args, &mut idx, "--profile", detected)?;
            profile_id = Some(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--profile=") {
            profile_id = Some(val.to_owned());
            idx += 1;
        } else if arg == "--format" {
            let val = take_arg_value(args, &mut idx, "--format", detected)?;
            format = ModProfileStoreOutputFormat::parse(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModProfileStoreOutputFormat::parse(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = ModProfileStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModProfileStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = take_arg_value(args, &mut idx, "--out", detected)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(io_or_format_error(
                "MOD_PROFILE_STORE_INVALID_ARGS",
                detected,
                &format!("unknown flag `{arg}` for `mod-profile-store inspect`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(io_or_format_error(
                "MOD_PROFILE_STORE_INVALID_ARGS",
                detected,
                &format!("unexpected positional argument `{arg}` for `mod-profile-store inspect`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_INVALID_ARGS",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `inspect`",
        ));
    };

    let (_, rendered) = inspect_mod_profile_store_cli(&ModProfileStoreInspectOptions {
        store_dir,
        profile_id,
        format,
        out_path,
    })?;
    Ok(rendered)
}

fn run_verify_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut profile_id: Option<String> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut format = ModProfileStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let detected = detect_requested_format(args);

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_profile_store_usage_text());
        } else if arg == "--store" {
            let val = take_arg_value(args, &mut idx, "--store", detected)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--profile" {
            let val = take_arg_value(args, &mut idx, "--profile", detected)?;
            profile_id = Some(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--profile=") {
            profile_id = Some(val.to_owned());
            idx += 1;
        } else if arg == "--strict" {
            strict = true;
            idx += 1;
        } else if arg == "--seq" || arg == "--gen" {
            let val = take_arg_value(args, &mut idx, arg, detected)?;
            let parsed = val.parse::<u64>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `{arg}` integer `{val}`"),
                )
            })?;
            target_seq = Some(parsed);
        } else if let Some(val) = arg
            .strip_prefix("--seq=")
            .or_else(|| arg.strip_prefix("--gen="))
        {
            let parsed = val.parse::<u64>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--seq` integer `{val}`"),
                )
            })?;
            target_seq = Some(parsed);
            idx += 1;
        } else if arg == "--format" {
            let val = take_arg_value(args, &mut idx, "--format", detected)?;
            format = ModProfileStoreOutputFormat::parse(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModProfileStoreOutputFormat::parse(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = ModProfileStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModProfileStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = take_arg_value(args, &mut idx, "--out", detected)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(io_or_format_error(
                "MOD_PROFILE_STORE_INVALID_ARGS",
                detected,
                &format!("unknown flag `{arg}` for `mod-profile-store verify`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(io_or_format_error(
                "MOD_PROFILE_STORE_INVALID_ARGS",
                detected,
                &format!("unexpected positional argument `{arg}` for `mod-profile-store verify`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_INVALID_ARGS",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `verify`",
        ));
    };

    let (_, rendered) = verify_mod_profile_store_cli(&ModProfileStoreVerifyOptions {
        store_dir,
        profile_id,
        strict,
        target_seq,
        format,
        out_path,
    })?;
    Ok(rendered)
}

fn run_diff_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut profile_id: Option<String> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut fail_on_unpin = false;
    let mut fail_on_lockfile_change = false;
    let mut fail_on_order_change = false;
    let mut format = ModProfileStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let detected = detect_requested_format(args);

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_profile_store_usage_text());
        } else if arg == "--store" {
            let val = take_arg_value(args, &mut idx, "--store", detected)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--profile" {
            let val = take_arg_value(args, &mut idx, "--profile", detected)?;
            profile_id = Some(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--profile=") {
            profile_id = Some(val.to_owned());
            idx += 1;
        } else if arg == "--from" {
            let val = take_arg_value(args, &mut idx, "--from", detected)?;
            from_seq = Some(val.parse::<u64>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--from` integer `{val}`"),
                )
            })?);
        } else if let Some(val) = arg.strip_prefix("--from=") {
            from_seq = Some(val.parse::<u64>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--from` integer `{val}`"),
                )
            })?);
            idx += 1;
        } else if arg == "--to" {
            let val = take_arg_value(args, &mut idx, "--to", detected)?;
            to_seq = Some(val.parse::<u64>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--to` integer `{val}`"),
                )
            })?);
        } else if let Some(val) = arg.strip_prefix("--to=") {
            to_seq = Some(val.parse::<u64>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--to` integer `{val}`"),
                )
            })?);
            idx += 1;
        } else if arg == "--fail-on-change" {
            fail_on_change = true;
            idx += 1;
        } else if arg == "--fail-on-unpin" {
            fail_on_unpin = true;
            idx += 1;
        } else if arg == "--fail-on-lockfile-change" {
            fail_on_lockfile_change = true;
            idx += 1;
        } else if arg == "--fail-on-order-change" {
            fail_on_order_change = true;
            idx += 1;
        } else if arg == "--format" {
            let val = take_arg_value(args, &mut idx, "--format", detected)?;
            format = ModProfileStoreOutputFormat::parse(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModProfileStoreOutputFormat::parse(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = ModProfileStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModProfileStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = take_arg_value(args, &mut idx, "--out", detected)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(io_or_format_error(
                "MOD_PROFILE_STORE_INVALID_ARGS",
                detected,
                &format!("unknown flag `{arg}` for `mod-profile-store diff`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(io_or_format_error(
                "MOD_PROFILE_STORE_INVALID_ARGS",
                detected,
                &format!("unexpected positional argument `{arg}` for `mod-profile-store diff`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_INVALID_ARGS",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `diff`",
        ));
    };
    let (Some(from_seq), Some(to_seq)) = (from_seq, to_seq) else {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_INVALID_ARGS",
            format,
            "`diff` requires both `--from <seq>` and `--to <seq>`",
        ));
    };

    let (_, rendered) = diff_mod_profile_store_cli(&ModProfileStoreDiffOptions {
        store_dir,
        profile_id,
        from_seq,
        to_seq,
        fail_on_change,
        fail_on_unpin,
        fail_on_lockfile_change,
        fail_on_order_change,
        format,
        out_path,
    })?;
    Ok(rendered)
}

fn run_audit_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut profile_id: Option<String> = None;
    let mut max_risk: Option<ModProfileAuditRiskLevel> = None;
    let mut require_active = false;
    let mut require_lockfile = false;
    let mut require_all_pinned = false;
    let mut disallow_disabled = false;
    let mut disallow_prerelease = false;
    let mut max_enabled: Option<usize> = None;
    let mut max_entries: Option<usize> = None;
    let mut forbidden_mods = BTreeSet::new();
    let mut required_mods = BTreeSet::new();
    let mut format = ModProfileStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let detected = detect_requested_format(args);

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_profile_store_usage_text());
        } else if arg == "--store" {
            let val = take_arg_value(args, &mut idx, "--store", detected)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--profile" {
            let val = take_arg_value(args, &mut idx, "--profile", detected)?;
            profile_id = Some(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--profile=") {
            profile_id = Some(val.to_owned());
            idx += 1;
        } else if arg == "--max-risk" {
            let val = take_arg_value(args, &mut idx, "--max-risk", detected)?;
            max_risk = Some(ModProfileAuditRiskLevel::parse_cli(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?);
        } else if let Some(val) = arg.strip_prefix("--max-risk=") {
            max_risk = Some(ModProfileAuditRiskLevel::parse_cli(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?);
            idx += 1;
        } else if arg == "--require-active" {
            require_active = true;
            idx += 1;
        } else if arg == "--require-lockfile" {
            require_lockfile = true;
            idx += 1;
        } else if arg == "--require-all-pinned" {
            require_all_pinned = true;
            idx += 1;
        } else if arg == "--disallow-disabled" {
            disallow_disabled = true;
            idx += 1;
        } else if arg == "--disallow-prerelease" {
            disallow_prerelease = true;
            idx += 1;
        } else if arg == "--max-enabled" {
            let val = take_arg_value(args, &mut idx, "--max-enabled", detected)?;
            max_enabled = Some(val.parse::<usize>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-enabled` integer `{val}`"),
                )
            })?);
        } else if let Some(val) = arg.strip_prefix("--max-enabled=") {
            max_enabled = Some(val.parse::<usize>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-enabled` integer `{val}`"),
                )
            })?);
            idx += 1;
        } else if arg == "--max-entries" {
            let val = take_arg_value(args, &mut idx, "--max-entries", detected)?;
            max_entries = Some(val.parse::<usize>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-entries` integer `{val}`"),
                )
            })?);
        } else if let Some(val) = arg.strip_prefix("--max-entries=") {
            max_entries = Some(val.parse::<usize>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-entries` integer `{val}`"),
                )
            })?);
            idx += 1;
        } else if arg == "--forbid-mod" {
            let val = take_arg_value(args, &mut idx, "--forbid-mod", detected)?;
            forbidden_mods.insert(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--forbid-mod=") {
            forbidden_mods.insert(val.to_owned());
            idx += 1;
        } else if arg == "--require-mod" {
            let val = take_arg_value(args, &mut idx, "--require-mod", detected)?;
            required_mods.insert(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--require-mod=") {
            required_mods.insert(val.to_owned());
            idx += 1;
        } else if arg == "--format" {
            let val = take_arg_value(args, &mut idx, "--format", detected)?;
            format = ModProfileStoreOutputFormat::parse(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModProfileStoreOutputFormat::parse(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = ModProfileStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModProfileStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = take_arg_value(args, &mut idx, "--out", detected)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(io_or_format_error(
                "MOD_PROFILE_STORE_INVALID_ARGS",
                detected,
                &format!("unknown flag `{arg}` for `mod-profile-store audit`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(io_or_format_error(
                "MOD_PROFILE_STORE_INVALID_ARGS",
                detected,
                &format!("unexpected positional argument `{arg}` for `mod-profile-store audit`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_INVALID_ARGS",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `audit`",
        ));
    };

    let (_, rendered) = audit_mod_profile_store_cli(&ModProfileStoreAuditOptions {
        store_dir,
        profile_id,
        max_risk,
        require_active,
        require_lockfile,
        require_all_pinned,
        disallow_disabled,
        disallow_prerelease,
        max_enabled,
        max_entries,
        forbidden_mods,
        required_mods,
        format,
        out_path,
    })?;
    Ok(rendered)
}

fn run_prune_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut profile_id: Option<String> = None;
    let mut max_history = MOD_PROFILE_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = MOD_PROFILE_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut format = ModProfileStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let detected = detect_requested_format(args);

    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_profile_store_usage_text());
        } else if arg == "--store" {
            let val = take_arg_value(args, &mut idx, "--store", detected)?;
            store_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--store=") {
            store_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if arg == "--profile" {
            let val = take_arg_value(args, &mut idx, "--profile", detected)?;
            profile_id = Some(val.to_owned());
        } else if let Some(val) = arg.strip_prefix("--profile=") {
            profile_id = Some(val.to_owned());
            idx += 1;
        } else if arg == "--max-history" {
            let val = take_arg_value(args, &mut idx, "--max-history", detected)?;
            max_history = val.parse::<usize>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-history` integer `{val}`"),
                )
            })?;
        } else if let Some(val) = arg.strip_prefix("--max-history=") {
            max_history = val.parse::<usize>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-history` integer `{val}`"),
                )
            })?;
            idx += 1;
        } else if arg == "--max-quarantine" {
            let val = take_arg_value(args, &mut idx, "--max-quarantine", detected)?;
            max_quarantine = val.parse::<usize>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-quarantine` integer `{val}`"),
                )
            })?;
        } else if let Some(val) = arg.strip_prefix("--max-quarantine=") {
            max_quarantine = val.parse::<usize>().map_err(|_| {
                io_or_format_error(
                    "MOD_PROFILE_STORE_INVALID_ARGS",
                    detected,
                    &format!("invalid `--max-quarantine` integer `{val}`"),
                )
            })?;
            idx += 1;
        } else if arg == "--clean-tmp" {
            clean_tmp = true;
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--format" {
            let val = take_arg_value(args, &mut idx, "--format", detected)?;
            format = ModProfileStoreOutputFormat::parse(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?;
        } else if let Some(val) = arg.strip_prefix("--format=") {
            format = ModProfileStoreOutputFormat::parse(val).map_err(|msg| {
                io_or_format_error("MOD_PROFILE_STORE_INVALID_ARGS", detected, &msg)
            })?;
            idx += 1;
        } else if arg == "--json" {
            format = ModProfileStoreOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            format = ModProfileStoreOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let val = take_arg_value(args, &mut idx, "--out", detected)?;
            out_path = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(val));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(io_or_format_error(
                "MOD_PROFILE_STORE_INVALID_ARGS",
                detected,
                &format!("unknown flag `{arg}` for `mod-profile-store prune`"),
            ));
        } else if store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(io_or_format_error(
                "MOD_PROFILE_STORE_INVALID_ARGS",
                detected,
                &format!("unexpected positional argument `{arg}` for `mod-profile-store prune`"),
            ));
        }
    }

    let Some(store_dir) = store_dir else {
        return Err(io_or_format_error(
            "MOD_PROFILE_STORE_INVALID_ARGS",
            format,
            "missing `<store_dir>` or `--store <store_dir>` for `prune`",
        ));
    };

    let (_, rendered) = prune_mod_profile_store_cli(&ModProfileStorePruneOptions {
        store_dir,
        profile_id,
        max_history,
        max_quarantine,
        clean_tmp,
        dry_run,
        format,
        out_path,
    })?;
    Ok(rendered)
}

// ============================================================================
// Core Store Inspection, Verification, Audit & Pruning Engine
// ============================================================================

fn resolve_store_dir(dir: &Path) -> PathBuf {
    if dir.join(MOD_PROFILE_ACTIVE_FILE_NAME).exists()
        || dir.join(MOD_PROFILE_PROFILES_DIR_NAME).exists()
        || dir.join(MOD_PROFILE_HISTORY_DIR_NAME).exists()
        || dir.join(MOD_PROFILE_QUARANTINE_DIR_NAME).exists()
    {
        return dir.to_path_buf();
    }
    let nested = dir.join(MOD_PROFILE_STORE_DIR_NAME);
    if nested.exists() {
        return nested;
    }
    dir.to_path_buf()
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_PROFILE_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn read_and_validate_profile_file(
    path: &Path,
    expected_profile_id: Option<&str>,
    expected_generation: Option<u64>,
) -> Result<ModProfileStoreDocument, String> {
    let bytes = fs::read(path)
        .map_err(|err| format!("failed to read `{}`: {err}", normalize_display_path(path)))?;
    if bytes.len() > MOD_PROFILE_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "profile `{}` size {} exceeds maximum allowed {MOD_PROFILE_MAX_PAYLOAD_BYTES} bytes",
            normalize_display_path(path),
            bytes.len()
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|err| {
        format!(
            "profile `{}` is not valid UTF-8 (valid_up_to={}): {err}",
            normalize_display_path(path),
            err.valid_up_to()
        )
    })?;
    let doc = parse_mod_profile_store_document_str(text)?;
    if let Some(pid) = expected_profile_id
        && doc.profile_id != pid
    {
        return Err(format!(
            "profile_id mismatch in `{}`: path expects `{pid}`, payload has `{}`",
            normalize_display_path(path),
            doc.profile_id
        ));
    }
    if let Some(generation) = expected_generation
        && doc.generation != generation
    {
        return Err(format!(
            "generation mismatch in `{}`: filename expects gen={generation}, payload has gen={}",
            normalize_display_path(path),
            doc.generation
        ));
    }
    Ok(doc)
}

fn read_and_validate_active_pointer_file(
    path: &Path,
) -> Result<ModProfileStoreActivePointer, String> {
    let bytes = fs::read(path)
        .map_err(|err| format!("failed to read `{}`: {err}", normalize_display_path(path)))?;
    if bytes.len() > MOD_PROFILE_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "active pointer `{}` size {} exceeds maximum allowed {MOD_PROFILE_MAX_PAYLOAD_BYTES} bytes",
            normalize_display_path(path),
            bytes.len()
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|err| {
        format!(
            "active pointer `{}` is not valid UTF-8 (valid_up_to={}): {err}",
            normalize_display_path(path),
            err.valid_up_to()
        )
    })?;
    parse_mod_profile_active_pointer_str(text)
}

fn collect_sorted_profile_ids(
    store_dir: &Path,
    filter_profile: Option<&str>,
) -> Result<Vec<String>, String> {
    let profiles_dir = store_dir.join(MOD_PROFILE_PROFILES_DIR_NAME);
    let mut ids = BTreeSet::new();
    if profiles_dir.exists() {
        let entries = fs::read_dir(&profiles_dir).map_err(|err| {
            format!(
                "failed to read profiles directory `{}`: {err}",
                normalize_display_path(&profiles_dir)
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                format!(
                    "failed to read profile entry in `{}`: {err}",
                    normalize_display_path(&profiles_dir)
                )
            })?;
            if !entry.path().is_file() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && let Some(pid) = name.strip_suffix(MOD_PROFILE_FILE_EXTENSION)
                && filter_profile.is_none_or(|target| target == pid)
            {
                ids.insert(pid.to_owned());
            }
        }
    }
    Ok(ids.into_iter().collect())
}

fn collect_sorted_history_entries(
    store_dir: &Path,
    filter_profile: Option<&str>,
) -> Result<Vec<(String, u64, String, PathBuf)>, String> {
    let history_root = store_dir.join(MOD_PROFILE_HISTORY_DIR_NAME);
    if !history_root.exists() {
        return Ok(Vec::new());
    }
    let mut profile_dirs: BTreeSet<(String, PathBuf)> = BTreeSet::new();
    let entries = fs::read_dir(&history_root).map_err(|err| {
        format!(
            "failed to read history root `{}`: {err}",
            normalize_display_path(&history_root)
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            format!(
                "failed to read history root entry in `{}`: {err}",
                normalize_display_path(&history_root)
            )
        })?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if let Some(pid) = entry.file_name().to_str()
            && filter_profile.is_none_or(|target| target == pid)
        {
            profile_dirs.insert((pid.to_owned(), path));
        }
    }

    let mut items = Vec::new();
    for (pid, pdir) in profile_dirs {
        let h_entries = fs::read_dir(&pdir).map_err(|err| {
            format!(
                "failed to read profile history dir `{}`: {err}",
                normalize_display_path(&pdir)
            )
        })?;
        for h_entry in h_entries {
            let h_entry = h_entry.map_err(|err| {
                format!(
                    "failed to read history entry in `{}`: {err}",
                    normalize_display_path(&pdir)
                )
            })?;
            let path = h_entry.path();
            if !path.is_file() {
                continue;
            }
            if let Some(name) = h_entry.file_name().to_str()
                && let Some(generation) = parse_mod_profile_history_generation(name)
            {
                items.push((pid.clone(), generation, format!("{pid}/{name}"), path));
            }
        }
    }
    items.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    Ok(items)
}

fn collect_sorted_quarantine_files(quarantine_dir: &Path) -> Result<Vec<String>, String> {
    if !quarantine_dir.exists() {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(quarantine_dir).map_err(|err| {
        format!(
            "failed to read quarantine directory `{}`: {err}",
            normalize_display_path(quarantine_dir)
        )
    })?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            format!(
                "failed to read quarantine entry in `{}`: {err}",
                normalize_display_path(quarantine_dir)
            )
        })?;
        if entry.path().is_file()
            && let Some(name) = entry.file_name().to_str()
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn collect_residual_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    let mut scan_dirs: Vec<(String, PathBuf)> = vec![
        (String::new(), store_dir.to_path_buf()),
        (
            MOD_PROFILE_PROFILES_DIR_NAME.to_owned(),
            store_dir.join(MOD_PROFILE_PROFILES_DIR_NAME),
        ),
        (
            MOD_PROFILE_HISTORY_DIR_NAME.to_owned(),
            store_dir.join(MOD_PROFILE_HISTORY_DIR_NAME),
        ),
        (
            MOD_PROFILE_QUARANTINE_DIR_NAME.to_owned(),
            store_dir.join(MOD_PROFILE_QUARANTINE_DIR_NAME),
        ),
    ];

    let history_root = store_dir.join(MOD_PROFILE_HISTORY_DIR_NAME);
    if history_root.exists() {
        let mut subdirs = BTreeSet::new();
        let entries = fs::read_dir(&history_root).map_err(|err| {
            format!(
                "failed to scan `{}` for history subdirs: {err}",
                normalize_display_path(&history_root)
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                format!(
                    "failed to read entry in `{}`: {err}",
                    normalize_display_path(&history_root)
                )
            })?;
            let path = entry.path();
            if path.is_dir()
                && let Some(name) = entry.file_name().to_str()
            {
                subdirs.insert((format!("{MOD_PROFILE_HISTORY_DIR_NAME}/{name}"), path));
            }
        }
        scan_dirs.extend(subdirs);
    }

    let mut found = Vec::new();
    for (prefix, dir) in scan_dirs {
        if !dir.exists() {
            continue;
        }
        let entries = fs::read_dir(&dir).map_err(|err| {
            format!(
                "failed to scan `{}` for temp files: {err}",
                normalize_display_path(&dir)
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                format!(
                    "failed to read entry in `{}`: {err}",
                    normalize_display_path(&dir)
                )
            })?;
            if entry.path().is_file()
                && let Some(name) = entry.file_name().to_str()
                && name.ends_with(MOD_PROFILE_TEMP_SUFFIX)
            {
                if prefix.is_empty() {
                    found.push(name.to_owned());
                } else {
                    found.push(format!("{prefix}/{name}"));
                }
            }
        }
    }
    found.sort();
    Ok(found)
}

fn resolve_target_profile_id(
    store_dir: &Path,
    explicit: Option<&str>,
    format: ModProfileStoreOutputFormat,
) -> Result<String, HubError> {
    if let Some(pid) = explicit {
        return Ok(pid.to_owned());
    }
    let active_path = store_dir.join(MOD_PROFILE_ACTIVE_FILE_NAME);
    if active_path.exists() {
        let ptr = read_and_validate_active_pointer_file(&active_path).map_err(|msg| {
            verify_failed_error("MOD_PROFILE_STORE_ACTIVE_POINTER_CORRUPTED", format, &msg)
        })?;
        return Ok(ptr.active_profile_id);
    }
    let profile_ids = collect_sorted_profile_ids(store_dir, None)
        .map_err(|msg| io_or_format_error("MOD_PROFILE_STORE_IO_ERROR", format, &msg))?;
    if profile_ids.len() == 1 {
        return Ok(profile_ids[0].clone());
    }
    Err(io_or_format_error(
        "MOD_PROFILE_STORE_PROFILE_UNSPECIFIED",
        format,
        "cannot infer target profile: specify `--profile <id>` or ensure a valid `active_profile.ron` exists",
    ))
}

fn load_profile_for_generation(
    store_dir: &Path,
    profile_id: &str,
    generation: u64,
    format: ModProfileStoreOutputFormat,
) -> Result<ModProfileStoreDocument, HubError> {
    let hist_path = store_dir
        .join(MOD_PROFILE_HISTORY_DIR_NAME)
        .join(profile_id)
        .join(mod_profile_history_file_name(generation));
    if hist_path.exists() {
        return read_and_validate_profile_file(&hist_path, Some(profile_id), Some(generation))
            .map_err(|msg| {
                verify_failed_error("MOD_PROFILE_STORE_HISTORY_CORRUPTED", format, &msg)
            });
    }
    let primary_path = store_dir
        .join(MOD_PROFILE_PROFILES_DIR_NAME)
        .join(format!("{profile_id}{MOD_PROFILE_FILE_EXTENSION}"));
    if primary_path.exists() {
        match read_and_validate_profile_file(&primary_path, Some(profile_id), None) {
            Ok(doc) if doc.generation == generation => return Ok(doc),
            Ok(_) => {}
            Err(msg) => {
                return Err(verify_failed_error(
                    "MOD_PROFILE_STORE_PROFILE_CORRUPTED",
                    format,
                    &msg,
                ));
            }
        }
    }
    Err(io_or_format_error(
        "MOD_PROFILE_STORE_GENERATION_NOT_FOUND",
        format,
        &format!(
            "profile `{profile_id}` generation {generation} not found in store `{}`",
            normalize_display_path(store_dir)
        ),
    ))
}

fn build_inspect_report(
    store_dir: &Path,
    filter_profile: Option<&str>,
) -> Result<ModProfileStoreInspectReport, String> {
    let active_path = store_dir.join(MOD_PROFILE_ACTIVE_FILE_NAME);
    let active_bak = backup_path_for(&active_path);
    let profiles_dir = store_dir.join(MOD_PROFILE_PROFILES_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_PROFILE_QUARANTINE_DIR_NAME);

    let mut issues = Vec::new();
    let active_pointer_present = active_path.exists();
    let (active_pointer_valid, active_pointer, active_pointer_error) = if active_pointer_present {
        match read_and_validate_active_pointer_file(&active_path) {
            Ok(ptr) => (true, Some(ptr), None),
            Err(err) => {
                issues.push(format!("active_profile pointer corrupted: {err}"));
                (false, None, Some(err))
            }
        }
    } else {
        (false, None, None)
    };

    let active_backup_present = active_bak.exists();
    let active_backup_valid = if active_backup_present {
        match read_and_validate_active_pointer_file(&active_bak) {
            Ok(_) => true,
            Err(err) => {
                issues.push(format!("active_profile backup corrupted: {err}"));
                false
            }
        }
    } else {
        false
    };

    let profile_ids = collect_sorted_profile_ids(store_dir, filter_profile)?;
    let mut profiles = Vec::with_capacity(profile_ids.len());
    let mut valid_profile_count = 0_usize;
    let mut corrupted_profile_count = 0_usize;
    let mut loaded_docs: BTreeMap<String, ModProfileStoreDocument> = BTreeMap::new();

    for pid in profile_ids {
        let file_name = format!("{pid}{MOD_PROFILE_FILE_EXTENSION}");
        let path = profiles_dir.join(&file_name);
        let bak_path = backup_path_for(&path);
        let backup_present = bak_path.exists();
        let backup_valid = if backup_present {
            match read_and_validate_profile_file(&bak_path, Some(&pid), None) {
                Ok(_) => true,
                Err(err) => {
                    issues.push(format!("profile backup `{file_name}.bak` corrupted: {err}"));
                    false
                }
            }
        } else {
            false
        };

        let is_active = active_pointer
            .as_ref()
            .is_some_and(|ptr| ptr.active_profile_id == pid);
        match read_and_validate_profile_file(&path, Some(&pid), None) {
            Ok(doc) => {
                valid_profile_count += 1;
                let summary = ModProfileStoreSummary::from_document(&doc, is_active);
                loaded_docs.insert(pid.clone(), doc);
                profiles.push(ModProfileStoreProfileItem {
                    profile_id: pid,
                    file_name,
                    valid: true,
                    backup_present,
                    backup_valid,
                    summary: Some(summary),
                    error: None,
                });
            }
            Err(err) => {
                corrupted_profile_count += 1;
                issues.push(format!("profile `{file_name}` corrupted: {err}"));
                profiles.push(ModProfileStoreProfileItem {
                    profile_id: pid,
                    file_name,
                    valid: false,
                    backup_present,
                    backup_valid,
                    summary: None,
                    error: Some(err),
                });
            }
        }
    }

    // Verify active pointer binding to target profile when target profile is in scope
    if let Some(ptr) = &active_pointer
        && filter_profile.is_none_or(|f| f == ptr.active_profile_id)
    {
        match loaded_docs.get(&ptr.active_profile_id) {
            Some(doc) => {
                if doc.generation != ptr.active_generation
                    || doc.content_blake3_hex != ptr.profile_content_blake3_hex
                {
                    issues.push(format!(
                        "active_profile pointer binding mismatch for `{}`: pointer expects gen={} digest={}, profile has gen={} digest={}",
                        ptr.active_profile_id,
                        ptr.active_generation,
                        ptr.profile_content_blake3_hex,
                        doc.generation,
                        doc.content_blake3_hex
                    ));
                }
            }
            None => {
                let target_exists = profiles_dir
                    .join(format!(
                        "{}{MOD_PROFILE_FILE_EXTENSION}",
                        ptr.active_profile_id
                    ))
                    .exists();
                if !target_exists {
                    issues.push(format!(
                        "active_profile pointer references missing profile `{}`",
                        ptr.active_profile_id
                    ));
                }
            }
        }
    }

    let history_entries = collect_sorted_history_entries(store_dir, filter_profile)?;
    let mut history_items = Vec::with_capacity(history_entries.len());
    let mut valid_history_count = 0_usize;
    let mut corrupted_history_count = 0_usize;
    for (pid, generation, rel_name, path) in history_entries {
        match read_and_validate_profile_file(&path, Some(&pid), Some(generation)) {
            Ok(doc) => {
                valid_history_count += 1;
                history_items.push(ModProfileStoreHistoryItem {
                    profile_id: pid,
                    file_name: rel_name,
                    file_generation: generation,
                    valid: true,
                    summary: Some(ModProfileStoreSummary::from_document(&doc, false)),
                    error: None,
                });
            }
            Err(err) => {
                corrupted_history_count += 1;
                issues.push(format!("history `{rel_name}` corrupted: {err}"));
                history_items.push(ModProfileStoreHistoryItem {
                    profile_id: pid,
                    file_name: rel_name,
                    file_generation: generation,
                    valid: false,
                    summary: None,
                    error: Some(err),
                });
            }
        }
    }

    let quarantine_files = collect_sorted_quarantine_files(&quarantine_dir)?;
    let residual_tmp_files = collect_residual_tmp_files(store_dir)?;

    let has_corruption = (active_pointer_present && !active_pointer_valid)
        || (active_backup_present && !active_backup_valid)
        || corrupted_profile_count > 0
        || corrupted_history_count > 0
        || !issues.is_empty();
    let integrity_status = if has_corruption {
        ModProfileStoreIntegrityStatus::Corrupted
    } else if !active_pointer_present && valid_profile_count == 0 && valid_history_count == 0 {
        ModProfileStoreIntegrityStatus::Empty
    } else {
        ModProfileStoreIntegrityStatus::Healthy
    };

    let mut report = ModProfileStoreInspectReport {
        store_dir: normalize_display_path(store_dir),
        integrity_status,
        active_pointer_present,
        active_pointer_valid,
        active_profile_id: active_pointer.as_ref().map(|p| p.active_profile_id.clone()),
        active_generation: active_pointer.as_ref().map(|p| p.active_generation),
        active_pointer_error,
        active_backup_present,
        active_backup_valid,
        profiles,
        valid_profile_count,
        corrupted_profile_count,
        history_items,
        valid_history_count,
        corrupted_history_count,
        quarantine_files,
        residual_tmp_files,
        issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_inspect_report_digest(&report);
    Ok(report)
}

fn build_verify_report(
    store_dir: &Path,
    filter_profile: Option<&str>,
    strict: bool,
    target_seq: Option<u64>,
) -> Result<(ModProfileStoreVerifyReport, bool), String> {
    let active_path = store_dir.join(MOD_PROFILE_ACTIVE_FILE_NAME);
    let active_bak = backup_path_for(&active_path);
    let profiles_dir = store_dir.join(MOD_PROFILE_PROFILES_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_PROFILE_QUARANTINE_DIR_NAME);

    let quarantine_files = collect_sorted_quarantine_files(&quarantine_dir)?;
    let residual_tmp_files = collect_residual_tmp_files(store_dir)?;

    let mut checked_file_count = 0_usize;
    let mut valid_file_count = 0_usize;
    let mut failed_file_count = 0_usize;
    let mut stale_backup_count = 0_usize;
    let mut issues = Vec::new();
    let mut missing_target = false;

    if let Some(seq) = target_seq {
        // Resolve which profile to inspect for --seq
        let target_pid = if let Some(pid) = filter_profile {
            Some(pid.to_owned())
        } else if active_path.exists() {
            match read_and_validate_active_pointer_file(&active_path) {
                Ok(ptr) => Some(ptr.active_profile_id),
                Err(err) => {
                    checked_file_count += 1;
                    failed_file_count += 1;
                    issues.push(format!("active_profile pointer failed verification: {err}"));
                    None
                }
            }
        } else {
            let pids = collect_sorted_profile_ids(store_dir, None)?;
            if pids.len() == 1 {
                Some(pids[0].clone())
            } else {
                None
            }
        };

        if let Some(pid) = target_pid {
            let hist_path = store_dir
                .join(MOD_PROFILE_HISTORY_DIR_NAME)
                .join(&pid)
                .join(mod_profile_history_file_name(seq));
            let primary_path = profiles_dir.join(format!("{pid}{MOD_PROFILE_FILE_EXTENSION}"));
            if hist_path.exists() {
                checked_file_count += 1;
                match read_and_validate_profile_file(&hist_path, Some(&pid), Some(seq)) {
                    Ok(_) => valid_file_count += 1,
                    Err(err) => {
                        failed_file_count += 1;
                        issues.push(format!(
                            "history `{pid}` gen {seq} failed verification: {err}"
                        ));
                    }
                }
            } else if primary_path.exists() {
                checked_file_count += 1;
                match read_and_validate_profile_file(&primary_path, Some(&pid), None) {
                    Ok(doc) if doc.generation == seq => valid_file_count += 1,
                    Ok(_) => {
                        missing_target = true;
                        issues.push(format!("target profile `{pid}` gen {seq} not found"));
                    }
                    Err(err) => {
                        failed_file_count += 1;
                        issues.push(format!("profile `{pid}` failed verification: {err}"));
                    }
                }
            } else {
                missing_target = true;
                issues.push(format!("target profile `{pid}` gen {seq} not found"));
            }
        } else if failed_file_count == 0 {
            missing_target = true;
            issues.push(format!("target generation {seq} not found"));
        }
    } else {
        let mut active_ptr: Option<ModProfileStoreActivePointer> = None;
        if active_path.exists() {
            checked_file_count += 1;
            match read_and_validate_active_pointer_file(&active_path) {
                Ok(ptr) => {
                    valid_file_count += 1;
                    active_ptr = Some(ptr);
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("active_profile pointer failed verification: {err}"));
                }
            }
        }
        if active_bak.exists() {
            stale_backup_count += 1;
            checked_file_count += 1;
            match read_and_validate_active_pointer_file(&active_bak) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("active_profile backup failed verification: {err}"));
                }
            }
        }

        let mut loaded_docs: BTreeMap<String, ModProfileStoreDocument> = BTreeMap::new();
        for pid in collect_sorted_profile_ids(store_dir, filter_profile)? {
            let primary_path = profiles_dir.join(format!("{pid}{MOD_PROFILE_FILE_EXTENSION}"));
            checked_file_count += 1;
            match read_and_validate_profile_file(&primary_path, Some(&pid), None) {
                Ok(doc) => {
                    valid_file_count += 1;
                    loaded_docs.insert(pid.clone(), doc);
                }
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("profile `{pid}` failed verification: {err}"));
                }
            }
            let bak_path = backup_path_for(&primary_path);
            if bak_path.exists() {
                stale_backup_count += 1;
                checked_file_count += 1;
                match read_and_validate_profile_file(&bak_path, Some(&pid), None) {
                    Ok(_) => valid_file_count += 1,
                    Err(err) => {
                        failed_file_count += 1;
                        issues.push(format!("profile `{pid}` backup failed verification: {err}"));
                    }
                }
            }
        }

        if let Some(ptr) = &active_ptr
            && filter_profile.is_none_or(|f| f == ptr.active_profile_id)
        {
            match loaded_docs.get(&ptr.active_profile_id) {
                Some(doc) => {
                    if doc.generation != ptr.active_generation
                        || doc.content_blake3_hex != ptr.profile_content_blake3_hex
                    {
                        failed_file_count += 1;
                        issues.push(format!(
                            "active_profile pointer binding mismatch for `{}`",
                            ptr.active_profile_id
                        ));
                    }
                }
                None => {
                    if !profiles_dir
                        .join(format!(
                            "{}{MOD_PROFILE_FILE_EXTENSION}",
                            ptr.active_profile_id
                        ))
                        .exists()
                    {
                        failed_file_count += 1;
                        issues.push(format!(
                            "active_profile pointer references missing profile `{}`",
                            ptr.active_profile_id
                        ));
                    }
                }
            }
        }

        for (pid, generation, rel_name, path) in
            collect_sorted_history_entries(store_dir, filter_profile)?
        {
            checked_file_count += 1;
            match read_and_validate_profile_file(&path, Some(&pid), Some(generation)) {
                Ok(_) => valid_file_count += 1,
                Err(err) => {
                    failed_file_count += 1;
                    issues.push(format!("history `{rel_name}` failed verification: {err}"));
                }
            }
        }
    }

    if strict {
        if !quarantine_files.is_empty() {
            issues.push(format!(
                "strict verify failed: {} quarantine file(s) present",
                quarantine_files.len()
            ));
        }
        if !residual_tmp_files.is_empty() {
            issues.push(format!(
                "strict verify failed: {} residual .tmp file(s) present",
                residual_tmp_files.len()
            ));
        }
        if stale_backup_count > 0 {
            issues.push(format!(
                "strict verify failed: {stale_backup_count} stale .bak file(s) present"
            ));
        }
        if target_seq.is_none() && checked_file_count == 0 {
            issues.push(String::from("strict verify failed: store is empty"));
        }
    }

    let verified = !missing_target && failed_file_count == 0 && issues.is_empty();
    let mut report = ModProfileStoreVerifyReport {
        store_dir: normalize_display_path(store_dir),
        profile_id: filter_profile.map(ToOwned::to_owned),
        strict,
        target_seq,
        verified,
        checked_file_count,
        valid_file_count,
        failed_file_count,
        stale_backup_count,
        quarantine_file_count: quarantine_files.len(),
        residual_tmp_count: residual_tmp_files.len(),
        issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_verify_report_digest(&report);
    Ok((report, missing_target))
}

fn build_audit_report(
    store_dir: &Path,
    options: &ModProfileStoreAuditOptions,
) -> Result<ModProfileStoreAuditReport, String> {
    let inspect = build_inspect_report(store_dir, options.profile_id.as_deref())?;
    let profiles_dir = store_dir.join(MOD_PROFILE_PROFILES_DIR_NAME);

    let mut audited_docs: Vec<ModProfileStoreDocument> = Vec::new();
    for item in &inspect.profiles {
        if item.valid {
            let path = profiles_dir.join(&item.file_name);
            if let Ok(doc) = read_and_validate_profile_file(&path, Some(&item.profile_id), None) {
                audited_docs.push(doc);
            }
        }
    }

    let mut transitions = Vec::new();
    let mut findings = Vec::new();
    let mut gate_violations = Vec::new();

    if inspect.integrity_status == ModProfileStoreIntegrityStatus::Corrupted {
        gate_violations.push(String::from("store integrity status is corrupted"));
    }

    if options.require_active && (!inspect.active_pointer_present || !inspect.active_pointer_valid)
    {
        gate_violations.push(String::from(
            "policy --require-active violated: no valid active_profile.ron found",
        ));
    }

    if audited_docs.is_empty()
        && inspect.integrity_status != ModProfileStoreIntegrityStatus::Corrupted
    {
        findings.push(String::from("no valid mod profiles found in store"));
        if options.require_active || !options.required_mods.is_empty() {
            gate_violations.push(String::from(
                "audit policy failed: no valid mod profiles available",
            ));
        }
    }

    let mut risk_level = ModProfileAuditRiskLevel::Clean;

    for doc in &audited_docs {
        // Build generation transition chain (history + current doc)
        let mut chain: Vec<ModProfileStoreDocument> = Vec::new();
        for (pid, generation, _, path) in
            collect_sorted_history_entries(store_dir, Some(&doc.profile_id))?
        {
            if let Ok(hdoc) = read_and_validate_profile_file(&path, Some(&pid), Some(generation)) {
                chain.push(hdoc);
            }
        }
        if chain
            .last()
            .is_none_or(|last| last.generation != doc.generation)
        {
            chain.push(doc.clone());
        }
        for pair in chain.windows(2) {
            if let Ok(diff) = compute_mod_profile_store_diff(&pair[0], &pair[1]) {
                let added_mod_count = diff
                    .entry_diffs
                    .iter()
                    .filter(|d| d.kind == ModProfileStoreDiffKind::Added)
                    .count();
                let removed_mod_count = diff
                    .entry_diffs
                    .iter()
                    .filter(|d| d.kind == ModProfileStoreDiffKind::Removed)
                    .count();
                let modified_mod_count = diff
                    .entry_diffs
                    .iter()
                    .filter(|d| d.kind == ModProfileStoreDiffKind::Modified)
                    .count();
                transitions.push(ModProfileStoreAuditTransition {
                    profile_id: diff.profile_id.clone(),
                    from_generation: diff.from_generation,
                    to_generation: diff.to_generation,
                    added_mod_count,
                    removed_mod_count,
                    modified_mod_count,
                    lockfile_changed: diff.lockfile_changed,
                    order_changed: diff.has_load_order_change(),
                    unpin_regressed: diff.has_unpin_regression(),
                    diff_blake3_hex: diff.diff_blake3_hex,
                });
            }
        }

        // Risk assessment & findings
        if doc.lockfile_blake3_hex.is_none() {
            findings.push(format!(
                "profile `{}` gen {} has no lockfile_blake3_hex binding",
                doc.profile_id, doc.generation
            ));
            risk_level = risk_level.max(ModProfileAuditRiskLevel::Advisory);
            if options.require_lockfile {
                gate_violations.push(format!(
                    "policy --require-lockfile violated by profile `{}` gen {}",
                    doc.profile_id, doc.generation
                ));
            }
        }

        let unpinned_enabled = doc.unpinned_enabled_mod_count();
        if unpinned_enabled > 0 {
            findings.push(format!(
                "profile `{}` gen {} has {unpinned_enabled} unpinned enabled mod(s)",
                doc.profile_id, doc.generation
            ));
            risk_level = risk_level.max(ModProfileAuditRiskLevel::Advisory);
            if options.require_all_pinned {
                gate_violations.push(format!(
                    "policy --require-all-pinned violated by profile `{}` gen {}: {unpinned_enabled} unpinned enabled mod(s)",
                    doc.profile_id, doc.generation
                ));
            }
        }

        let disabled_count = doc.disabled_mod_count();
        if disabled_count > 0 {
            findings.push(format!(
                "profile `{}` gen {} has {disabled_count} disabled mod entry/entries",
                doc.profile_id, doc.generation
            ));
            if options.disallow_disabled {
                gate_violations.push(format!(
                    "policy --disallow-disabled violated by profile `{}` gen {}: {disabled_count} disabled entry/entries",
                    doc.profile_id, doc.generation
                ));
            }
        }

        let prerelease_count = doc.prerelease_enabled_mod_count();
        if prerelease_count > 0 {
            findings.push(format!(
                "profile `{}` gen {} enables {prerelease_count} prerelease mod(s)",
                doc.profile_id, doc.generation
            ));
            risk_level = risk_level.max(ModProfileAuditRiskLevel::Elevated);
            if options.disallow_prerelease {
                gate_violations.push(format!(
                    "policy --disallow-prerelease violated by profile `{}` gen {}: {prerelease_count} prerelease mod(s)",
                    doc.profile_id, doc.generation
                ));
            }
        }

        if let Some(max_enabled) = options.max_enabled
            && doc.enabled_mod_count() > max_enabled
        {
            gate_violations.push(format!(
                "policy --max-enabled violated by profile `{}` gen {}: enabled={} > max={max_enabled}",
                doc.profile_id,
                doc.generation,
                doc.enabled_mod_count()
            ));
        }

        if let Some(max_entries) = options.max_entries
            && doc.entries.len() > max_entries
        {
            gate_violations.push(format!(
                "policy --max-entries violated by profile `{}` gen {}: entries={} > max={max_entries}",
                doc.profile_id,
                doc.generation,
                doc.entries.len()
            ));
        }

        let enabled_ids: BTreeSet<&str> = doc
            .entries
            .iter()
            .filter(|e| e.enabled)
            .map(|e| e.mod_id.as_str())
            .collect();
        for forbidden in &options.forbidden_mods {
            if enabled_ids.contains(forbidden.as_str()) {
                risk_level = ModProfileAuditRiskLevel::Blocked;
                gate_violations.push(format!(
                    "policy --forbid-mod violated by profile `{}` gen {}: forbidden mod `{forbidden}` is enabled",
                    doc.profile_id, doc.generation
                ));
            }
        }
        for required in &options.required_mods {
            if !enabled_ids.contains(required.as_str()) {
                risk_level = ModProfileAuditRiskLevel::Blocked;
                gate_violations.push(format!(
                    "policy --require-mod violated by profile `{}` gen {}: required mod `{required}` is not enabled",
                    doc.profile_id, doc.generation
                ));
            }
        }
    }

    if inspect.integrity_status == ModProfileStoreIntegrityStatus::Corrupted {
        risk_level = ModProfileAuditRiskLevel::Blocked;
    }

    if let Some(max_risk) = options.max_risk
        && risk_level > max_risk
    {
        gate_violations.push(format!(
            "computed audit risk_level `{}` exceeds --max-risk `{}`",
            risk_level.as_str(),
            max_risk.as_str()
        ));
    }

    let policy_gate_passed = gate_violations.is_empty();
    let audited_profile_ids: Vec<String> =
        audited_docs.iter().map(|d| d.profile_id.clone()).collect();

    let mut report = ModProfileStoreAuditReport {
        store_dir: inspect.store_dir,
        integrity_status: inspect.integrity_status,
        risk_level,
        audited_profile_ids,
        active_profile_id: inspect.active_profile_id,
        active_generation: inspect.active_generation,
        policy_gate_passed,
        total_profile_count: inspect.profiles.len(),
        total_history_count: inspect.history_items.len(),
        valid_history_count: inspect.valid_history_count,
        corrupted_history_count: inspect.corrupted_history_count,
        quarantine_file_count: inspect.quarantine_files.len(),
        transitions,
        findings,
        gate_violations,
        issues: inspect.issues,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_audit_report_digest(&report);
    Ok(report)
}

fn execute_prune(
    store_dir: &Path,
    options: &ModProfileStorePruneOptions,
) -> Result<ModProfileStorePruneReport, String> {
    let active_path = store_dir.join(MOD_PROFILE_ACTIVE_FILE_NAME);
    let (protected_active_profile_id, protected_active_generation) = if active_path.exists() {
        match read_and_validate_active_pointer_file(&active_path) {
            Ok(ptr) => (Some(ptr.active_profile_id), Some(ptr.active_generation)),
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };

    let history_entries = collect_sorted_history_entries(store_dir, options.profile_id.as_deref())?;
    let mut by_profile: BTreeMap<String, Vec<(u64, String, PathBuf)>> = BTreeMap::new();
    for (pid, generation, rel_name, path) in history_entries {
        by_profile
            .entry(pid)
            .or_default()
            .push((generation, rel_name, path));
    }

    let mut pruned_history_files = Vec::new();
    let mut retained_history_count = 0_usize;

    for (pid, entries) in by_profile {
        if entries.len() <= options.max_history {
            retained_history_count += entries.len();
            continue;
        }
        let excess = entries.len() - options.max_history;
        let mut removed_for_profile = 0_usize;
        for (generation, rel_name, path) in entries {
            let is_protected = protected_active_profile_id.as_deref() == Some(pid.as_str())
                && protected_active_generation == Some(generation);
            if removed_for_profile < excess && !is_protected {
                if !options.dry_run {
                    fs::remove_file(&path).map_err(|err| {
                        format!(
                            "failed to prune history file `{}`: {err}",
                            normalize_display_path(&path)
                        )
                    })?;
                }
                pruned_history_files.push(rel_name);
                removed_for_profile += 1;
            } else {
                retained_history_count += 1;
            }
        }
    }
    pruned_history_files.sort();

    let quarantine_dir = store_dir.join(MOD_PROFILE_QUARANTINE_DIR_NAME);
    let quarantine_files = collect_sorted_quarantine_files(&quarantine_dir)?;
    let mut pruned_quarantine_files = Vec::new();
    let retained_quarantine_count = if quarantine_files.len() > options.max_quarantine {
        let excess = quarantine_files.len() - options.max_quarantine;
        for name in quarantine_files.iter().take(excess) {
            let path = quarantine_dir.join(name);
            if !options.dry_run {
                fs::remove_file(&path).map_err(|err| {
                    format!(
                        "failed to prune quarantine file `{}`: {err}",
                        normalize_display_path(&path)
                    )
                })?;
            }
            pruned_quarantine_files.push(name.clone());
        }
        quarantine_files.len() - excess
    } else {
        quarantine_files.len()
    };

    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        let tmp_files = collect_residual_tmp_files(store_dir)?;
        for rel in tmp_files {
            let path = store_dir.join(&rel);
            if !options.dry_run {
                fs::remove_file(&path).map_err(|err| {
                    format!(
                        "failed to clean temp file `{}`: {err}",
                        normalize_display_path(&path)
                    )
                })?;
            }
            cleaned_tmp_files.push(rel);
        }
    }

    let mut report = ModProfileStorePruneReport {
        store_dir: normalize_display_path(store_dir),
        dry_run: options.dry_run,
        max_history: options.max_history,
        max_quarantine: options.max_quarantine,
        clean_tmp: options.clean_tmp,
        protected_active_profile_id,
        protected_active_generation,
        pruned_history_files,
        retained_history_count,
        pruned_quarantine_files,
        retained_quarantine_count,
        cleaned_tmp_files,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_prune_report_digest(&report);
    Ok(report)
}

// ============================================================================
// Report Digests & Deterministic Rendering (Text / JSON / RON)
// ============================================================================

fn compute_inspect_report_digest(report: &ModProfileStoreInspectReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "inspect");
    hash_u64(&mut hasher, MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION);
    hash_str(&mut hasher, report.integrity_status.as_str());
    hash_bool(&mut hasher, report.active_pointer_present);
    hash_bool(&mut hasher, report.active_pointer_valid);
    hash_opt_str(&mut hasher, report.active_profile_id.as_deref());
    hash_opt_u64(&mut hasher, report.active_generation);
    hash_usize(&mut hasher, report.valid_profile_count);
    hash_usize(&mut hasher, report.corrupted_profile_count);
    hash_usize(&mut hasher, report.valid_history_count);
    hash_usize(&mut hasher, report.corrupted_history_count);
    for p in &report.profiles {
        hash_str(&mut hasher, &p.profile_id);
        hash_bool(&mut hasher, p.valid);
        if let Some(s) = &p.summary {
            hash_u64(&mut hasher, s.generation);
            hash_str(&mut hasher, &s.content_blake3_hex);
        }
    }
    for h in &report.history_items {
        hash_str(&mut hasher, &h.file_name);
        hash_u64(&mut hasher, h.file_generation);
        hash_bool(&mut hasher, h.valid);
    }
    hash_usize(&mut hasher, report.quarantine_files.len());
    hash_usize(&mut hasher, report.residual_tmp_files.len());
    hash_usize(&mut hasher, report.issues.len());
    for issue in &report.issues {
        hash_str(&mut hasher, issue);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_verify_report_digest(report: &ModProfileStoreVerifyReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "verify");
    hash_u64(&mut hasher, MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION);
    hash_opt_str(&mut hasher, report.profile_id.as_deref());
    hash_bool(&mut hasher, report.strict);
    hash_opt_u64(&mut hasher, report.target_seq);
    hash_bool(&mut hasher, report.verified);
    hash_usize(&mut hasher, report.checked_file_count);
    hash_usize(&mut hasher, report.valid_file_count);
    hash_usize(&mut hasher, report.failed_file_count);
    hash_usize(&mut hasher, report.stale_backup_count);
    hash_usize(&mut hasher, report.quarantine_file_count);
    hash_usize(&mut hasher, report.residual_tmp_count);
    hash_usize(&mut hasher, report.issues.len());
    for issue in &report.issues {
        hash_str(&mut hasher, issue);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_report_digest(report: &ModProfileStoreDiffReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "diff");
    hash_u64(&mut hasher, MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION);
    hash_bool(&mut hasher, report.fail_on_change);
    hash_bool(&mut hasher, report.fail_on_unpin);
    hash_bool(&mut hasher, report.fail_on_lockfile_change);
    hash_bool(&mut hasher, report.fail_on_order_change);
    hash_bool(&mut hasher, report.changed);
    hash_bool(&mut hasher, report.unpin_regressed);
    hash_bool(&mut hasher, report.lockfile_changed);
    hash_bool(&mut hasher, report.order_changed);
    hash_str(&mut hasher, &report.diff.diff_blake3_hex);
    hash_to_hex(&hasher.finalize())
}

fn compute_audit_report_digest(report: &ModProfileStoreAuditReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "audit");
    hash_u64(&mut hasher, MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION);
    hash_str(&mut hasher, report.integrity_status.as_str());
    hash_str(&mut hasher, report.risk_level.as_str());
    hash_bool(&mut hasher, report.policy_gate_passed);
    hash_opt_str(&mut hasher, report.active_profile_id.as_deref());
    hash_opt_u64(&mut hasher, report.active_generation);
    hash_usize(&mut hasher, report.audited_profile_ids.len());
    for pid in &report.audited_profile_ids {
        hash_str(&mut hasher, pid);
    }
    hash_usize(&mut hasher, report.transitions.len());
    for t in &report.transitions {
        hash_str(&mut hasher, &t.diff_blake3_hex);
    }
    hash_usize(&mut hasher, report.findings.len());
    for f in &report.findings {
        hash_str(&mut hasher, f);
    }
    hash_usize(&mut hasher, report.gate_violations.len());
    for v in &report.gate_violations {
        hash_str(&mut hasher, v);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_prune_report_digest(report: &ModProfileStorePruneReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_STORE_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut hasher, "prune");
    hash_u64(&mut hasher, MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION);
    hash_bool(&mut hasher, report.dry_run);
    hash_usize(&mut hasher, report.max_history);
    hash_usize(&mut hasher, report.max_quarantine);
    hash_bool(&mut hasher, report.clean_tmp);
    hash_opt_str(&mut hasher, report.protected_active_profile_id.as_deref());
    hash_opt_u64(&mut hasher, report.protected_active_generation);
    hash_usize(&mut hasher, report.pruned_history_files.len());
    for f in &report.pruned_history_files {
        hash_str(&mut hasher, f);
    }
    hash_usize(&mut hasher, report.retained_history_count);
    hash_usize(&mut hasher, report.pruned_quarantine_files.len());
    for f in &report.pruned_quarantine_files {
        hash_str(&mut hasher, f);
    }
    hash_usize(&mut hasher, report.retained_quarantine_count);
    hash_usize(&mut hasher, report.cleaned_tmp_files.len());
    for f in &report.cleaned_tmp_files {
        hash_str(&mut hasher, f);
    }
    hash_to_hex(&hasher.finalize())
}

fn render_inspect_report(
    report: &ModProfileStoreInspectReport,
    format: ModProfileStoreOutputFormat,
) -> String {
    match format {
        ModProfileStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(
                out,
                "mod-profile-store inspect: status={} store={} active_profile={} active_gen={} profiles={}/{} history={}/{} quarantine={} tmp={} report_blake3={}",
                report.integrity_status.as_str(),
                report.store_dir,
                report.active_profile_id.as_deref().unwrap_or("-"),
                report
                    .active_generation
                    .map_or_else(|| String::from("-"), |g| g.to_string()),
                report.valid_profile_count,
                report.profiles.len(),
                report.valid_history_count,
                report.history_items.len(),
                report.quarantine_files.len(),
                report.residual_tmp_files.len(),
                report.report_blake3_hex
            );
            for p in &report.profiles {
                if let Some(s) = &p.summary {
                    let _ = writeln!(
                        out,
                        "  profile={} name={:?} gen={} entries={} enabled={} pinned={} lockfile={} active={}",
                        s.profile_id,
                        s.name,
                        s.generation,
                        s.entry_count,
                        s.enabled_count,
                        s.pinned_count,
                        s.has_lockfile,
                        s.is_active
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  profile={} valid=false error={}",
                        p.profile_id,
                        p.error.as_deref().unwrap_or("corrupted")
                    );
                }
            }
            for issue in &report.issues {
                let _ = writeln!(out, "  ! {issue}");
            }
            out.trim_end_matches('\n').to_owned()
        }
        ModProfileStoreOutputFormat::Json => {
            let profiles_json: Vec<JsonValue> = report
                .profiles
                .iter()
                .map(|p| {
                    JsonValue::object([
                        ("backup_present", JsonValue::Bool(p.backup_present)),
                        ("backup_valid", JsonValue::Bool(p.backup_valid)),
                        (
                            "error",
                            p.error
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::string),
                        ),
                        ("file_name", JsonValue::string(&p.file_name)),
                        ("profile_id", JsonValue::string(&p.profile_id)),
                        (
                            "summary",
                            p.summary.as_ref().map_or(JsonValue::Null, summary_to_json),
                        ),
                        ("valid", JsonValue::Bool(p.valid)),
                    ])
                })
                .collect();
            let history_json: Vec<JsonValue> = report
                .history_items
                .iter()
                .map(|h| {
                    JsonValue::object([
                        (
                            "error",
                            h.error
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::string),
                        ),
                        ("file_generation", JsonValue::U64(h.file_generation)),
                        ("file_name", JsonValue::string(&h.file_name)),
                        ("profile_id", JsonValue::string(&h.profile_id)),
                        (
                            "summary",
                            h.summary.as_ref().map_or(JsonValue::Null, summary_to_json),
                        ),
                        ("valid", JsonValue::Bool(h.valid)),
                    ])
                })
                .collect();
            JsonValue::object([
                (
                    "active_backup_present",
                    JsonValue::Bool(report.active_backup_present),
                ),
                (
                    "active_backup_valid",
                    JsonValue::Bool(report.active_backup_valid),
                ),
                (
                    "active_generation",
                    report
                        .active_generation
                        .map_or(JsonValue::Null, JsonValue::U64),
                ),
                (
                    "active_pointer_error",
                    report
                        .active_pointer_error
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                (
                    "active_pointer_present",
                    JsonValue::Bool(report.active_pointer_present),
                ),
                (
                    "active_pointer_valid",
                    JsonValue::Bool(report.active_pointer_valid),
                ),
                (
                    "active_profile_id",
                    report
                        .active_profile_id
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                ("command", JsonValue::string("mod-profile-store inspect")),
                (
                    "corrupted_history_count",
                    JsonValue::usize(report.corrupted_history_count),
                ),
                (
                    "corrupted_profile_count",
                    JsonValue::usize(report.corrupted_profile_count),
                ),
                ("history_items", JsonValue::Array(history_json)),
                (
                    "integrity_status",
                    JsonValue::string(report.integrity_status.as_str()),
                ),
                (
                    "issues",
                    JsonValue::Array(report.issues.iter().map(JsonValue::string).collect()),
                ),
                ("profiles", JsonValue::Array(profiles_json)),
                (
                    "quarantine_files",
                    JsonValue::Array(
                        report
                            .quarantine_files
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "report_blake3_hex",
                    JsonValue::string(&report.report_blake3_hex),
                ),
                (
                    "residual_tmp_files",
                    JsonValue::Array(
                        report
                            .residual_tmp_files
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "schema_version",
                    JsonValue::U64(MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("store_dir", JsonValue::string(&report.store_dir)),
                (
                    "valid_history_count",
                    JsonValue::usize(report.valid_history_count),
                ),
                (
                    "valid_profile_count",
                    JsonValue::usize(report.valid_profile_count),
                ),
            ])
            .to_pretty_string()
        }
        ModProfileStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(out, "ModProfileStoreInspectReport(");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    store_dir: \"{}\",",
                escape_ron_str(&report.store_dir)
            );
            let _ = writeln!(
                out,
                "    integrity_status: \"{}\",",
                report.integrity_status.as_str()
            );
            let _ = writeln!(
                out,
                "    active_pointer_present: {},",
                report.active_pointer_present
            );
            let _ = writeln!(
                out,
                "    active_pointer_valid: {},",
                report.active_pointer_valid
            );
            let _ = writeln!(
                out,
                "    active_profile_id: {},",
                format_opt_ron_str(report.active_profile_id.as_deref())
            );
            let _ = writeln!(
                out,
                "    active_generation: {},",
                format_opt_ron_u64(report.active_generation)
            );
            let _ = writeln!(
                out,
                "    valid_profile_count: {},",
                report.valid_profile_count
            );
            let _ = writeln!(
                out,
                "    corrupted_profile_count: {},",
                report.corrupted_profile_count
            );
            let _ = writeln!(
                out,
                "    valid_history_count: {},",
                report.valid_history_count
            );
            let _ = writeln!(
                out,
                "    corrupted_history_count: {},",
                report.corrupted_history_count
            );
            let _ = writeln!(
                out,
                "    quarantine_file_count: {},",
                report.quarantine_files.len()
            );
            let _ = writeln!(
                out,
                "    residual_tmp_count: {},",
                report.residual_tmp_files.len()
            );
            let _ = writeln!(
                out,
                "    report_blake3_hex: \"{}\",",
                report.report_blake3_hex
            );
            let _ = write!(out, ")");
            out
        }
    }
}

fn render_verify_report(
    report: &ModProfileStoreVerifyReport,
    format: ModProfileStoreOutputFormat,
) -> String {
    match format {
        ModProfileStoreOutputFormat::Text => {
            let status = if report.verified { "ok" } else { "failed" };
            let mut out = String::with_capacity(256);
            let _ = writeln!(
                out,
                "mod-profile-store verify: status={status} strict={} checked={} valid={} failed={} stale_bak={} quarantine={} tmp={} report_blake3={}",
                report.strict,
                report.checked_file_count,
                report.valid_file_count,
                report.failed_file_count,
                report.stale_backup_count,
                report.quarantine_file_count,
                report.residual_tmp_count,
                report.report_blake3_hex
            );
            for issue in &report.issues {
                let _ = writeln!(out, "  ! {issue}");
            }
            out.trim_end_matches('\n').to_owned()
        }
        ModProfileStoreOutputFormat::Json => JsonValue::object([
            (
                "checked_file_count",
                JsonValue::usize(report.checked_file_count),
            ),
            ("command", JsonValue::string("mod-profile-store verify")),
            (
                "failed_file_count",
                JsonValue::usize(report.failed_file_count),
            ),
            (
                "issues",
                JsonValue::Array(report.issues.iter().map(JsonValue::string).collect()),
            ),
            (
                "profile_id",
                report
                    .profile_id
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "quarantine_file_count",
                JsonValue::usize(report.quarantine_file_count),
            ),
            (
                "report_blake3_hex",
                JsonValue::string(&report.report_blake3_hex),
            ),
            (
                "residual_tmp_count",
                JsonValue::usize(report.residual_tmp_count),
            ),
            (
                "schema_version",
                JsonValue::U64(MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            (
                "stale_backup_count",
                JsonValue::usize(report.stale_backup_count),
            ),
            ("store_dir", JsonValue::string(&report.store_dir)),
            ("strict", JsonValue::Bool(report.strict)),
            (
                "target_seq",
                report.target_seq.map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "valid_file_count",
                JsonValue::usize(report.valid_file_count),
            ),
            ("verified", JsonValue::Bool(report.verified)),
        ])
        .to_pretty_string(),
        ModProfileStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(256);
            let _ = writeln!(out, "ModProfileStoreVerifyReport(");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    store_dir: \"{}\",",
                escape_ron_str(&report.store_dir)
            );
            let _ = writeln!(out, "    strict: {},", report.strict);
            let _ = writeln!(
                out,
                "    target_seq: {},",
                format_opt_ron_u64(report.target_seq)
            );
            let _ = writeln!(out, "    verified: {},", report.verified);
            let _ = writeln!(
                out,
                "    checked_file_count: {},",
                report.checked_file_count
            );
            let _ = writeln!(out, "    valid_file_count: {},", report.valid_file_count);
            let _ = writeln!(out, "    failed_file_count: {},", report.failed_file_count);
            let _ = writeln!(
                out,
                "    report_blake3_hex: \"{}\",",
                report.report_blake3_hex
            );
            let _ = write!(out, ")");
            out
        }
    }
}

fn render_diff_report(
    report: &ModProfileStoreDiffReport,
    format: ModProfileStoreOutputFormat,
) -> String {
    match format {
        ModProfileStoreOutputFormat::Text => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(
                out,
                "mod-profile-store diff: profile={} from={} to={} changed={} lockfile_changed={} order_changed={} unpin_regressed={} entry_diffs={} diff_blake3={} report_blake3={}",
                report.diff.profile_id,
                report.diff.from_generation,
                report.diff.to_generation,
                report.changed,
                report.lockfile_changed,
                report.order_changed,
                report.unpin_regressed,
                report.diff.entry_diffs.len(),
                report.diff.diff_blake3_hex,
                report.report_blake3_hex
            );
            for d in &report.diff.entry_diffs {
                let _ = writeln!(
                    out,
                    "  [{}] mod={} ver={:?}->{:?} enabled={:?}->{:?} pinned={:?}->{:?} order={:?}->{:?}",
                    d.kind.as_str(),
                    d.mod_id,
                    d.before_version,
                    d.after_version,
                    d.before_enabled,
                    d.after_enabled,
                    d.before_pinned,
                    d.after_pinned,
                    d.before_load_order,
                    d.after_load_order
                );
            }
            out.trim_end_matches('\n').to_owned()
        }
        ModProfileStoreOutputFormat::Json => {
            let entry_diffs_json: Vec<JsonValue> = report
                .diff
                .entry_diffs
                .iter()
                .map(|d| {
                    JsonValue::object([
                        (
                            "after_enabled",
                            d.after_enabled.map_or(JsonValue::Null, JsonValue::Bool),
                        ),
                        (
                            "after_load_order",
                            d.after_load_order.map_or(JsonValue::Null, JsonValue::usize),
                        ),
                        (
                            "after_pinned",
                            d.after_pinned.map_or(JsonValue::Null, JsonValue::Bool),
                        ),
                        (
                            "after_version",
                            d.after_version
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::string),
                        ),
                        (
                            "before_enabled",
                            d.before_enabled.map_or(JsonValue::Null, JsonValue::Bool),
                        ),
                        (
                            "before_load_order",
                            d.before_load_order
                                .map_or(JsonValue::Null, JsonValue::usize),
                        ),
                        (
                            "before_pinned",
                            d.before_pinned.map_or(JsonValue::Null, JsonValue::Bool),
                        ),
                        (
                            "before_version",
                            d.before_version
                                .as_deref()
                                .map_or(JsonValue::Null, JsonValue::string),
                        ),
                        ("kind", JsonValue::string(d.kind.as_str())),
                        ("load_order_changed", JsonValue::Bool(d.load_order_changed)),
                        ("mod_id", JsonValue::string(&d.mod_id)),
                    ])
                })
                .collect();
            JsonValue::object([
                (
                    "added_tags",
                    JsonValue::Array(
                        report
                            .diff
                            .added_tags
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                ("changed", JsonValue::Bool(report.changed)),
                (
                    "changed_metadata_keys",
                    JsonValue::Array(
                        report
                            .diff
                            .changed_metadata_keys
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                ("command", JsonValue::string("mod-profile-store diff")),
                (
                    "diff_blake3_hex",
                    JsonValue::string(&report.diff.diff_blake3_hex),
                ),
                ("entry_diffs", JsonValue::Array(entry_diffs_json)),
                ("fail_on_change", JsonValue::Bool(report.fail_on_change)),
                (
                    "fail_on_lockfile_change",
                    JsonValue::Bool(report.fail_on_lockfile_change),
                ),
                (
                    "fail_on_order_change",
                    JsonValue::Bool(report.fail_on_order_change),
                ),
                ("fail_on_unpin", JsonValue::Bool(report.fail_on_unpin)),
                (
                    "from_content_blake3_hex",
                    JsonValue::string(&report.diff.from_content_blake3_hex),
                ),
                (
                    "from_generation",
                    JsonValue::U64(report.diff.from_generation),
                ),
                ("lockfile_changed", JsonValue::Bool(report.lockfile_changed)),
                ("name_changed", JsonValue::Bool(report.diff.name_changed)),
                ("order_changed", JsonValue::Bool(report.order_changed)),
                ("profile_id", JsonValue::string(&report.diff.profile_id)),
                (
                    "removed_tags",
                    JsonValue::Array(
                        report
                            .diff
                            .removed_tags
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "report_blake3_hex",
                    JsonValue::string(&report.report_blake3_hex),
                ),
                (
                    "schema_version",
                    JsonValue::U64(MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("store_dir", JsonValue::string(&report.store_dir)),
                (
                    "to_content_blake3_hex",
                    JsonValue::string(&report.diff.to_content_blake3_hex),
                ),
                ("to_generation", JsonValue::U64(report.diff.to_generation)),
                ("unpin_regressed", JsonValue::Bool(report.unpin_regressed)),
            ])
            .to_pretty_string()
        }
        ModProfileStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(out, "ModProfileStoreDiffReport(");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    profile_id: \"{}\",",
                escape_ron_str(&report.diff.profile_id)
            );
            let _ = writeln!(out, "    from_generation: {},", report.diff.from_generation);
            let _ = writeln!(out, "    to_generation: {},", report.diff.to_generation);
            let _ = writeln!(out, "    changed: {},", report.changed);
            let _ = writeln!(out, "    lockfile_changed: {},", report.lockfile_changed);
            let _ = writeln!(out, "    order_changed: {},", report.order_changed);
            let _ = writeln!(out, "    unpin_regressed: {},", report.unpin_regressed);
            let _ = writeln!(
                out,
                "    entry_diff_count: {},",
                report.diff.entry_diffs.len()
            );
            let _ = writeln!(
                out,
                "    diff_blake3_hex: \"{}\",",
                report.diff.diff_blake3_hex
            );
            let _ = writeln!(
                out,
                "    report_blake3_hex: \"{}\",",
                report.report_blake3_hex
            );
            let _ = write!(out, ")");
            out
        }
    }
}

fn render_audit_report(
    report: &ModProfileStoreAuditReport,
    format: ModProfileStoreOutputFormat,
) -> String {
    match format {
        ModProfileStoreOutputFormat::Text => {
            let status = if report.policy_gate_passed {
                "passed"
            } else {
                "failed"
            };
            let mut out = String::with_capacity(512);
            let _ = writeln!(
                out,
                "mod-profile-store audit: gate={status} integrity={} risk={} profiles={} transitions={} findings={} violations={} report_blake3={}",
                report.integrity_status.as_str(),
                report.risk_level.as_str(),
                report.audited_profile_ids.len(),
                report.transitions.len(),
                report.findings.len(),
                report.gate_violations.len(),
                report.report_blake3_hex
            );
            for f in &report.findings {
                let _ = writeln!(out, "  - {f}");
            }
            for v in &report.gate_violations {
                let _ = writeln!(out, "  ! {v}");
            }
            out.trim_end_matches('\n').to_owned()
        }
        ModProfileStoreOutputFormat::Json => {
            let transitions_json: Vec<JsonValue> = report
                .transitions
                .iter()
                .map(|t| {
                    JsonValue::object([
                        ("added_mod_count", JsonValue::usize(t.added_mod_count)),
                        ("diff_blake3_hex", JsonValue::string(&t.diff_blake3_hex)),
                        ("from_generation", JsonValue::U64(t.from_generation)),
                        ("lockfile_changed", JsonValue::Bool(t.lockfile_changed)),
                        ("modified_mod_count", JsonValue::usize(t.modified_mod_count)),
                        ("order_changed", JsonValue::Bool(t.order_changed)),
                        ("profile_id", JsonValue::string(&t.profile_id)),
                        ("removed_mod_count", JsonValue::usize(t.removed_mod_count)),
                        ("to_generation", JsonValue::U64(t.to_generation)),
                        ("unpin_regressed", JsonValue::Bool(t.unpin_regressed)),
                    ])
                })
                .collect();
            JsonValue::object([
                (
                    "active_generation",
                    report
                        .active_generation
                        .map_or(JsonValue::Null, JsonValue::U64),
                ),
                (
                    "active_profile_id",
                    report
                        .active_profile_id
                        .as_deref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                (
                    "audited_profile_ids",
                    JsonValue::Array(
                        report
                            .audited_profile_ids
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                ("command", JsonValue::string("mod-profile-store audit")),
                (
                    "corrupted_history_count",
                    JsonValue::usize(report.corrupted_history_count),
                ),
                (
                    "findings",
                    JsonValue::Array(report.findings.iter().map(JsonValue::string).collect()),
                ),
                (
                    "gate_violations",
                    JsonValue::Array(
                        report
                            .gate_violations
                            .iter()
                            .map(JsonValue::string)
                            .collect(),
                    ),
                ),
                (
                    "integrity_status",
                    JsonValue::string(report.integrity_status.as_str()),
                ),
                (
                    "issues",
                    JsonValue::Array(report.issues.iter().map(JsonValue::string).collect()),
                ),
                (
                    "policy_gate_passed",
                    JsonValue::Bool(report.policy_gate_passed),
                ),
                (
                    "quarantine_file_count",
                    JsonValue::usize(report.quarantine_file_count),
                ),
                (
                    "report_blake3_hex",
                    JsonValue::string(&report.report_blake3_hex),
                ),
                ("risk_level", JsonValue::string(report.risk_level.as_str())),
                (
                    "schema_version",
                    JsonValue::U64(MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("store_dir", JsonValue::string(&report.store_dir)),
                (
                    "total_history_count",
                    JsonValue::usize(report.total_history_count),
                ),
                (
                    "total_profile_count",
                    JsonValue::usize(report.total_profile_count),
                ),
                ("transitions", JsonValue::Array(transitions_json)),
                (
                    "valid_history_count",
                    JsonValue::usize(report.valid_history_count),
                ),
            ])
            .to_pretty_string()
        }
        ModProfileStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(512);
            let _ = writeln!(out, "ModProfileStoreAuditReport(");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    integrity_status: \"{}\",",
                report.integrity_status.as_str()
            );
            let _ = writeln!(out, "    risk_level: {},", report.risk_level.ron_variant());
            let _ = writeln!(
                out,
                "    policy_gate_passed: {},",
                report.policy_gate_passed
            );
            let _ = writeln!(out, "    finding_count: {},", report.findings.len());
            let _ = writeln!(
                out,
                "    violation_count: {},",
                report.gate_violations.len()
            );
            let _ = writeln!(out, "    transition_count: {},", report.transitions.len());
            let _ = writeln!(
                out,
                "    report_blake3_hex: \"{}\",",
                report.report_blake3_hex
            );
            let _ = write!(out, ")");
            out
        }
    }
}

fn render_prune_report(
    report: &ModProfileStorePruneReport,
    format: ModProfileStoreOutputFormat,
) -> String {
    match format {
        ModProfileStoreOutputFormat::Text => {
            format!(
                "mod-profile-store prune: dry_run={} protected_active={}:{} pruned_history={} retained_history={} pruned_quarantine={} retained_quarantine={} cleaned_tmp={} report_blake3={}",
                report.dry_run,
                report.protected_active_profile_id.as_deref().unwrap_or("-"),
                report
                    .protected_active_generation
                    .map_or_else(|| String::from("-"), |g| g.to_string()),
                report.pruned_history_files.len(),
                report.retained_history_count,
                report.pruned_quarantine_files.len(),
                report.retained_quarantine_count,
                report.cleaned_tmp_files.len(),
                report.report_blake3_hex
            )
        }
        ModProfileStoreOutputFormat::Json => JsonValue::object([
            ("clean_tmp", JsonValue::Bool(report.clean_tmp)),
            (
                "cleaned_tmp_files",
                JsonValue::Array(
                    report
                        .cleaned_tmp_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            ("command", JsonValue::string("mod-profile-store prune")),
            ("dry_run", JsonValue::Bool(report.dry_run)),
            ("max_history", JsonValue::usize(report.max_history)),
            ("max_quarantine", JsonValue::usize(report.max_quarantine)),
            (
                "protected_active_generation",
                report
                    .protected_active_generation
                    .map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "protected_active_profile_id",
                report
                    .protected_active_profile_id
                    .as_deref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "pruned_history_files",
                JsonValue::Array(
                    report
                        .pruned_history_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "pruned_quarantine_files",
                JsonValue::Array(
                    report
                        .pruned_quarantine_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "report_blake3_hex",
                JsonValue::string(&report.report_blake3_hex),
            ),
            (
                "retained_history_count",
                JsonValue::usize(report.retained_history_count),
            ),
            (
                "retained_quarantine_count",
                JsonValue::usize(report.retained_quarantine_count),
            ),
            (
                "schema_version",
                JsonValue::U64(MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("store_dir", JsonValue::string(&report.store_dir)),
        ])
        .to_pretty_string(),
        ModProfileStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(256);
            let _ = writeln!(out, "ModProfileStorePruneReport(");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    dry_run: {},", report.dry_run);
            let _ = writeln!(out, "    max_history: {},", report.max_history);
            let _ = writeln!(out, "    max_quarantine: {},", report.max_quarantine);
            let _ = writeln!(out, "    clean_tmp: {},", report.clean_tmp);
            let _ = writeln!(
                out,
                "    protected_active_profile_id: {},",
                format_opt_ron_str(report.protected_active_profile_id.as_deref())
            );
            let _ = writeln!(
                out,
                "    protected_active_generation: {},",
                format_opt_ron_u64(report.protected_active_generation)
            );
            let _ = writeln!(
                out,
                "    pruned_history_count: {},",
                report.pruned_history_files.len()
            );
            let _ = writeln!(
                out,
                "    retained_history_count: {},",
                report.retained_history_count
            );
            let _ = writeln!(
                out,
                "    pruned_quarantine_count: {},",
                report.pruned_quarantine_files.len()
            );
            let _ = writeln!(
                out,
                "    cleaned_tmp_count: {},",
                report.cleaned_tmp_files.len()
            );
            let _ = writeln!(
                out,
                "    report_blake3_hex: \"{}\",",
                report.report_blake3_hex
            );
            let _ = write!(out, ")");
            out
        }
    }
}

fn summary_to_json(s: &ModProfileStoreSummary) -> JsonValue {
    JsonValue::object([
        (
            "content_blake3_hex",
            JsonValue::string(&s.content_blake3_hex),
        ),
        ("disabled_count", JsonValue::usize(s.disabled_count)),
        ("enabled_count", JsonValue::usize(s.enabled_count)),
        ("entry_count", JsonValue::usize(s.entry_count)),
        ("generation", JsonValue::U64(s.generation)),
        ("has_lockfile", JsonValue::Bool(s.has_lockfile)),
        ("is_active", JsonValue::Bool(s.is_active)),
        (
            "lockfile_blake3_hex",
            s.lockfile_blake3_hex
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        ("name", JsonValue::string(&s.name)),
        ("pinned_count", JsonValue::usize(s.pinned_count)),
        (
            "prerelease_enabled_count",
            JsonValue::usize(s.prerelease_enabled_count),
        ),
        ("profile_id", JsonValue::string(&s.profile_id)),
        (
            "unpinned_enabled_count",
            JsonValue::usize(s.unpinned_enabled_count),
        ),
    ])
}

// ============================================================================
// Wire-Compatible RON / JSON Parsers & Serializers (mod_profile_store.rs)
// ============================================================================

fn compute_persist_domain_digest(domain: &[u8], canonical_ron: &str) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    let len_u64 = u64::try_from(canonical_ron.len()).unwrap_or(u64::MAX);
    hasher.write_bytes(&len_u64.to_le_bytes());
    hasher.write_bytes(canonical_ron.as_bytes());
    hasher.finalize()
}

fn write_profile_payload_ron(doc: &ModProfileStoreDocument, out: &mut String) {
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", doc.schema_version);
    let _ = writeln!(
        out,
        "    profile_id: \"{}\",",
        escape_ron_str(&doc.profile_id)
    );
    let _ = writeln!(out, "    name: \"{}\",", escape_ron_str(&doc.name));
    if doc.entries.is_empty() {
        out.push_str("    entries: [],\n");
    } else {
        out.push_str("    entries: [\n");
        for entry in &doc.entries {
            out.push_str("        (\n");
            let _ = writeln!(
                out,
                "            mod_id: \"{}\",",
                escape_ron_str(&entry.mod_id)
            );
            let _ = writeln!(out, "            enabled: {},", entry.enabled);
            let _ = writeln!(out, "            pinned: {},", entry.pinned);
            let _ = writeln!(
                out,
                "            declared_version: \"{}\",",
                escape_ron_str(&entry.declared_version)
            );
            out.push_str("        ),\n");
        }
        out.push_str("    ],\n");
    }
    let _ = writeln!(
        out,
        "    lockfile_blake3_hex: {},",
        format_opt_ron_str(doc.lockfile_blake3_hex.as_deref())
    );
    let _ = writeln!(out, "    generation: {},", doc.generation);
    if doc.tags.is_empty() {
        out.push_str("    tags: [],\n");
    } else {
        out.push_str("    tags: [\n");
        for tag in &doc.tags {
            let _ = writeln!(out, "        \"{}\",", escape_ron_str(tag));
        }
        out.push_str("    ],\n");
    }
    if doc.metadata.is_empty() {
        out.push_str("    metadata: {},\n");
    } else {
        out.push_str("    metadata: {\n");
        for (k, v) in &doc.metadata {
            let _ = writeln!(
                out,
                "        \"{}\": \"{}\",",
                escape_ron_str(k),
                escape_ron_str(v)
            );
        }
        out.push_str("    },\n");
    }
    out.push(')');
}

fn write_profile_document_ron(doc: &ModProfileStoreDocument, out: &mut String) {
    write_profile_payload_ron(doc, out);
    let _ = out.pop();
    let _ = writeln!(
        out,
        "    content_blake3_hex: \"{}\",",
        escape_ron_str(&doc.content_blake3_hex)
    );
    out.push(')');
}

fn decode_profile_json(input: &str) -> Result<ModProfileStoreDocument, String> {
    let root = ParsedJson::parse(input).map_err(|err| format!("JSON parse error: {err}"))?;
    let obj = root
        .as_object()
        .map_err(|err| format!("expected JSON object: {err}"))?;
    const ALLOWED_KEYS: &[&str] = &[
        "schema_version",
        "profile_id",
        "name",
        "entries",
        "lockfile_blake3_hex",
        "generation",
        "tags",
        "metadata",
        "content_blake3_hex",
    ];
    for key in obj.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in ModProfileDocument"));
        }
    }
    let schema_version = u32::try_from(
        require_json_field(obj, "schema_version")?
            .as_u64()
            .map_err(|err| format!("invalid `schema_version`: {err}"))?,
    )
    .map_err(|_| String::from("`schema_version` out of range"))?;
    let profile_id = require_json_field(obj, "profile_id")?
        .as_str()
        .map_err(|err| format!("invalid `profile_id`: {err}"))?
        .to_owned();
    let name = require_json_field(obj, "name")?
        .as_str()
        .map_err(|err| format!("invalid `name`: {err}"))?
        .to_owned();
    let generation = require_json_field(obj, "generation")?
        .as_u64()
        .map_err(|err| format!("invalid `generation`: {err}"))?;
    let content_blake3_hex = require_json_field(obj, "content_blake3_hex")?
        .as_str()
        .map_err(|err| format!("invalid `content_blake3_hex`: {err}"))?
        .to_owned();
    let lockfile_blake3_hex = match obj.get("lockfile_blake3_hex") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(
            v.as_str()
                .map_err(|err| format!("invalid `lockfile_blake3_hex`: {err}"))?
                .to_owned(),
        ),
    };
    let entries_arr = require_json_field(obj, "entries")?
        .as_array()
        .map_err(|err| format!("invalid `entries`: {err}"))?;
    let mut entries = Vec::with_capacity(entries_arr.len());
    for item in entries_arr {
        let entry_obj = item
            .as_object()
            .map_err(|err| format!("invalid profile entry object: {err}"))?;
        for key in entry_obj.keys() {
            if !matches!(
                key.as_str(),
                "mod_id" | "enabled" | "pinned" | "declared_version"
            ) {
                return Err(format!("unknown field `{key}` in ModProfileEntry"));
            }
        }
        entries.push(ModProfileStoreEntry {
            mod_id: require_json_field(entry_obj, "mod_id")?
                .as_str()
                .map_err(|err| format!("invalid `mod_id`: {err}"))?
                .to_owned(),
            enabled: require_json_field(entry_obj, "enabled")?
                .as_bool()
                .map_err(|err| format!("invalid `enabled`: {err}"))?,
            pinned: require_json_field(entry_obj, "pinned")?
                .as_bool()
                .map_err(|err| format!("invalid `pinned`: {err}"))?,
            declared_version: require_json_field(entry_obj, "declared_version")?
                .as_str()
                .map_err(|err| format!("invalid `declared_version`: {err}"))?
                .to_owned(),
        });
    }
    let mut tags = BTreeSet::new();
    if let Some(tags_val) = obj.get("tags") {
        let arr = tags_val
            .as_array()
            .map_err(|err| format!("invalid `tags`: {err}"))?;
        for item in arr {
            tags.insert(
                item.as_str()
                    .map_err(|err| format!("invalid tag string: {err}"))?
                    .to_owned(),
            );
        }
    }
    let mut metadata = BTreeMap::new();
    if let Some(meta_val) = obj.get("metadata") {
        let map = meta_val
            .as_object()
            .map_err(|err| format!("invalid `metadata`: {err}"))?;
        for (k, v) in map {
            metadata.insert(
                k.clone(),
                v.as_str()
                    .map_err(|err| format!("invalid metadata value for `{k}`: {err}"))?
                    .to_owned(),
            );
        }
    }
    Ok(ModProfileStoreDocument {
        schema_version,
        profile_id,
        name,
        entries,
        lockfile_blake3_hex,
        generation,
        tags,
        metadata,
        content_blake3_hex,
    })
}

fn require_json_field<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    field: &str,
) -> Result<&'a ParsedJson, String> {
    obj.get(field)
        .ok_or_else(|| format!("missing required field `{field}`"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RonValue {
    Bool(bool),
    U64(u64),
    String(String),
    None,
    Some(Box<RonValue>),
    List(Vec<RonValue>),
    Map(BTreeMap<String, RonValue>),
    Struct(BTreeMap<String, RonValue>),
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(&b) = self.bytes.get(self.pos) {
                if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.bytes.get(self.pos) == Some(&b'/')
                && self.bytes.get(self.pos + 1) == Some(&b'/')
            {
                self.pos += 2;
                while let Some(&b) = self.bytes.get(self.pos) {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.bytes.get(self.pos) == Some(&b'/')
                && self.bytes.get(self.pos + 1) == Some(&b'*')
            {
                self.pos += 2;
                let mut nest = 1_usize;
                while nest > 0 {
                    if self.pos + 1 >= self.bytes.len() {
                        return Err(String::from("unterminated block comment in RON"));
                    }
                    if self.bytes[self.pos] == b'/' && self.bytes[self.pos + 1] == b'*' {
                        nest += 1;
                        self.pos += 2;
                    } else if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                        nest -= 1;
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_root(&mut self) -> Result<RonValue, String> {
        let val = self.parse_value()?;
        self.skip_ws_and_comments()?;
        if self.pos != self.bytes.len() {
            return Err(format!("trailing RON bytes at offset {}", self.pos));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        if self.depth >= MAX_MOD_PROFILE_STORE_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds safety limit {MAX_MOD_PROFILE_STORE_RON_DEPTH}"
            ));
        }
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(String::from("unexpected EOF in RON"));
        };
        match b {
            b'(' => self.parse_struct(),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'"' => self.parse_string().map(RonValue::String),
            b'0'..=b'9' => self.parse_u64().map(RonValue::U64),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                match ident.as_str() {
                    "true" => Ok(RonValue::Bool(true)),
                    "false" => Ok(RonValue::Bool(false)),
                    "None" => Ok(RonValue::None),
                    "Some" => {
                        self.expect_byte(b'(')?;
                        self.depth += 1;
                        let inner = self.parse_value()?;
                        self.depth -= 1;
                        self.skip_ws_and_comments()?;
                        if self.bytes.get(self.pos) == Some(&b',') {
                            self.pos += 1;
                        }
                        self.skip_ws_and_comments()?;
                        self.expect_byte(b')')?;
                        Ok(RonValue::Some(Box::new(inner)))
                    }
                    _ if self.bytes.get(self.pos) == Some(&b'(') => self.parse_struct(),
                    other => Err(format!("unexpected RON identifier `{other}`")),
                }
            }
            other => Err(format!(
                "unexpected RON byte `{}` at offset {}",
                other as char, self.pos
            )),
        }
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        self.expect_byte(b'(')?;
        self.depth += 1;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b')') {
                self.pos += 1;
                break;
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON struct field `{key}`"));
            }
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b',') {
                self.pos += 1;
            } else if self.bytes.get(self.pos) != Some(&b')') {
                return Err(format!(
                    "expected `,` or `)` in RON struct at offset {}",
                    self.pos
                ));
            }
        }
        self.depth -= 1;
        Ok(RonValue::Struct(fields))
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.expect_byte(b'[')?;
        self.depth += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b']') {
                self.pos += 1;
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b',') {
                self.pos += 1;
            } else if self.bytes.get(self.pos) != Some(&b']') {
                return Err(format!(
                    "expected `,` or `]` in RON list at offset {}",
                    self.pos
                ));
            }
        }
        self.depth -= 1;
        Ok(RonValue::List(items))
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.expect_byte(b'{')?;
        self.depth += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b'}') {
                self.pos += 1;
                break;
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON map key `{key}`"));
            }
            self.skip_ws_and_comments()?;
            if self.bytes.get(self.pos) == Some(&b',') {
                self.pos += 1;
            } else if self.bytes.get(self.pos) != Some(&b'}') {
                return Err(format!(
                    "expected `,` or `}}` in RON map at offset {}",
                    self.pos
                ));
            }
        }
        self.depth -= 1;
        Ok(RonValue::Map(map))
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at offset {}", self.pos));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|err| format!("invalid UTF-8 in RON identifier: {err}"))
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| format!("invalid UTF-8 in RON integer: {err}"))?;
        let cleaned = raw.replace('_', "");
        cleaned
            .parse::<u64>()
            .map_err(|_| format!("invalid unsigned integer `{raw}` in RON"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(String::from("unterminated escape sequence in RON string"));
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
                            self.expect_byte(b'{')?;
                            let hex_start = self.pos;
                            while let Some(&hb) = self.bytes.get(self.pos) {
                                if hb == b'}' {
                                    break;
                                }
                                self.pos += 1;
                            }
                            let hex_str = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                                .map_err(|_| String::from("invalid UTF-8 in unicode escape"))?;
                            self.expect_byte(b'}')?;
                            let code = u32::from_str_radix(hex_str, 16).map_err(|_| {
                                format!("invalid unicode escape `\\u{{{hex_str}}}`")
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                format!("invalid unicode scalar `\\u{{{hex_str}}}`")
                            })?;
                            out.push(ch);
                        }
                        other => {
                            return Err(format!("unsupported RON escape `\\{}`", other as char));
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|err| format!("invalid UTF-8 in RON string: {err}"))?;
                    let ch = remaining
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated RON string literal"))
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.bytes.get(self.pos) {
            Some(&b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(&other) => Err(format!(
                "expected `{}` but found `{}` at offset {}",
                expected as char, other as char, self.pos
            )),
            None => Err(format!(
                "expected `{}` but reached EOF in RON",
                expected as char
            )),
        }
    }
}

fn decode_profile_ron(input: &str) -> Result<ModProfileStoreDocument, String> {
    let mut parser = RonParser::new(input);
    let root = parser.parse_root()?;
    let RonValue::Struct(fields) = root else {
        return Err(String::from("expected RON struct for ModProfileDocument"));
    };
    const ALLOWED_KEYS: &[&str] = &[
        "schema_version",
        "profile_id",
        "name",
        "entries",
        "lockfile_blake3_hex",
        "generation",
        "tags",
        "metadata",
        "content_blake3_hex",
    ];
    for key in fields.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in ModProfileDocument"));
        }
    }
    let schema_version = u32::try_from(ron_require_u64(&fields, "schema_version")?)
        .map_err(|_| String::from("`schema_version` out of range"))?;
    let profile_id = ron_require_string(&fields, "profile_id")?;
    let name = ron_require_string(&fields, "name")?;
    let generation = ron_require_u64(&fields, "generation")?;
    let content_blake3_hex = ron_require_string(&fields, "content_blake3_hex")?;

    let lockfile_blake3_hex = match fields.get("lockfile_blake3_hex") {
        None | Some(RonValue::None) => None,
        Some(RonValue::Some(inner)) => match inner.as_ref() {
            RonValue::String(s) => Some(s.clone()),
            _ => {
                return Err(String::from(
                    "expected Some(String) for `lockfile_blake3_hex`",
                ));
            }
        },
        Some(_) => {
            return Err(String::from(
                "invalid `lockfile_blake3_hex` (expected None or Some(\"...\"))",
            ));
        }
    };

    let entries_val = fields
        .get("entries")
        .ok_or_else(|| String::from("missing required field `entries`"))?;
    let RonValue::List(entries_list) = entries_val else {
        return Err(String::from("expected list for `entries`"));
    };
    let mut entries = Vec::with_capacity(entries_list.len());
    for item in entries_list {
        let RonValue::Struct(entry_fields) = item else {
            return Err(String::from("expected struct in `entries` list"));
        };
        for key in entry_fields.keys() {
            if !matches!(
                key.as_str(),
                "mod_id" | "enabled" | "pinned" | "declared_version"
            ) {
                return Err(format!("unknown field `{key}` in ModProfileEntry"));
            }
        }
        entries.push(ModProfileStoreEntry {
            mod_id: ron_require_string(entry_fields, "mod_id")?,
            enabled: ron_require_bool(entry_fields, "enabled")?,
            pinned: ron_require_bool(entry_fields, "pinned")?,
            declared_version: ron_require_string(entry_fields, "declared_version")?,
        });
    }

    let mut tags = BTreeSet::new();
    if let Some(tags_val) = fields.get("tags") {
        let RonValue::List(tag_items) = tags_val else {
            return Err(String::from("expected list for `tags`"));
        };
        for item in tag_items {
            let RonValue::String(tag) = item else {
                return Err(String::from("expected string in `tags`"));
            };
            tags.insert(tag.clone());
        }
    }

    let mut metadata = BTreeMap::new();
    if let Some(meta_val) = fields.get("metadata") {
        let RonValue::Map(meta_map) = meta_val else {
            return Err(String::from("expected map for `metadata`"));
        };
        for (k, v) in meta_map {
            let RonValue::String(val_str) = v else {
                return Err(format!("expected string value for metadata key `{k}`"));
            };
            metadata.insert(k.clone(), val_str.clone());
        }
    }

    Ok(ModProfileStoreDocument {
        schema_version,
        profile_id,
        name,
        entries,
        lockfile_blake3_hex,
        generation,
        tags,
        metadata,
        content_blake3_hex,
    })
}

fn ron_require_string(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<String, String> {
    match fields.get(key) {
        Some(RonValue::String(s)) => Ok(s.clone()),
        Some(_) => Err(format!("expected string for `{key}`")),
        None => Err(format!("missing required field `{key}`")),
    }
}

fn ron_require_u64(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<u64, String> {
    match fields.get(key) {
        Some(RonValue::U64(n)) => Ok(*n),
        Some(_) => Err(format!("expected integer for `{key}`")),
        None => Err(format!("missing required field `{key}`")),
    }
}

fn ron_require_bool(fields: &BTreeMap<String, RonValue>, key: &str) -> Result<bool, String> {
    match fields.get(key) {
        Some(RonValue::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("expected bool for `{key}`")),
        None => Err(format!("missing required field `{key}`")),
    }
}

// ============================================================================
// Atomic File Write & Hashing / Formatting Helpers
// ============================================================================

fn write_file_atomic(target: &Path, content: &str) -> Result<(), String> {
    let mut normalized = normalize_lf(content);
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    let parent = match target.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|err| {
        format!(
            "failed to create parent directory `{}`: {err}",
            normalize_display_path(parent)
        )
    })?;
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(
        ".mod-profile-store-cli-{pid}-{seq}{MOD_PROFILE_TEMP_SUFFIX}"
    ));
    let write_res = (|| -> Result<(), String> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|err| {
                format!(
                    "failed to create temp file `{}`: {err}",
                    normalize_display_path(&tmp_path)
                )
            })?;
        file.write_all(normalized.as_bytes()).map_err(|err| {
            format!(
                "failed to write temp file `{}`: {err}",
                normalize_display_path(&tmp_path)
            )
        })?;
        file.sync_all().map_err(|err| {
            format!(
                "failed to sync temp file `{}`: {err}",
                normalize_display_path(&tmp_path)
            )
        })?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    fs::rename(&tmp_path, target).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to atomically rename `{}` to `{}`: {err}",
            normalize_display_path(&tmp_path),
            normalize_display_path(target)
        )
    })
}

fn normalize_lf(input: &str) -> String {
    if !input.contains('\r') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

fn escape_ron_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn format_opt_ron_str(value: Option<&str>) -> String {
    match value {
        Some(text) => format!("Some(\"{}\")", escape_ron_str(text)),
        None => String::from("None"),
    }
}

fn format_opt_ron_u64(value: Option<u64>) -> String {
    match value {
        Some(num) => format!("Some({num})"),
        None => String::from("None"),
    }
}

fn usize_delta_i64(after: usize, before: usize) -> i64 {
    let a = i64::try_from(after).unwrap_or(i64::MAX);
    let b = i64::try_from(before).unwrap_or(i64::MAX);
    a.saturating_sub(b)
}

fn hash_u64(hasher: &mut Blake3Hasher, v: u64) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_usize(hasher: &mut Blake3Hasher, v: usize) {
    let v64 = u64::try_from(v).unwrap_or(u64::MAX);
    hasher.write_bytes(&v64.to_le_bytes());
}

fn hash_bool(hasher: &mut Blake3Hasher, v: bool) {
    hasher.write_bytes(&[u8::from(v)]);
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hash_usize(hasher, s.len());
    hasher.write_bytes(s.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, v);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, v: Option<u64>) {
    match v {
        Some(n) => {
            hasher.write_bytes(&[1]);
            hash_u64(hasher, n);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn hash_opt_usize(hasher: &mut Blake3Hasher, v: Option<usize>) {
    match v {
        Some(n) => {
            hasher.write_bytes(&[1]);
            hash_usize(hasher, n);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn hash_opt_bool(hasher: &mut Blake3Hasher, v: Option<bool>) {
    match v {
        Some(b) => hasher.write_bytes(&[1, u8::from(b)]),
        None => hasher.write_bytes(&[0]),
    }
}

fn format_error_payload(
    code: &'static str,
    exit_code: u8,
    format: ModProfileStoreOutputFormat,
    message: &str,
) -> String {
    match format {
        ModProfileStoreOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("mod-profile-store")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        ModProfileStoreOutputFormat::Ron => format!(
            "ModProfileStoreCliError(\n    schema_version: {MOD_PROFILE_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"failed\",\n    exit_code: {exit_code},\n    error_code: \"{code}\",\n    message: \"{}\",\n)",
            escape_ron_str(message)
        ),
        ModProfileStoreOutputFormat::Text => {
            format!(
                "mod-profile-store: status=failed exit_code={exit_code} error_code={code}\nerror: {message}"
            )
        }
    }
}

fn verify_failed_error(
    code: &'static str,
    format: ModProfileStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::ModProfileStoreVerifyFailed {
        code,
        report: format_error_payload(code, EXIT_MOD_PROFILE_STORE_VERIFY_FAILED, format, message),
    }
}

fn io_or_format_error(
    code: &'static str,
    format: ModProfileStoreOutputFormat,
    message: &str,
) -> HubError {
    HubError::ModProfileStoreIoOrFormatError {
        code,
        report: format_error_payload(
            code,
            EXIT_MOD_PROFILE_STORE_IO_OR_FORMAT_ERROR,
            format,
            message,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EXIT_MOD_PROFILE_STORE_AUDIT_VIOLATION;

    fn sample_lockfile_hex() -> String {
        "a".repeat(64)
    }

    fn make_sample_doc(profile_id: &str, name: &str, generation: u64) -> ModProfileStoreDocument {
        let entries = vec![
            ModProfileStoreEntry::new("core.base", true, true, "1.0.0").expect("valid entry"),
            ModProfileStoreEntry::new("combat.rebalance", true, false, "2.1.0")
                .expect("valid entry"),
        ];
        ModProfileStoreDocument::new(
            profile_id,
            name,
            entries,
            Some(sample_lockfile_hex()),
            generation,
        )
        .expect("valid profile doc")
    }

    #[test]
    fn document_and_active_pointer_ron_json_roundtrip_and_tamper_rejection() {
        let doc = make_sample_doc("campaign", "Campaign", 1);
        let ron_text = doc.to_canonical_ron().expect("ron");
        let parsed_ron = parse_mod_profile_store_document_str(&ron_text).expect("parse ron");
        assert_eq!(parsed_ron, doc);

        let json_text = doc.to_canonical_json().expect("json");
        let parsed_json = parse_mod_profile_store_document_str(&json_text).expect("parse json");
        assert_eq!(parsed_json, doc);

        let tampered_ron = ron_text.replacen("enabled: true", "enabled: false", 1);
        assert!(parse_mod_profile_store_document_str(&tampered_ron).is_err());

        let unknown_field_ron = ron_text.replacen(
            "schema_version: 1,",
            "schema_version: 1,\n    extra_field: true,",
            1,
        );
        assert!(parse_mod_profile_store_document_str(&unknown_field_ron).is_err());

        let unknown_field_json = json_text.replacen(
            "\"schema_version\": 1,",
            "\"schema_version\": 1,\n  \"unknown\": 1,",
            1,
        );
        assert!(parse_mod_profile_store_document_str(&unknown_field_json).is_err());

        let ptr = ModProfileStoreActivePointer::from_document(&doc).expect("active ptr");
        let ptr_ron = ptr.to_canonical_ron().expect("ptr ron");
        let parsed_ptr = parse_mod_profile_active_pointer_str(&ptr_ron).expect("parse ptr");
        assert_eq!(parsed_ptr, ptr);

        let tampered_ptr = ptr_ron.replacen("active_generation: 1", "active_generation: 2", 1);
        assert!(parse_mod_profile_active_pointer_str(&tampered_ptr).is_err());
    }

    #[test]
    fn profile_id_validation_rejects_traversal_and_invalid_chars() {
        for bad in ["", "../escape", "a/b", "a\\b", "Upper", "-start", "a b"] {
            assert!(
                validate_mod_profile_id(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
        assert!(validate_mod_profile_id("campaign_01-beta").is_ok());
    }

    #[test]
    fn diff_detects_version_order_pin_and_lockfile_changes() {
        let g1 = ModProfileStoreDocument::new(
            "default",
            "Default G1",
            vec![
                ModProfileStoreEntry::new("core.base", true, true, "1.0.0").expect("e1"),
                ModProfileStoreEntry::new("ui.hud", true, true, "1.0.0").expect("e2"),
            ],
            Some("a".repeat(64)),
            1,
        )
        .expect("g1");
        let g2 = ModProfileStoreDocument::new(
            "default",
            "Default G2",
            vec![
                ModProfileStoreEntry::new("ui.hud", true, false, "1.2.0").expect("e2"),
                ModProfileStoreEntry::new("core.base", true, true, "1.0.0").expect("e1"),
            ],
            Some("b".repeat(64)),
            2,
        )
        .expect("g2");

        let diff = compute_mod_profile_store_diff(&g1, &g2).expect("diff");
        assert!(!diff.is_empty());
        assert!(diff.name_changed);
        assert!(diff.lockfile_changed);
        assert!(diff.has_load_order_change());
        assert!(diff.has_unpin_regression());
        assert_eq!(diff.entry_diffs.len(), 2);
    }

    #[test]
    fn exit_codes_match_expected_constants() {
        let err_verify = verify_failed_error(
            "MOD_PROFILE_STORE_CORRUPTED",
            ModProfileStoreOutputFormat::Text,
            "corrupted",
        );
        assert_eq!(err_verify.exit_code(), EXIT_MOD_PROFILE_STORE_VERIFY_FAILED);
        let err_io = io_or_format_error(
            "MOD_PROFILE_STORE_DIR_NOT_FOUND",
            ModProfileStoreOutputFormat::Text,
            "missing",
        );
        assert_eq!(
            err_io.exit_code(),
            EXIT_MOD_PROFILE_STORE_IO_OR_FORMAT_ERROR
        );
        let err_audit = HubError::ModProfileStoreAuditViolation {
            code: "MOD_PROFILE_STORE_AUDIT_GATE_FAILED",
            report: String::from("violation"),
        };
        assert_eq!(
            err_audit.exit_code(),
            EXIT_MOD_PROFILE_STORE_AUDIT_VIOLATION
        );
    }

    #[test]
    fn history_file_name_roundtrip() {
        let name = mod_profile_history_file_name(42);
        assert_eq!(name, "gen_00000000000000000042.profile.ron");
        assert_eq!(parse_mod_profile_history_generation(&name), Some(42));
        assert_eq!(
            parse_mod_profile_history_generation("gen_00000000000000000000.profile.ron"),
            None
        );
        assert_eq!(
            parse_mod_profile_history_generation("bad.profile.ron"),
            None
        );
    }
}

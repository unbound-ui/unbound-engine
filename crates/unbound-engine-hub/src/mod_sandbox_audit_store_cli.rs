//! Mod 沙箱配额策略与审计账本存储（`ModSandboxAuditStore`）离线运维 CLI 模块（Spec #293 · Hub 轨道）。
//!
//! 严格遵循 Hub 轨道非渲染离线边界：
//! - 零新增依赖：不依赖 `unbound-engine-persist`，采用纯离线 RON/JSON 镜像解析与序列化；
//! - 与 Persist 层 `mod_sandbox_audit_store.rs` 的快照模式、域分离 BLAKE3 策略/账本/封装/差异摘要
//!   （`policy_blake3_hex` / `ledger_blake3_hex` / `content_blake3_hex` / `diff_blake3_hex`）、
//!   历史文件命名（`seq_{sequence:020}.sandbox_audit.ron`）、备份后缀（`.bak`）与按内容哈希隔离策略
//!   （`{base_name}.corrupt.{short_hash}.quarantine`）逐字节对齐；
//! - 确定性：零浮点运算、零系统时钟/随机数、全量 `BTreeMap` / `BTreeSet` 字典序输出；
//! - 完整覆盖离线存储运维闭环：`inspect` / `verify` / `diff` / `audit` / `rollback` / `recover` / `export`，
//!   支持人类可读文本与结构化 JSON/RON 输出及 `--out <path>` 原子 LF 写入（Windows 兼容 `read+write` `sync_all`）。
//!
//! ## 专属退出码约定（独占 `162` / `163` / `164`）
//! - `0`（`EXIT_OK`）：操作成功且全部校验与门禁通过；
//! - `162`（`EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED`）：快照或历史环完整性、schema、单调序号或域分离 BLAKE3 校验失败；
//! - `163`（`EXIT_MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION`）：离线策略/合规审计或差异门禁违规（阻断 Mod、告警上限、隔离区残留、策略严格度或基点占比超限）；
//! - `164`（`EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR`）：IO、参数、缺失目标或格式错误。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::ParsedJson;
use crate::{
    EXIT_MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION, EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED, HubError,
};

/// Hub 离线 Mod 沙箱审计存储 CLI JSON 输出协议版本。
pub const MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// Mod 沙箱审计快照 Schema 版本（与 Persist 层对齐）。
pub const MOD_SANDBOX_AUDIT_SCHEMA_VERSION: u32 = 1;

/// 默认存储子目录名。
pub const MOD_SANDBOX_AUDIT_STORE_DIR_NAME: &str = "mod_sandbox_audit_snapshots";

/// 当前生效激活快照文件名。
pub const MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME: &str = "active_sandbox_audit_snapshot.ron";

/// 有界历史快照子目录名。
pub const MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const MOD_SANDBOX_AUDIT_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const MOD_SANDBOX_AUDIT_FILE_EXTENSION: &str = ".sandbox_audit.ron";

/// 原子替换备份文件后缀。
pub const MOD_SANDBOX_AUDIT_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const MOD_SANDBOX_AUDIT_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const MOD_SANDBOX_AUDIT_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 沙箱配额策略内容 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_AUDIT_POLICY_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-policy:v1\0";

/// 策略与审计账本内容 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_AUDIT_LEDGER_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-audit-ledger:v1\0";

/// 快照文档整体封装完整性 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_AUDIT_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-audit-snapshot:v1\0";

/// 两版快照差异报告 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_AUDIT_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-audit-diff:v1\0";

/// 纯整数配额占比基点满值（100.00% = 10_000 bps）。
pub const MOD_SANDBOX_AUDIT_BPS_SCALE: u32 = 10_000;

/// 单份快照允许的最大 Mod 审计条目数。
pub const MOD_SANDBOX_AUDIT_MAX_ENTRIES: usize = 4096;

/// 默认有界历史版本保留上限。
pub const MOD_SANDBOX_AUDIT_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const MOD_SANDBOX_AUDIT_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const MOD_SANDBOX_AUDIT_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const MOD_SANDBOX_AUDIT_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

const MOD_ID_MIN_LEN: usize = 3;
const MOD_ID_MAX_LEN: usize = 64;
const DIGEST_HEX_LEN: usize = 64;
const MAX_POLICY_RULES_PER_SET: usize = 512;
const MAX_POLICY_RULE_LEN: usize = 128;
const MAX_VIOLATION_KINDS_PER_MOD: usize = 64;
const MAX_VIOLATION_KIND_LEN: usize = 64;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const MAX_RON_NESTING_DEPTH: usize = 64;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ============================================================================
// Domain Types (Persist ModSandboxAuditStore Offline Mirror)
// ============================================================================

/// Mod 沙箱配额策略预设档位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAuditPolicyPreset {
    /// 严格沙箱档位。
    Strict,
    /// 标准默认档位。
    Standard,
    /// 宽松兼容档位。
    Permissive,
    /// 自定义策略档位。
    Custom,
}

impl ModSandboxAuditPolicyPreset {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Standard => "Standard",
            Self::Permissive => "Permissive",
            Self::Custom => "Custom",
        }
    }

    /// 按精确名称解析档位。
    #[must_use]
    pub fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Strict" => Some(Self::Strict),
            "Standard" => Some(Self::Standard),
            "Permissive" => Some(Self::Permissive),
            "Custom" => Some(Self::Custom),
            _ => None,
        }
    }

    /// 按大小写不敏感名称解析档位（CLI 参数解析用）。
    #[must_use]
    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "strict" => Some(Self::Strict),
            "standard" => Some(Self::Standard),
            "permissive" => Some(Self::Permissive),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

/// Mod 资产包交付形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAuditPackageKind {
    /// 全量 Mod 资产包。
    FullBundle,
    /// 增量差异补丁包。
    DeltaPatch,
}

impl ModSandboxAuditPackageKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullBundle => "FullBundle",
            Self::DeltaPatch => "DeltaPatch",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::FullBundle => 1,
            Self::DeltaPatch => 2,
        }
    }

    /// 按精确名称解析交付形态。
    #[must_use]
    pub fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "FullBundle" => Some(Self::FullBundle),
            "DeltaPatch" => Some(Self::DeltaPatch),
            _ => None,
        }
    }
}

/// Mod 沙箱配额审计裁决状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAuditVerdictKind {
    /// 完全通过。
    Pass,
    /// 触发配额预警但允许加载。
    Warn,
    /// 触发安全或配额硬阻断。
    Block,
}

impl ModSandboxAuditVerdictKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "Pass",
            Self::Warn => "Warn",
            Self::Block => "Block",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Pass => 1,
            Self::Warn => 2,
            Self::Block => 3,
        }
    }

    /// 按精确名称解析裁决状态。
    #[must_use]
    pub fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Pass" => Some(Self::Pass),
            "Warn" => Some(Self::Warn),
            "Block" => Some(Self::Block),
            _ => None,
        }
    }
}

/// 持久化 Mod 沙箱配额策略记录（与 Persist 层逐字段对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditPolicyRecord {
    /// 策略预设档位。
    pub preset: ModSandboxAuditPolicyPreset,
    /// 单 Mod 最大允许文件数。
    pub max_file_count: u64,
    /// 单 Mod 最大允许总字节数。
    pub max_total_bytes: u64,
    /// 单文件最大允许字节数。
    pub max_single_file_bytes: u64,
    /// 最大虚拟路径段深度。
    pub max_path_depth: u32,
    /// 允许覆写基线资产的最大比例（纯整数基点 `0..=10_000`）。
    pub max_override_ratio_bps: u32,
    /// 触发告警的资源占用阈值（纯整数基点 `0..=10_000`）。
    pub warning_threshold_bps: u32,
    /// 是否强制要求每个资产条目提供合法内容 BLAKE3 摘要。
    pub require_content_digest: bool,
    /// 允许的扩展名白名单。
    pub allowed_extensions: BTreeSet<String>,
    /// 禁止的扩展名黑名单。
    pub denied_extensions: BTreeSet<String>,
    /// 允许的虚拟路径前缀白名单。
    pub allowed_mount_prefixes: BTreeSet<String>,
    /// 禁止的虚拟路径前缀黑名单。
    pub denied_mount_prefixes: BTreeSet<String>,
    /// 允许的挂载域白名单。
    pub allowed_mount_domains: BTreeSet<String>,
    /// 禁止的挂载域黑名单。
    pub denied_mount_domains: BTreeSet<String>,
}

impl Default for ModSandboxAuditPolicyRecord {
    fn default() -> Self {
        Self::standard()
    }
}

impl ModSandboxAuditPolicyRecord {
    /// 按预设档位构建默认策略记录。
    #[must_use]
    pub fn from_preset(preset: ModSandboxAuditPolicyPreset) -> Self {
        match preset {
            ModSandboxAuditPolicyPreset::Strict => Self::strict(),
            ModSandboxAuditPolicyPreset::Standard | ModSandboxAuditPolicyPreset::Custom => {
                Self::standard()
            }
            ModSandboxAuditPolicyPreset::Permissive => Self::permissive(),
        }
    }

    /// 严格档位默认策略。
    #[must_use]
    pub fn strict() -> Self {
        Self {
            preset: ModSandboxAuditPolicyPreset::Strict,
            max_file_count: 512,
            max_total_bytes: 64 * 1024 * 1024,
            max_single_file_bytes: 8 * 1024 * 1024,
            max_path_depth: 6,
            max_override_ratio_bps: 2_500,
            warning_threshold_bps: 8_000,
            require_content_digest: true,
            allowed_extensions: string_set(&[
                "csv", "glb", "gltf", "jpeg", "jpg", "json", "ktx2", "ogg", "otf", "png", "ron",
                "ttf", "txt", "wav", "webp",
            ]),
            denied_extensions: string_set(&[
                "bat", "cha", "cmd", "com", "dll", "dylib", "exe", "msi", "ps1", "scr", "sh",
                "slang", "so", "vbs", "wasm",
            ]),
            allowed_mount_prefixes: string_set(&[
                "assets/",
                "audio/",
                "config/",
                "data/",
                "i18n/",
                "meshes/",
                "narrative/",
                "prefabs/",
                "scenes/",
                "textures/",
                "ui/",
            ]),
            denied_mount_prefixes: string_set(&[
                "crash-bundle/",
                "engine/internal/",
                "meta/",
                "system/",
            ]),
            allowed_mount_domains: string_set(&["mod", "mod_patch"]),
            denied_mount_domains: string_set(&["engine_internal", "host", "system"]),
        }
    }

    /// 标准档位默认策略。
    #[must_use]
    pub fn standard() -> Self {
        Self {
            preset: ModSandboxAuditPolicyPreset::Standard,
            max_file_count: 4_096,
            max_total_bytes: 256 * 1024 * 1024,
            max_single_file_bytes: 32 * 1024 * 1024,
            max_path_depth: 10,
            max_override_ratio_bps: 5_000,
            warning_threshold_bps: 8_500,
            require_content_digest: false,
            allowed_extensions: string_set(&[
                "cha", "csv", "glb", "gltf", "jpeg", "jpg", "json", "ktx2", "ogg", "otf", "png",
                "ron", "slang", "ttf", "txt", "wav", "webp",
            ]),
            denied_extensions: string_set(&[
                "bat", "cmd", "com", "dll", "dylib", "exe", "msi", "ps1", "scr", "sh", "so", "vbs",
            ]),
            allowed_mount_prefixes: BTreeSet::new(),
            denied_mount_prefixes: string_set(&[
                "crash-bundle/",
                "engine/internal/",
                "meta/",
                "system/",
            ]),
            allowed_mount_domains: BTreeSet::new(),
            denied_mount_domains: string_set(&["engine_internal", "host", "system"]),
        }
    }

    /// 宽松档位默认策略。
    #[must_use]
    pub fn permissive() -> Self {
        Self {
            preset: ModSandboxAuditPolicyPreset::Permissive,
            max_file_count: 32_768,
            max_total_bytes: 1024 * 1024 * 1024,
            max_single_file_bytes: 128 * 1024 * 1024,
            max_path_depth: 16,
            max_override_ratio_bps: MOD_SANDBOX_AUDIT_BPS_SCALE,
            warning_threshold_bps: 9_000,
            require_content_digest: false,
            allowed_extensions: BTreeSet::new(),
            denied_extensions: string_set(&[
                "bat", "cmd", "com", "dll", "dylib", "exe", "msi", "ps1", "scr", "sh", "so", "vbs",
            ]),
            allowed_mount_prefixes: BTreeSet::new(),
            denied_mount_prefixes: string_set(&["crash-bundle/", "engine/internal/"]),
            allowed_mount_domains: BTreeSet::new(),
            denied_mount_domains: string_set(&["engine_internal"]),
        }
    }

    /// 返回规范化后的策略副本。
    #[must_use]
    pub fn canonicalized(&self) -> Self {
        Self {
            preset: self.preset,
            max_file_count: self.max_file_count,
            max_total_bytes: self.max_total_bytes,
            max_single_file_bytes: self.max_single_file_bytes,
            max_path_depth: self.max_path_depth,
            max_override_ratio_bps: self.max_override_ratio_bps,
            warning_threshold_bps: self.warning_threshold_bps,
            require_content_digest: self.require_content_digest,
            allowed_extensions: self
                .allowed_extensions
                .iter()
                .map(|ext| normalize_extension(ext))
                .filter(|ext| !ext.is_empty())
                .collect(),
            denied_extensions: self
                .denied_extensions
                .iter()
                .map(|ext| normalize_extension(ext))
                .filter(|ext| !ext.is_empty())
                .collect(),
            allowed_mount_prefixes: self
                .allowed_mount_prefixes
                .iter()
                .map(|prefix| normalize_prefix(prefix))
                .filter(|prefix| !prefix.is_empty())
                .collect(),
            denied_mount_prefixes: self
                .denied_mount_prefixes
                .iter()
                .map(|prefix| normalize_prefix(prefix))
                .filter(|prefix| !prefix.is_empty())
                .collect(),
            allowed_mount_domains: self
                .allowed_mount_domains
                .iter()
                .map(|domain| normalize_domain(domain))
                .filter(|domain| !domain.is_empty())
                .collect(),
            denied_mount_domains: self
                .denied_mount_domains
                .iter()
                .map(|domain| normalize_domain(domain))
                .filter(|domain| !domain.is_empty())
                .collect(),
        }
    }

    /// 校验策略数值边界与规则集合合法性。
    pub fn validate(&self) -> Result<(), String> {
        if self.max_file_count == 0 {
            return Err(String::from("max_file_count must be greater than 0"));
        }
        if self.max_total_bytes == 0 {
            return Err(String::from("max_total_bytes must be greater than 0"));
        }
        if self.max_single_file_bytes == 0 {
            return Err(String::from("max_single_file_bytes must be greater than 0"));
        }
        if self.max_single_file_bytes > self.max_total_bytes {
            return Err(format!(
                "max_single_file_bytes ({}) must not exceed max_total_bytes ({})",
                self.max_single_file_bytes, self.max_total_bytes
            ));
        }
        if self.max_path_depth == 0 {
            return Err(String::from("max_path_depth must be greater than 0"));
        }
        if self.max_override_ratio_bps > MOD_SANDBOX_AUDIT_BPS_SCALE {
            return Err(format!(
                "max_override_ratio_bps ({}) must not exceed {MOD_SANDBOX_AUDIT_BPS_SCALE}",
                self.max_override_ratio_bps
            ));
        }
        if self.warning_threshold_bps > MOD_SANDBOX_AUDIT_BPS_SCALE {
            return Err(format!(
                "warning_threshold_bps ({}) must not exceed {MOD_SANDBOX_AUDIT_BPS_SCALE}",
                self.warning_threshold_bps
            ));
        }
        validate_policy_rule_set(
            "allowed_extensions",
            &self.allowed_extensions,
            normalize_extension,
        )?;
        validate_policy_rule_set(
            "denied_extensions",
            &self.denied_extensions,
            normalize_extension,
        )?;
        validate_policy_rule_set(
            "allowed_mount_prefixes",
            &self.allowed_mount_prefixes,
            normalize_prefix,
        )?;
        validate_policy_rule_set(
            "denied_mount_prefixes",
            &self.denied_mount_prefixes,
            normalize_prefix,
        )?;
        validate_policy_rule_set(
            "allowed_mount_domains",
            &self.allowed_mount_domains,
            normalize_domain,
        )?;
        validate_policy_rule_set(
            "denied_mount_domains",
            &self.denied_mount_domains,
            normalize_domain,
        )?;
        Ok(())
    }

    /// 计算与 Persist 层逐字节一致的 64 位小写十六进制域分离 BLAKE3 策略摘要。
    #[must_use]
    pub fn compute_policy_blake3_hex(&self) -> String {
        let canonical = self.canonicalized();
        let mut scratch = Vec::with_capacity(512);
        encode_policy_canonical_bytes(&mut scratch, &canonical);
        blake3_hex(&scratch)
    }
}

/// 单个 Mod 的纯整数配额占用指标（零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModSandboxAuditQuotaMetrics {
    /// 审计文件总数。
    pub file_count: u64,
    /// 文件数配额占比（基点 bps，10_000 = 100.00%）。
    pub file_count_bps: u32,
    /// 审计文件总字节数。
    pub total_bytes: u64,
    /// 总字节配额占比（基点 bps）。
    pub total_bytes_bps: u32,
    /// 最大单文件字节数。
    pub largest_file_bytes: u64,
    /// 最大单文件配额占比（基点 bps）。
    pub largest_file_bps: u32,
    /// 观测到的最大路径深度。
    pub max_observed_path_depth: u32,
    /// 覆写基线资产的条目数。
    pub override_entry_count: u64,
    /// 覆写基线比例（基点 `0..=10_000`）。
    pub override_ratio_bps: u32,
}

impl ModSandboxAuditQuotaMetrics {
    /// 基于原始占用计数与策略上限确定性计算纯整数基点占比。
    #[must_use]
    pub fn from_counts(
        policy: &ModSandboxAuditPolicyRecord,
        file_count: u64,
        total_bytes: u64,
        largest_file_bytes: u64,
        max_observed_path_depth: u32,
        override_entry_count: u64,
    ) -> Self {
        let file_count_bps = compute_ratio_bps(file_count, policy.max_file_count);
        let total_bytes_bps = compute_ratio_bps(total_bytes, policy.max_total_bytes);
        let largest_file_bps = compute_ratio_bps(largest_file_bytes, policy.max_single_file_bytes);
        let override_ratio_bps = if file_count == 0 {
            0
        } else {
            compute_ratio_bps(override_entry_count, file_count)
        };
        Self {
            file_count,
            file_count_bps,
            total_bytes,
            total_bytes_bps,
            largest_file_bytes,
            largest_file_bps,
            max_observed_path_depth,
            override_entry_count,
            override_ratio_bps,
        }
    }

    fn validate(&self, mod_id: &str) -> Result<(), String> {
        if self.largest_file_bytes > self.total_bytes {
            return Err(format!(
                "invalid audit ledger entry for `{mod_id}`: largest_file_bytes ({}) must not exceed total_bytes ({})",
                self.largest_file_bytes, self.total_bytes
            ));
        }
        if self.override_entry_count > self.file_count {
            return Err(format!(
                "invalid audit ledger entry for `{mod_id}`: override_entry_count ({}) must not exceed file_count ({})",
                self.override_entry_count, self.file_count
            ));
        }
        if self.override_ratio_bps > MOD_SANDBOX_AUDIT_BPS_SCALE {
            return Err(format!(
                "invalid audit ledger entry for `{mod_id}`: override_ratio_bps ({}) must not exceed {MOD_SANDBOX_AUDIT_BPS_SCALE}",
                self.override_ratio_bps
            ));
        }
        Ok(())
    }
}

/// 单条 Mod 沙箱审计账本记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditLedgerEntryRecord {
    /// 合法规范 Mod 标识符。
    pub mod_id: String,
    /// 资产包形态。
    pub package_kind: ModSandboxAuditPackageKind,
    /// 审计最终裁决。
    pub verdict: ModSandboxAuditVerdictKind,
    /// 纯整数配额占用统计。
    pub utilization: ModSandboxAuditQuotaMetrics,
    /// 告警级违规条数。
    pub warning_count: u64,
    /// 阻断级违规条数。
    pub block_count: u64,
    /// 按违规类别名称有序统计的违规计数。
    pub violation_counts: BTreeMap<String, u64>,
    /// 对应审计报告的 64 位小写十六进制 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

impl ModSandboxAuditLedgerEntryRecord {
    /// 构造并校验一条 Mod 沙箱审计账本记录。
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        mod_id: impl Into<String>,
        package_kind: ModSandboxAuditPackageKind,
        verdict: ModSandboxAuditVerdictKind,
        utilization: ModSandboxAuditQuotaMetrics,
        warning_count: u64,
        block_count: u64,
        violation_counts: BTreeMap<String, u64>,
        report_blake3_hex: impl Into<String>,
    ) -> Result<Self, String> {
        let entry = Self {
            mod_id: mod_id.into(),
            package_kind,
            verdict,
            utilization,
            warning_count,
            block_count,
            violation_counts,
            report_blake3_hex: report_blake3_hex.into(),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验账本条目字段一致性与摘要合法性。
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id(&self.mod_id)?;
        self.utilization.validate(&self.mod_id)?;
        validate_digest_hex("report_blake3_hex", &self.report_blake3_hex)?;

        match self.verdict {
            ModSandboxAuditVerdictKind::Pass => {
                if self.warning_count != 0 || self.block_count != 0 {
                    return Err(format!(
                        "invalid audit ledger entry for `{}`: Pass verdict must have warning_count == 0 and block_count == 0",
                        self.mod_id
                    ));
                }
            }
            ModSandboxAuditVerdictKind::Warn => {
                if self.block_count != 0 || self.warning_count == 0 {
                    return Err(format!(
                        "invalid audit ledger entry for `{}`: Warn verdict must have block_count == 0 and warning_count > 0",
                        self.mod_id
                    ));
                }
            }
            ModSandboxAuditVerdictKind::Block => {
                if self.block_count == 0 {
                    return Err(format!(
                        "invalid audit ledger entry for `{}`: Block verdict must have block_count > 0",
                        self.mod_id
                    ));
                }
            }
        }

        if self.violation_counts.len() > MAX_VIOLATION_KINDS_PER_MOD {
            return Err(format!(
                "violation_counts length {} exceeds limit {MAX_VIOLATION_KINDS_PER_MOD}",
                self.violation_counts.len()
            ));
        }
        for (kind, &count) in &self.violation_counts {
            if kind.is_empty()
                || kind.len() > MAX_VIOLATION_KIND_LEN
                || kind.chars().any(|ch| ch.is_control() || ch.is_whitespace())
            {
                return Err(format!(
                    "invalid violation kind `{kind}` in `{}`",
                    self.mod_id
                ));
            }
            if count == 0 {
                return Err(format!(
                    "violation_counts[`{kind}`] in `{}` must be greater than 0",
                    self.mod_id
                ));
            }
        }
        Ok(())
    }
}

/// 整份快照的聚合配额占用纯整数指标（零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModSandboxAuditAggregateQuotaMetrics {
    /// 审计 Mod 总数。
    pub total_mod_count: usize,
    /// 通过 Mod 数量。
    pub passed_mod_count: usize,
    /// 告警 Mod 数量。
    pub warned_mod_count: usize,
    /// 阻断 Mod 数量。
    pub blocked_mod_count: usize,
    /// 所有 Mod 累计文件总数。
    pub total_file_count: u64,
    /// 所有 Mod 累计总字节数。
    pub total_bytes: u64,
    /// 单个 Mod 观测到的最高文件数配额占比（bps）。
    pub peak_file_count_bps: u32,
    /// 单个 Mod 观测到的最高总字节配额占比（bps）。
    pub peak_total_bytes_bps: u32,
    /// 单个 Mod 观测到的最高覆写基线比例（bps）。
    pub peak_override_ratio_bps: u32,
}

/// 两版快照之间聚合配额占用的纯整数净变化量（零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModSandboxAuditAggregateQuotaDelta {
    /// 审计 Mod 总数净变化。
    pub total_mod_count_delta: i64,
    /// 通过 Mod 数量净变化。
    pub passed_mod_count_delta: i64,
    /// 告警 Mod 数量净变化。
    pub warned_mod_count_delta: i64,
    /// 阻断 Mod 数量净变化。
    pub blocked_mod_count_delta: i64,
    /// 累计文件总数净变化。
    pub total_file_count_delta: i64,
    /// 累计总字节数净变化。
    pub total_bytes_delta: i64,
    /// 最高文件数配额占比净变化（bps）。
    pub peak_file_count_bps_delta: i32,
    /// 最高总字节配额占比净变化（bps）。
    pub peak_total_bytes_bps_delta: i32,
    /// 最高覆写基线比例净变化（bps）。
    pub peak_override_ratio_bps_delta: i32,
}

/// Mod 沙箱配额策略与审计账本持久化快照文档（零墙钟、域分离 BLAKE3 双摘要防篡改）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditSnapshotRecord {
    /// 模式版本号（当前固定为 [`MOD_SANDBOX_AUDIT_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（>= 1，零墙钟）。
    pub snapshot_seq: u64,
    /// 当前生效的 Mod 沙箱配额策略。
    pub policy: ModSandboxAuditPolicyRecord,
    /// 策略内容的域分离 BLAKE3 64 位小写十六进制摘要。
    pub policy_blake3_hex: String,
    /// 已审计 Mod 账本条目（按 `mod_id` 严格升序排列且无重复）。
    pub entries: Vec<ModSandboxAuditLedgerEntryRecord>,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 覆盖策略与审计账本内容的域分离 BLAKE3 摘要。
    pub ledger_blake3_hex: String,
    /// 覆盖整份快照封装文档的域分离 BLAKE3 完整性摘要。
    pub content_blake3_hex: String,
}

impl ModSandboxAuditSnapshotRecord {
    /// 构造一份规范化排序并带完整双摘要的快照。
    pub fn new(
        snapshot_seq: u64,
        policy: ModSandboxAuditPolicyRecord,
        entries: Vec<ModSandboxAuditLedgerEntryRecord>,
    ) -> Result<Self, String> {
        Self::with_metadata(
            snapshot_seq,
            policy,
            entries,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造带标签与扩展元数据的规范化快照。
    pub fn with_metadata(
        snapshot_seq: u64,
        policy: ModSandboxAuditPolicyRecord,
        mut entries: Vec<ModSandboxAuditLedgerEntryRecord>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        if snapshot_seq == 0 {
            return Err(format!(
                "invalid snapshot sequence {snapshot_seq} (must be >= 1)"
            ));
        }
        let canonical_policy = policy.canonicalized();
        canonical_policy.validate()?;

        if entries.len() > MOD_SANDBOX_AUDIT_MAX_ENTRIES {
            return Err(format!(
                "entries length {} exceeds limit {MOD_SANDBOX_AUDIT_MAX_ENTRIES}",
                entries.len()
            ));
        }
        for entry in &entries {
            entry.validate()?;
        }
        entries.sort_by(|a, b| a.mod_id.cmp(&b.mod_id));

        let policy_blake3_hex = canonical_policy.compute_policy_blake3_hex();
        let mut snapshot = Self {
            schema_version: MOD_SANDBOX_AUDIT_SCHEMA_VERSION,
            snapshot_seq,
            policy: canonical_policy,
            policy_blake3_hex,
            entries,
            tags,
            metadata,
            ledger_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.ledger_blake3_hex = snapshot.compute_ledger_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        Ok(snapshot)
    }

    /// 计算域分离策略与审计账本内容 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn compute_ledger_blake3_hex(&self) -> String {
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(MOD_SANDBOX_AUDIT_LEDGER_DIGEST_DOMAIN);
        let policy_hex = self.policy.compute_policy_blake3_hex();
        encode_str(&mut scratch, &policy_hex);
        encode_len(&mut scratch, self.entries.len());
        for entry in &self.entries {
            encode_ledger_entry(&mut scratch, entry);
        }
        blake3_hex(&scratch)
    }

    /// 计算域分离整档封装完整性 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let policy_hex = self.policy.compute_policy_blake3_hex();
        let ledger_hex = self.compute_ledger_blake3_hex();
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(MOD_SANDBOX_AUDIT_SNAPSHOT_DIGEST_DOMAIN);
        encode_u32(&mut scratch, self.schema_version);
        encode_u64(&mut scratch, self.snapshot_seq);
        encode_str(&mut scratch, &policy_hex);
        encode_str(&mut scratch, &ledger_hex);

        encode_len(&mut scratch, self.tags.len());
        for tag in &self.tags {
            encode_str(&mut scratch, tag);
        }

        encode_len(&mut scratch, self.metadata.len());
        for (k, v) in &self.metadata {
            encode_str(&mut scratch, k);
            encode_str(&mut scratch, v);
        }
        blake3_hex(&scratch)
    }

    /// 完整校验快照的 schema 版本、字段合法性、规范排序与策略/账本/封装摘要。
    pub fn validate(&self) -> Result<(), String> {
        self.validate_fields()?;
        validate_digest_hex("policy_blake3_hex", &self.policy_blake3_hex)?;
        validate_digest_hex("ledger_blake3_hex", &self.ledger_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_policy = self.policy.compute_policy_blake3_hex();
        if self.policy_blake3_hex != expected_policy {
            return Err(format!(
                "integrity mismatch in snapshot seq {} policy_blake3_hex: expected {expected_policy}, actual {}",
                self.snapshot_seq, self.policy_blake3_hex
            ));
        }

        let expected_ledger = self.compute_ledger_blake3_hex();
        if self.ledger_blake3_hex != expected_ledger {
            return Err(format!(
                "integrity mismatch in snapshot seq {} ledger_blake3_hex: expected {expected_ledger}, actual {}",
                self.snapshot_seq, self.ledger_blake3_hex
            ));
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "integrity mismatch in snapshot seq {} content_blake3_hex: expected {expected_content}, actual {}",
                self.snapshot_seq, self.content_blake3_hex
            ));
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != MOD_SANDBOX_AUDIT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported mod_sandbox_audit_snapshot schema_version {} (expected {MOD_SANDBOX_AUDIT_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(format!(
                "invalid snapshot sequence {} (must be >= 1)",
                self.snapshot_seq
            ));
        }
        self.policy.validate()?;

        if self.entries.len() > MOD_SANDBOX_AUDIT_MAX_ENTRIES {
            return Err(format!(
                "entries length {} exceeds limit {MOD_SANDBOX_AUDIT_MAX_ENTRIES}",
                self.entries.len()
            ));
        }

        for (idx, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if idx > 0 {
                let prev = &self.entries[idx - 1];
                match prev.mod_id.cmp(&entry.mod_id) {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => {
                        return Err(format!(
                            "duplicate mod sandbox audit entry for `{}`",
                            entry.mod_id
                        ));
                    }
                    std::cmp::Ordering::Greater => {
                        return Err(format!(
                            "audit entries are not in canonical ascending order: `{}` precedes `{}`",
                            prev.mod_id, entry.mod_id
                        ));
                    }
                }
            }
        }

        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }

    /// 返回当前快照中所有被阻断的 Mod ID 集合。
    #[must_use]
    pub fn blocked_mods(&self) -> BTreeSet<String> {
        self.entries
            .iter()
            .filter(|e| e.verdict == ModSandboxAuditVerdictKind::Block)
            .map(|e| e.mod_id.clone())
            .collect()
    }

    /// 返回当前快照中所有触发告警的 Mod ID 集合。
    #[must_use]
    pub fn warned_mods(&self) -> BTreeSet<String> {
        self.entries
            .iter()
            .filter(|e| e.verdict == ModSandboxAuditVerdictKind::Warn)
            .map(|e| e.mod_id.clone())
            .collect()
    }

    /// 计算当前快照的聚合纯整数配额占用汇总。
    #[must_use]
    pub fn aggregate_metrics(&self) -> ModSandboxAuditAggregateQuotaMetrics {
        compute_aggregate_metrics(&self.entries)
    }

    /// 构造快照摘要。
    #[must_use]
    pub fn summary(&self) -> ModSandboxAuditStoreSnapshotSummary {
        let agg = self.aggregate_metrics();
        ModSandboxAuditStoreSnapshotSummary {
            snapshot_seq: self.snapshot_seq,
            policy_preset: self.policy.preset,
            require_content_digest: self.policy.require_content_digest,
            total_mod_count: agg.total_mod_count,
            passed_mod_count: agg.passed_mod_count,
            warned_mod_count: agg.warned_mod_count,
            blocked_mod_count: agg.blocked_mod_count,
            total_file_count: agg.total_file_count,
            total_bytes: agg.total_bytes,
            peak_file_count_bps: agg.peak_file_count_bps,
            peak_total_bytes_bps: agg.peak_total_bytes_bps,
            peak_override_ratio_bps: agg.peak_override_ratio_bps,
            policy_blake3_hex: self.policy_blake3_hex.clone(),
            ledger_blake3_hex: self.ledger_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 策略规则集合变更明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStringSetDiff {
    /// 新增项集合。
    pub added: BTreeSet<String>,
    /// 移除项集合。
    pub removed: BTreeSet<String>,
}

impl ModSandboxAuditStringSetDiff {
    fn compute(before: &BTreeSet<String>, after: &BTreeSet<String>) -> Self {
        Self {
            added: after.difference(before).cloned().collect(),
            removed: before.difference(after).cloned().collect(),
        }
    }

    /// 判断集合是否无变化。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

/// 两版快照之间沙箱配额策略的纯整数结构化差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditPolicyDiff {
    /// 基准预设档位。
    pub preset_before: ModSandboxAuditPolicyPreset,
    /// 目标预设档位。
    pub preset_after: ModSandboxAuditPolicyPreset,
    /// 最大文件数净变化。
    pub max_file_count_delta: i64,
    /// 最大总字节数净变化。
    pub max_total_bytes_delta: i64,
    /// 最大单文件字节数净变化。
    pub max_single_file_bytes_delta: i64,
    /// 最大路径深度净变化。
    pub max_path_depth_delta: i32,
    /// 最大基线覆写比例净变化（纯整数 bps）。
    pub max_override_ratio_bps_delta: i32,
    /// 告警阈值净变化（纯整数 bps）。
    pub warning_threshold_bps_delta: i32,
    /// 强制内容摘要开关变更前值。
    pub require_content_digest_before: bool,
    /// 强制内容摘要开关变更后值。
    pub require_content_digest_after: bool,
    /// 允许扩展名白名单差异。
    pub allowed_extensions: ModSandboxAuditStringSetDiff,
    /// 禁止扩展名黑名单差异。
    pub denied_extensions: ModSandboxAuditStringSetDiff,
    /// 允许路径前缀白名单差异。
    pub allowed_mount_prefixes: ModSandboxAuditStringSetDiff,
    /// 禁止路径前缀黑名单差异。
    pub denied_mount_prefixes: ModSandboxAuditStringSetDiff,
    /// 允许挂载域白名单差异。
    pub allowed_mount_domains: ModSandboxAuditStringSetDiff,
    /// 禁止挂载域黑名单差异。
    pub denied_mount_domains: ModSandboxAuditStringSetDiff,
}

impl ModSandboxAuditPolicyDiff {
    fn compute(before: &ModSandboxAuditPolicyRecord, after: &ModSandboxAuditPolicyRecord) -> Self {
        Self {
            preset_before: before.preset,
            preset_after: after.preset,
            max_file_count_delta: saturating_u64_diff(after.max_file_count, before.max_file_count),
            max_total_bytes_delta: saturating_u64_diff(
                after.max_total_bytes,
                before.max_total_bytes,
            ),
            max_single_file_bytes_delta: saturating_u64_diff(
                after.max_single_file_bytes,
                before.max_single_file_bytes,
            ),
            max_path_depth_delta: saturating_u32_diff(after.max_path_depth, before.max_path_depth),
            max_override_ratio_bps_delta: saturating_u32_diff(
                after.max_override_ratio_bps,
                before.max_override_ratio_bps,
            ),
            warning_threshold_bps_delta: saturating_u32_diff(
                after.warning_threshold_bps,
                before.warning_threshold_bps,
            ),
            require_content_digest_before: before.require_content_digest,
            require_content_digest_after: after.require_content_digest,
            allowed_extensions: ModSandboxAuditStringSetDiff::compute(
                &before.allowed_extensions,
                &after.allowed_extensions,
            ),
            denied_extensions: ModSandboxAuditStringSetDiff::compute(
                &before.denied_extensions,
                &after.denied_extensions,
            ),
            allowed_mount_prefixes: ModSandboxAuditStringSetDiff::compute(
                &before.allowed_mount_prefixes,
                &after.allowed_mount_prefixes,
            ),
            denied_mount_prefixes: ModSandboxAuditStringSetDiff::compute(
                &before.denied_mount_prefixes,
                &after.denied_mount_prefixes,
            ),
            allowed_mount_domains: ModSandboxAuditStringSetDiff::compute(
                &before.allowed_mount_domains,
                &after.allowed_mount_domains,
            ),
            denied_mount_domains: ModSandboxAuditStringSetDiff::compute(
                &before.denied_mount_domains,
                &after.denied_mount_domains,
            ),
        }
    }

    /// 判断策略是否存在任何变化。
    #[must_use]
    pub fn has_changes(&self) -> bool {
        self.preset_before != self.preset_after
            || self.max_file_count_delta != 0
            || self.max_total_bytes_delta != 0
            || self.max_single_file_bytes_delta != 0
            || self.max_path_depth_delta != 0
            || self.max_override_ratio_bps_delta != 0
            || self.warning_threshold_bps_delta != 0
            || self.require_content_digest_before != self.require_content_digest_after
            || !self.allowed_extensions.is_empty()
            || !self.denied_extensions.is_empty()
            || !self.allowed_mount_prefixes.is_empty()
            || !self.denied_mount_prefixes.is_empty()
            || !self.allowed_mount_domains.is_empty()
            || !self.denied_mount_domains.is_empty()
    }
}

/// 单个 Mod 在两版快照间的纯整数配额占用变化量（零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModSandboxAuditUtilizationDelta {
    /// 文件数净变化。
    pub file_count_delta: i64,
    /// 文件数配额占比净变化（bps）。
    pub file_count_bps_delta: i32,
    /// 总字节数净变化。
    pub total_bytes_delta: i64,
    /// 总字节配额占比净变化（bps）。
    pub total_bytes_bps_delta: i32,
    /// 最大单文件字节数净变化。
    pub largest_file_bytes_delta: i64,
    /// 最大单文件占比净变化（bps）。
    pub largest_file_bps_delta: i32,
    /// 最大路径深度净变化。
    pub max_observed_path_depth_delta: i32,
    /// 覆写基线条目数净变化。
    pub override_entry_count_delta: i64,
    /// 覆写基线比例净变化（bps）。
    pub override_ratio_bps_delta: i32,
}

impl ModSandboxAuditUtilizationDelta {
    fn compute(
        before: Option<&ModSandboxAuditQuotaMetrics>,
        after: Option<&ModSandboxAuditQuotaMetrics>,
    ) -> Self {
        let zero = ModSandboxAuditQuotaMetrics {
            file_count: 0,
            file_count_bps: 0,
            total_bytes: 0,
            total_bytes_bps: 0,
            largest_file_bytes: 0,
            largest_file_bps: 0,
            max_observed_path_depth: 0,
            override_entry_count: 0,
            override_ratio_bps: 0,
        };
        let b = before.unwrap_or(&zero);
        let a = after.unwrap_or(&zero);
        Self {
            file_count_delta: saturating_u64_diff(a.file_count, b.file_count),
            file_count_bps_delta: saturating_u32_diff(a.file_count_bps, b.file_count_bps),
            total_bytes_delta: saturating_u64_diff(a.total_bytes, b.total_bytes),
            total_bytes_bps_delta: saturating_u32_diff(a.total_bytes_bps, b.total_bytes_bps),
            largest_file_bytes_delta: saturating_u64_diff(
                a.largest_file_bytes,
                b.largest_file_bytes,
            ),
            largest_file_bps_delta: saturating_u32_diff(a.largest_file_bps, b.largest_file_bps),
            max_observed_path_depth_delta: saturating_u32_diff(
                a.max_observed_path_depth,
                b.max_observed_path_depth,
            ),
            override_entry_count_delta: saturating_u64_diff(
                a.override_entry_count,
                b.override_entry_count,
            ),
            override_ratio_bps_delta: saturating_u32_diff(
                a.override_ratio_bps,
                b.override_ratio_bps,
            ),
        }
    }
}

/// 单条 Mod 审计账本差异类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAuditEntryDiffKind {
    /// 新增 Mod 审计条目。
    Added,
    /// 移除 Mod 审计条目。
    Removed,
    /// 修改 Mod 审计条目。
    Modified,
}

impl ModSandboxAuditEntryDiffKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// 单个 Mod 在两版快照间的审计账本差异记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditEntryDiffRecord {
    /// Mod 标识符。
    pub mod_id: String,
    /// 差异类型。
    pub kind: ModSandboxAuditEntryDiffKind,
    /// 变更前账本条目。
    pub before: Option<ModSandboxAuditLedgerEntryRecord>,
    /// 变更后账本条目。
    pub after: Option<ModSandboxAuditLedgerEntryRecord>,
    /// 纯整数配额占用变化量。
    pub utilization_delta: ModSandboxAuditUtilizationDelta,
}

/// 两版 Mod 沙箱配额策略与审计账本快照的结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditDiffRecord {
    /// 基准快照逻辑序号。
    pub from_seq: u64,
    /// 目标快照逻辑序号。
    pub to_seq: u64,
    /// 基准快照策略摘要。
    pub from_policy_blake3_hex: String,
    /// 目标快照策略摘要。
    pub to_policy_blake3_hex: String,
    /// 基准快照账本内容摘要。
    pub from_ledger_blake3_hex: String,
    /// 目标快照账本内容摘要。
    pub to_ledger_blake3_hex: String,
    /// 配额策略是否发生变化。
    pub policy_changed: bool,
    /// 策略字段级差异明细。
    pub policy_diff: ModSandboxAuditPolicyDiff,
    /// 新增进入 `Block` 状态的 Mod 集合。
    pub newly_blocked_mods: BTreeSet<String>,
    /// 从 `Block` 状态解除的 Mod 集合。
    pub unblocked_mods: BTreeSet<String>,
    /// 新增进入 `Warn` 状态的 Mod 集合。
    pub newly_warned_mods: BTreeSet<String>,
    /// 从 `Warn` 状态解除的 Mod 集合。
    pub resolved_warned_mods: BTreeSet<String>,
    /// 新增 Mod 审计条目数。
    pub added_count: usize,
    /// 移除 Mod 审计条目数。
    pub removed_count: usize,
    /// 修改 Mod 审计条目数。
    pub modified_count: usize,
    /// 保持不变的 Mod 审计条目数。
    pub unchanged_count: usize,
    /// 按 `mod_id` 严格升序排列的逐条差异列表。
    pub entry_diffs: Vec<ModSandboxAuditEntryDiffRecord>,
    /// 基准快照聚合配额统计。
    pub aggregate_before: ModSandboxAuditAggregateQuotaMetrics,
    /// 目标快照聚合配额统计。
    pub aggregate_after: ModSandboxAuditAggregateQuotaMetrics,
    /// 两版聚合配额净变化量。
    pub aggregate_delta: ModSandboxAuditAggregateQuotaDelta,
    /// 覆盖整个差异报告的域分离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl ModSandboxAuditDiffRecord {
    /// 判断两版策略与审计账本是否完全无变化。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.policy_changed && self.entry_diffs.is_empty()
    }
}

/// 计算两版快照的结构化差异报告与域分离 BLAKE3 摘要（与 Persist 层逐字节对齐）。
pub fn compute_mod_sandbox_audit_snapshot_diff(
    before: &ModSandboxAuditSnapshotRecord,
    after: &ModSandboxAuditSnapshotRecord,
) -> Result<ModSandboxAuditDiffRecord, String> {
    before.validate()?;
    after.validate()?;

    let policy_diff = ModSandboxAuditPolicyDiff::compute(&before.policy, &after.policy);
    let policy_changed = policy_diff.has_changes();

    let before_blocked = before.blocked_mods();
    let after_blocked = after.blocked_mods();
    let newly_blocked_mods: BTreeSet<String> =
        after_blocked.difference(&before_blocked).cloned().collect();
    let unblocked_mods: BTreeSet<String> =
        before_blocked.difference(&after_blocked).cloned().collect();

    let before_warned = before.warned_mods();
    let after_warned = after.warned_mods();
    let newly_warned_mods: BTreeSet<String> =
        after_warned.difference(&before_warned).cloned().collect();
    let resolved_warned_mods: BTreeSet<String> =
        before_warned.difference(&after_warned).cloned().collect();

    let mut before_map: BTreeMap<&str, &ModSandboxAuditLedgerEntryRecord> = BTreeMap::new();
    for entry in &before.entries {
        before_map.insert(entry.mod_id.as_str(), entry);
    }

    let mut after_map: BTreeMap<&str, &ModSandboxAuditLedgerEntryRecord> = BTreeMap::new();
    for entry in &after.entries {
        after_map.insert(entry.mod_id.as_str(), entry);
    }

    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    all_ids.extend(before_map.keys().copied());
    all_ids.extend(after_map.keys().copied());

    let mut entry_diffs = Vec::new();
    let mut added_count = 0usize;
    let mut removed_count = 0usize;
    let mut modified_count = 0usize;
    let mut unchanged_count = 0usize;

    for mod_id in all_ids {
        match (before_map.get(mod_id), after_map.get(mod_id)) {
            (None, Some(&after_entry)) => {
                added_count += 1;
                entry_diffs.push(ModSandboxAuditEntryDiffRecord {
                    mod_id: after_entry.mod_id.clone(),
                    kind: ModSandboxAuditEntryDiffKind::Added,
                    before: None,
                    after: Some(after_entry.clone()),
                    utilization_delta: ModSandboxAuditUtilizationDelta::compute(
                        None,
                        Some(&after_entry.utilization),
                    ),
                });
            }
            (Some(&before_entry), None) => {
                removed_count += 1;
                entry_diffs.push(ModSandboxAuditEntryDiffRecord {
                    mod_id: before_entry.mod_id.clone(),
                    kind: ModSandboxAuditEntryDiffKind::Removed,
                    before: Some(before_entry.clone()),
                    after: None,
                    utilization_delta: ModSandboxAuditUtilizationDelta::compute(
                        Some(&before_entry.utilization),
                        None,
                    ),
                });
            }
            (Some(&before_entry), Some(&after_entry)) => {
                if before_entry == after_entry {
                    unchanged_count += 1;
                } else {
                    modified_count += 1;
                    entry_diffs.push(ModSandboxAuditEntryDiffRecord {
                        mod_id: before_entry.mod_id.clone(),
                        kind: ModSandboxAuditEntryDiffKind::Modified,
                        before: Some(before_entry.clone()),
                        after: Some(after_entry.clone()),
                        utilization_delta: ModSandboxAuditUtilizationDelta::compute(
                            Some(&before_entry.utilization),
                            Some(&after_entry.utilization),
                        ),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let aggregate_before = before.aggregate_metrics();
    let aggregate_after = after.aggregate_metrics();
    let aggregate_delta = ModSandboxAuditAggregateQuotaDelta {
        total_mod_count_delta: saturating_usize_diff(
            aggregate_after.total_mod_count,
            aggregate_before.total_mod_count,
        ),
        passed_mod_count_delta: saturating_usize_diff(
            aggregate_after.passed_mod_count,
            aggregate_before.passed_mod_count,
        ),
        warned_mod_count_delta: saturating_usize_diff(
            aggregate_after.warned_mod_count,
            aggregate_before.warned_mod_count,
        ),
        blocked_mod_count_delta: saturating_usize_diff(
            aggregate_after.blocked_mod_count,
            aggregate_before.blocked_mod_count,
        ),
        total_file_count_delta: saturating_u64_diff(
            aggregate_after.total_file_count,
            aggregate_before.total_file_count,
        ),
        total_bytes_delta: saturating_u64_diff(
            aggregate_after.total_bytes,
            aggregate_before.total_bytes,
        ),
        peak_file_count_bps_delta: saturating_u32_diff(
            aggregate_after.peak_file_count_bps,
            aggregate_before.peak_file_count_bps,
        ),
        peak_total_bytes_bps_delta: saturating_u32_diff(
            aggregate_after.peak_total_bytes_bps,
            aggregate_before.peak_total_bytes_bps,
        ),
        peak_override_ratio_bps_delta: saturating_u32_diff(
            aggregate_after.peak_override_ratio_bps,
            aggregate_before.peak_override_ratio_bps,
        ),
    };

    let mut diff = ModSandboxAuditDiffRecord {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_policy_blake3_hex: before.policy_blake3_hex.clone(),
        to_policy_blake3_hex: after.policy_blake3_hex.clone(),
        from_ledger_blake3_hex: before.ledger_blake3_hex.clone(),
        to_ledger_blake3_hex: after.ledger_blake3_hex.clone(),
        policy_changed,
        policy_diff,
        newly_blocked_mods,
        unblocked_mods,
        newly_warned_mods,
        resolved_warned_mods,
        added_count,
        removed_count,
        modified_count,
        unchanged_count,
        entry_diffs,
        aggregate_before,
        aggregate_after,
        aggregate_delta,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

// ============================================================================
// CLI Output Formats, Options & Report Structs
// ============================================================================

/// 输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSandboxAuditStoreOutputFormat {
    /// 人类可读文本格式。
    Text,
    /// 结构化 JSON 格式。
    Json,
    /// 结构化 RON 格式。
    Ron,
}

impl ModSandboxAuditStoreOutputFormat {
    /// 解析输出格式名称。
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "unsupported output format `{other}` (expected text|json|ron)"
            )),
        }
    }

    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }
}

/// 导出快照格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSandboxAuditStoreExportFormat {
    /// 规范 LF 结尾 RON。
    Ron,
    /// 规范 LF 结尾 JSON。
    Json,
}

impl ModSandboxAuditStoreExportFormat {
    /// 解析导出格式名称。
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "ron" => Ok(Self::Ron),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "unsupported export format `{other}` (expected ron|json)"
            )),
        }
    }

    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ron => "ron",
            Self::Json => "json",
        }
    }
}

/// 单个存储文件完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSandboxAuditStoreIntegrityStatus {
    /// 校验通过。
    Valid,
    /// 文件缺失。
    Missing,
    /// 文件损坏或解码失败。
    Corrupted,
    /// BLAKE3 摘要不匹配。
    DigestMismatch,
    /// Schema 版本或字段约束非法。
    SchemaInvalid,
}

impl ModSandboxAuditStoreIntegrityStatus {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Missing => "missing",
            Self::Corrupted => "corrupted",
            Self::DigestMismatch => "digest_mismatch",
            Self::SchemaInvalid => "schema_invalid",
        }
    }
}

/// 单个文件检查明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreFileCheck {
    /// 文件角色（`active` / `history` / `file`）。
    pub role: String,
    /// 规范化展示路径。
    pub path: String,
    /// 逻辑快照序号。
    pub sequence: Option<u64>,
    /// 完整性状态。
    pub status: ModSandboxAuditStoreIntegrityStatus,
    /// 策略摘要。
    pub policy_blake3_hex: Option<String>,
    /// 账本摘要。
    pub ledger_blake3_hex: Option<String>,
    /// 整档封装摘要。
    pub content_blake3_hex: Option<String>,
    /// 诊断信息。
    pub message: String,
}

/// 快照摘要信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreSnapshotSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 生效策略预设档位。
    pub policy_preset: ModSandboxAuditPolicyPreset,
    /// 是否强制要求内容 BLAKE3 摘要。
    pub require_content_digest: bool,
    /// 审计 Mod 总数。
    pub total_mod_count: usize,
    /// 通过 Mod 数量。
    pub passed_mod_count: usize,
    /// 告警 Mod 数量。
    pub warned_mod_count: usize,
    /// 阻断 Mod 数量。
    pub blocked_mod_count: usize,
    /// 累计文件总数。
    pub total_file_count: u64,
    /// 累计总字节数。
    pub total_bytes: u64,
    /// 峰值文件数占比（bps）。
    pub peak_file_count_bps: u32,
    /// 峰值总字节占比（bps）。
    pub peak_total_bytes_bps: u32,
    /// 峰值覆写比例（bps）。
    pub peak_override_ratio_bps: u32,
    /// 策略 BLAKE3 摘要。
    pub policy_blake3_hex: String,
    /// 账本 BLAKE3 摘要。
    pub ledger_blake3_hex: String,
    /// 整档封装 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// `inspect` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreInspectOptions {
    /// 存储根目录路径。
    pub store_dir: PathBuf,
    /// 输出格式。
    pub format: ModSandboxAuditStoreOutputFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `inspect` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreInspectReport {
    /// 存储目录展示路径。
    pub store_dir: String,
    /// 激活快照完整性状态。
    pub active_status: ModSandboxAuditStoreIntegrityStatus,
    /// 激活快照摘要。
    pub active_summary: Option<ModSandboxAuditStoreSnapshotSummary>,
    /// 激活备份 `.bak` 是否存在。
    pub backup_exists: bool,
    /// 历史版本数量。
    pub history_count: usize,
    /// 历史版本逻辑序号列表（升序）。
    pub history_sequences: Vec<u64>,
    /// 有效历史版本摘要列表（升序）。
    pub history_summaries: Vec<ModSandboxAuditStoreSnapshotSummary>,
    /// 隔离区坏文件列表（字典序）。
    pub quarantine_files: Vec<String>,
    /// 残留临时文件列表（字典序）。
    pub temp_files: Vec<String>,
    /// 发现的异常问题列表。
    pub issues: Vec<String>,
}

/// `verify` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreVerifyOptions {
    /// 存储根目录路径。
    pub store_dir: PathBuf,
    /// 是否启用严格模式（检查隔离区、残留 `.tmp` 及历史目录未知文件）。
    pub strict: bool,
    /// 可选指定单个历史逻辑序号校验。
    pub target_seq: Option<u64>,
    /// 输出格式。
    pub format: ModSandboxAuditStoreOutputFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `verify` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreVerifyReport {
    /// 存储目录展示路径。
    pub store_dir: String,
    /// 是否全部校验通过。
    pub passed: bool,
    /// 是否启用严格模式。
    pub strict: bool,
    /// 逐文件校验明细。
    pub checked_files: Vec<ModSandboxAuditStoreFileCheck>,
    /// 发现的校验问题列表。
    pub issues: Vec<String>,
}

/// `diff` 来源定位。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAuditStoreDiffTarget {
    /// 对比存储历史环中的两个逻辑序号。
    HistorySequences {
        /// 存储根目录。
        store_dir: PathBuf,
        /// 基准逻辑序号。
        from_seq: u64,
        /// 目标逻辑序号。
        to_seq: u64,
    },
    /// 对比两个独立快照文件（自动识别 RON 或 JSON）。
    SnapshotFiles {
        /// 基准快照文件路径。
        from_file: PathBuf,
        /// 目标快照文件路径。
        to_file: PathBuf,
    },
}

/// `diff` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreDiffOptions {
    /// 对比目标。
    pub target: ModSandboxAuditStoreDiffTarget,
    /// 任意变化即触发违规。
    pub fail_on_change: bool,
    /// 策略变化即触发违规。
    pub fail_on_policy_change: bool,
    /// 新增阻断 Mod 即触发违规。
    pub fail_on_newly_blocked: bool,
    /// 新增告警 Mod 即触发违规。
    pub fail_on_newly_warned: bool,
    /// 输出格式。
    pub format: ModSandboxAuditStoreOutputFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `diff` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreDiffReport {
    /// 基准来源描述。
    pub from_source: String,
    /// 目标来源描述。
    pub to_source: String,
    /// 完整结构化差异。
    pub diff: ModSandboxAuditDiffRecord,
    /// 门禁违规列表。
    pub gate_violations: Vec<String>,
    /// 门禁是否全部通过。
    pub passed: bool,
}

/// `audit` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreAuditOptions {
    /// 存储根目录路径（与 `file_path` 二选一）。
    pub store_dir: Option<PathBuf>,
    /// 可选指定历史逻辑序号。
    pub target_seq: Option<u64>,
    /// 可选指定独立快照文件路径。
    pub file_path: Option<PathBuf>,
    /// 允许的最大阻断 Mod 数量（默认 `0` 即零容忍）。
    pub max_blocked_mods: usize,
    /// 允许的最大告警 Mod 数量（`None` 表示不限）。
    pub max_warned_mods: Option<usize>,
    /// 是否禁止隔离区存在残留坏文件（默认 `true`）。
    pub disallow_quarantine_files: bool,
    /// 要求生效的策略档位（`None` 表示不限）。
    pub require_preset: Option<ModSandboxAuditPolicyPreset>,
    /// 是否要求策略开启 `require_content_digest`。
    pub require_content_digest: bool,
    /// 峰值文件数占比上限（bps，`0..=10_000`）。
    pub max_peak_file_count_bps: Option<u32>,
    /// 峰值总字节占比上限（bps，`0..=10_000`）。
    pub max_peak_total_bytes_bps: Option<u32>,
    /// 峰值覆写比例上限（bps，`0..=10_000`）。
    pub max_peak_override_ratio_bps: Option<u32>,
    /// 输出格式。
    pub format: ModSandboxAuditStoreOutputFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `audit` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreAuditReport {
    /// 审计目标路径或存储目录。
    pub target: String,
    /// 被审计快照摘要。
    pub snapshot_summary: ModSandboxAuditStoreSnapshotSummary,
    /// 被阻断的 Mod 列表（字典序）。
    pub blocked_mods: Vec<String>,
    /// 触发告警的 Mod 列表（字典序）。
    pub warned_mods: Vec<String>,
    /// 隔离区残留坏文件列表（字典序）。
    pub quarantine_files: Vec<String>,
    /// 门禁违规列表。
    pub gate_violations: Vec<String>,
    /// 审计门禁是否全部通过。
    pub passed: bool,
}

/// `rollback` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreRollbackOptions {
    /// 存储根目录路径。
    pub store_dir: PathBuf,
    /// 目标历史逻辑序号。
    pub to_seq: u64,
    /// 是否仅演练不修改磁盘。
    pub dry_run: bool,
    /// 输出格式。
    pub format: ModSandboxAuditStoreOutputFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `rollback` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreRollbackReport {
    /// 存储目录展示路径。
    pub store_dir: String,
    /// 是否为演练模式。
    pub dry_run: bool,
    /// 回滚前的激活逻辑序号。
    pub previous_active_seq: Option<u64>,
    /// 回滚后生效的历史逻辑序号。
    pub restored_seq: u64,
    /// 生效快照的策略摘要。
    pub policy_blake3_hex: String,
    /// 生效快照的账本摘要。
    pub ledger_blake3_hex: String,
    /// 生效快照的整档封装摘要。
    pub content_blake3_hex: String,
    /// 是否实际写入磁盘。
    pub applied: bool,
}

/// 损坏/篡改文件的隔离记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreQuarantineRecord {
    /// 原损坏文件路径。
    pub original_path: String,
    /// 隔离后的目标文件路径。
    pub quarantined_path: String,
    /// 损坏文件原始字节的 BLAKE3 摘要。
    pub raw_blake3_hex: String,
    /// 触发隔离的错误码。
    pub error_code: &'static str,
    /// 触发隔离的诊断原因。
    pub reason: String,
}

/// 恢复来源枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSandboxAuditStoreRecoverySource {
    /// 主激活文件本身健康完整，无需恢复。
    PrimaryIntact,
    /// 磁盘无激活快照且无历史可恢复（空库）。
    Empty,
    /// 从 `.bak` 备份文件无损恢复。
    BackupFile,
    /// 隔离损坏主文件后降级恢复至最新有效历史版本。
    LatestValidHistory,
    /// 隔离损坏主文件后无有效备份或历史，安全降级为空状态。
    DegradedToEmpty,
}

impl ModSandboxAuditStoreRecoverySource {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrimaryIntact => "PrimaryIntact",
            Self::Empty => "Empty",
            Self::BackupFile => "BackupFile",
            Self::LatestValidHistory => "LatestValidHistory",
            Self::DegradedToEmpty => "DegradedToEmpty",
        }
    }
}

/// `recover` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreRecoverOptions {
    /// 存储根目录路径。
    pub store_dir: PathBuf,
    /// 隔离区坏文件保留上限。
    pub max_quarantine_files: usize,
    /// 是否仅演练不修改磁盘。
    pub dry_run: bool,
    /// 输出格式。
    pub format: ModSandboxAuditStoreOutputFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `recover` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreRecoverReport {
    /// 存储目录展示路径。
    pub store_dir: String,
    /// 是否为演练模式。
    pub dry_run: bool,
    /// 激活快照恢复来源。
    pub active_recovery_source: ModSandboxAuditStoreRecoverySource,
    /// 恢复后生效的逻辑序号。
    pub active_seq: Option<u64>,
    /// 本次是否执行或计划执行任何恢复动作。
    pub had_recovery_actions: bool,
    /// 清理的残留 `.tmp` 文件路径列表（升序）。
    pub removed_temp_files: Vec<String>,
    /// 清理的过期 `.bak` 文件路径列表（升序）。
    pub cleaned_backups: Vec<String>,
    /// 从 `.bak` 恢复的历史版本序号列表（升序）。
    pub restored_history_sequences: Vec<u64>,
    /// 已隔离至 `quarantine/` 的损坏文件记录。
    pub quarantined_files: Vec<ModSandboxAuditStoreQuarantineRecord>,
    /// 因超出上限被淘汰的旧隔离文件名列表（升序）。
    pub pruned_quarantine_files: Vec<String>,
}

/// `export` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditStoreExportOptions {
    /// 存储根目录路径（与 `file_path` 二选一）。
    pub store_dir: Option<PathBuf>,
    /// 可选指定历史逻辑序号。
    pub target_seq: Option<u64>,
    /// 可选指定独立快照文件路径。
    pub file_path: Option<PathBuf>,
    /// 导出格式（`ron` 或 `json`）。
    pub export_format: ModSandboxAuditStoreExportFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

// ============================================================================
// Digest, Validation & Numeric Helpers
// ============================================================================

fn blake3_hex(bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    hash_to_hex(&hasher.finalize())
}

fn string_set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn normalize_extension(raw: &str) -> String {
    raw.trim().trim_start_matches('.').to_ascii_lowercase()
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim().replace('\\', "/");
    let stripped = trimmed.trim_start_matches("./").trim_start_matches('/');
    stripped.to_ascii_lowercase()
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn validate_policy_rule_set<F>(
    field: &'static str,
    values: &BTreeSet<String>,
    normalize: F,
) -> Result<(), String>
where
    F: Fn(&str) -> String,
{
    if values.len() > MAX_POLICY_RULES_PER_SET {
        return Err(format!(
            "limit exceeded for `{field}`: actual {}, max allowed {MAX_POLICY_RULES_PER_SET}",
            values.len()
        ));
    }
    for value in values {
        if value.is_empty() || value.len() > MAX_POLICY_RULE_LEN {
            return Err(format!(
                "rule length in `{field}` must be in 1..={MAX_POLICY_RULE_LEN}"
            ));
        }
        if value.chars().any(char::is_control) {
            return Err(format!(
                "rule `{value}` in `{field}` must not contain control characters"
            ));
        }
        let normalized = normalize(value);
        if normalized != *value {
            return Err(format!(
                "rule `{value}` in `{field}` is not canonical (expected `{normalized}`)"
            ));
        }
    }
    Ok(())
}

fn compute_ratio_bps(used: u64, limit: u64) -> u32 {
    if used == 0 {
        return 0;
    }
    if limit == 0 {
        return u32::MAX;
    }
    let scaled = u128::from(used).saturating_mul(u128::from(MOD_SANDBOX_AUDIT_BPS_SCALE));
    let bps = scaled / u128::from(limit);
    u32::try_from(bps).unwrap_or(u32::MAX)
}

fn validate_mod_id(id: &str) -> Result<(), String> {
    let bytes = id.as_bytes();
    if bytes.len() < MOD_ID_MIN_LEN || bytes.len() > MOD_ID_MAX_LEN {
        return Err(format!(
            "invalid mod_id `{id}`: length must be within {MOD_ID_MIN_LEN}..={MOD_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "invalid mod_id `{id}`: must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid mod_id `{id}`: contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "invalid lowercase 64-hex BLAKE3 digest `{value}` in `{field}`"
        ));
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "limit exceeded for `tags`: actual {}, max allowed {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(format!("tag length must be in 1..={MAX_TAG_LEN}"));
        }
        if tag.chars().any(char::is_control) {
            return Err(String::from("tag must not contain control characters"));
        }
    }
    Ok(())
}

fn validate_metadata(metadata: &BTreeMap<String, String>) -> Result<(), String> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(format!(
            "limit exceeded for `metadata`: actual {}, max allowed {MAX_METADATA_COUNT}",
            metadata.len()
        ));
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(format!(
                "metadata key length must be in 1..={MAX_METADATA_KEY_LEN}"
            ));
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(format!(
                "metadata value length must be <= {MAX_METADATA_VALUE_LEN}"
            ));
        }
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(String::from(
                "metadata key/value must not contain control characters",
            ));
        }
    }
    Ok(())
}

fn compute_aggregate_metrics(
    entries: &[ModSandboxAuditLedgerEntryRecord],
) -> ModSandboxAuditAggregateQuotaMetrics {
    let mut passed_mod_count = 0usize;
    let mut warned_mod_count = 0usize;
    let mut blocked_mod_count = 0usize;
    let mut total_file_count = 0u64;
    let mut total_bytes = 0u64;
    let mut peak_file_count_bps = 0u32;
    let mut peak_total_bytes_bps = 0u32;
    let mut peak_override_ratio_bps = 0u32;

    for entry in entries {
        match entry.verdict {
            ModSandboxAuditVerdictKind::Pass => passed_mod_count += 1,
            ModSandboxAuditVerdictKind::Warn => warned_mod_count += 1,
            ModSandboxAuditVerdictKind::Block => blocked_mod_count += 1,
        }
        total_file_count = total_file_count.saturating_add(entry.utilization.file_count);
        total_bytes = total_bytes.saturating_add(entry.utilization.total_bytes);
        if entry.utilization.file_count_bps > peak_file_count_bps {
            peak_file_count_bps = entry.utilization.file_count_bps;
        }
        if entry.utilization.total_bytes_bps > peak_total_bytes_bps {
            peak_total_bytes_bps = entry.utilization.total_bytes_bps;
        }
        if entry.utilization.override_ratio_bps > peak_override_ratio_bps {
            peak_override_ratio_bps = entry.utilization.override_ratio_bps;
        }
    }

    ModSandboxAuditAggregateQuotaMetrics {
        total_mod_count: entries.len(),
        passed_mod_count,
        warned_mod_count,
        blocked_mod_count,
        total_file_count,
        total_bytes,
        peak_file_count_bps,
        peak_total_bytes_bps,
        peak_override_ratio_bps,
    }
}

fn saturating_usize_diff(after: usize, before: usize) -> i64 {
    let diff = (after as i128) - (before as i128);
    i64::try_from(diff).unwrap_or(if diff.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}

fn saturating_u64_diff(after: u64, before: u64) -> i64 {
    let diff = i128::from(after) - i128::from(before);
    i64::try_from(diff).unwrap_or(if diff.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}

fn saturating_u32_diff(after: u32, before: u32) -> i32 {
    let diff = i64::from(after) - i64::from(before);
    i32::try_from(diff).unwrap_or(if diff.is_negative() {
        i32::MIN
    } else {
        i32::MAX
    })
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, len as u64);
}

fn encode_str(out: &mut Vec<u8>, text: &str) {
    encode_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn encode_str_set(out: &mut Vec<u8>, set: &BTreeSet<String>) {
    encode_len(out, set.len());
    for item in set {
        encode_str(out, item);
    }
}

fn encode_policy_canonical_bytes(out: &mut Vec<u8>, policy: &ModSandboxAuditPolicyRecord) {
    out.clear();
    out.extend_from_slice(MOD_SANDBOX_AUDIT_POLICY_DIGEST_DOMAIN);
    encode_u32(out, MOD_SANDBOX_AUDIT_SCHEMA_VERSION);
    encode_str(out, policy.preset.as_str());
    encode_u64(out, policy.max_file_count);
    encode_u64(out, policy.max_total_bytes);
    encode_u64(out, policy.max_single_file_bytes);
    encode_u32(out, policy.max_path_depth);
    encode_u32(out, policy.max_override_ratio_bps);
    encode_u32(out, policy.warning_threshold_bps);
    out.push(u8::from(policy.require_content_digest));
    encode_str_set(out, &policy.allowed_extensions);
    encode_str_set(out, &policy.denied_extensions);
    encode_str_set(out, &policy.allowed_mount_prefixes);
    encode_str_set(out, &policy.denied_mount_prefixes);
    encode_str_set(out, &policy.allowed_mount_domains);
    encode_str_set(out, &policy.denied_mount_domains);
}

fn encode_quota_metrics(out: &mut Vec<u8>, metrics: &ModSandboxAuditQuotaMetrics) {
    encode_u64(out, metrics.file_count);
    encode_u32(out, metrics.file_count_bps);
    encode_u64(out, metrics.total_bytes);
    encode_u32(out, metrics.total_bytes_bps);
    encode_u64(out, metrics.largest_file_bytes);
    encode_u32(out, metrics.largest_file_bps);
    encode_u32(out, metrics.max_observed_path_depth);
    encode_u64(out, metrics.override_entry_count);
    encode_u32(out, metrics.override_ratio_bps);
}

fn encode_ledger_entry(out: &mut Vec<u8>, entry: &ModSandboxAuditLedgerEntryRecord) {
    encode_str(out, &entry.mod_id);
    out.push(entry.package_kind.digest_tag());
    out.push(entry.verdict.digest_tag());
    encode_quota_metrics(out, &entry.utilization);
    encode_u64(out, entry.warning_count);
    encode_u64(out, entry.block_count);
    encode_len(out, entry.violation_counts.len());
    for (kind, count) in &entry.violation_counts {
        encode_str(out, kind);
        encode_u64(out, *count);
    }
    encode_str(out, &entry.report_blake3_hex);
}

fn encode_string_set_diff(out: &mut Vec<u8>, diff: &ModSandboxAuditStringSetDiff) {
    encode_str_set(out, &diff.added);
    encode_str_set(out, &diff.removed);
}

fn encode_utilization_delta(out: &mut Vec<u8>, delta: &ModSandboxAuditUtilizationDelta) {
    encode_i64(out, delta.file_count_delta);
    encode_i32(out, delta.file_count_bps_delta);
    encode_i64(out, delta.total_bytes_delta);
    encode_i32(out, delta.total_bytes_bps_delta);
    encode_i64(out, delta.largest_file_bytes_delta);
    encode_i32(out, delta.largest_file_bps_delta);
    encode_i32(out, delta.max_observed_path_depth_delta);
    encode_i64(out, delta.override_entry_count_delta);
    encode_i32(out, delta.override_ratio_bps_delta);
}

fn encode_aggregate_metrics(out: &mut Vec<u8>, metrics: &ModSandboxAuditAggregateQuotaMetrics) {
    encode_len(out, metrics.total_mod_count);
    encode_len(out, metrics.passed_mod_count);
    encode_len(out, metrics.warned_mod_count);
    encode_len(out, metrics.blocked_mod_count);
    encode_u64(out, metrics.total_file_count);
    encode_u64(out, metrics.total_bytes);
    encode_u32(out, metrics.peak_file_count_bps);
    encode_u32(out, metrics.peak_total_bytes_bps);
    encode_u32(out, metrics.peak_override_ratio_bps);
}

fn compute_diff_blake3_hex(diff: &ModSandboxAuditDiffRecord) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(MOD_SANDBOX_AUDIT_DIFF_DIGEST_DOMAIN);
    encode_u64(&mut scratch, diff.from_seq);
    encode_u64(&mut scratch, diff.to_seq);
    encode_str(&mut scratch, &diff.from_policy_blake3_hex);
    encode_str(&mut scratch, &diff.to_policy_blake3_hex);
    encode_str(&mut scratch, &diff.from_ledger_blake3_hex);
    encode_str(&mut scratch, &diff.to_ledger_blake3_hex);
    scratch.push(u8::from(diff.policy_changed));

    encode_str(&mut scratch, diff.policy_diff.preset_before.as_str());
    encode_str(&mut scratch, diff.policy_diff.preset_after.as_str());
    encode_i64(&mut scratch, diff.policy_diff.max_file_count_delta);
    encode_i64(&mut scratch, diff.policy_diff.max_total_bytes_delta);
    encode_i64(&mut scratch, diff.policy_diff.max_single_file_bytes_delta);
    encode_i32(&mut scratch, diff.policy_diff.max_path_depth_delta);
    encode_i32(&mut scratch, diff.policy_diff.max_override_ratio_bps_delta);
    encode_i32(&mut scratch, diff.policy_diff.warning_threshold_bps_delta);
    scratch.push(u8::from(diff.policy_diff.require_content_digest_before));
    scratch.push(u8::from(diff.policy_diff.require_content_digest_after));
    encode_string_set_diff(&mut scratch, &diff.policy_diff.allowed_extensions);
    encode_string_set_diff(&mut scratch, &diff.policy_diff.denied_extensions);
    encode_string_set_diff(&mut scratch, &diff.policy_diff.allowed_mount_prefixes);
    encode_string_set_diff(&mut scratch, &diff.policy_diff.denied_mount_prefixes);
    encode_string_set_diff(&mut scratch, &diff.policy_diff.allowed_mount_domains);
    encode_string_set_diff(&mut scratch, &diff.policy_diff.denied_mount_domains);

    encode_str_set(&mut scratch, &diff.newly_blocked_mods);
    encode_str_set(&mut scratch, &diff.unblocked_mods);
    encode_str_set(&mut scratch, &diff.newly_warned_mods);
    encode_str_set(&mut scratch, &diff.resolved_warned_mods);
    encode_len(&mut scratch, diff.added_count);
    encode_len(&mut scratch, diff.removed_count);
    encode_len(&mut scratch, diff.modified_count);
    encode_len(&mut scratch, diff.unchanged_count);

    encode_len(&mut scratch, diff.entry_diffs.len());
    for item in &diff.entry_diffs {
        encode_str(&mut scratch, &item.mod_id);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(entry) => {
                scratch.push(1);
                encode_ledger_entry(&mut scratch, entry);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(entry) => {
                scratch.push(1);
                encode_ledger_entry(&mut scratch, entry);
            }
            None => scratch.push(0),
        }
        encode_utilization_delta(&mut scratch, &item.utilization_delta);
    }

    encode_aggregate_metrics(&mut scratch, &diff.aggregate_before);
    encode_aggregate_metrics(&mut scratch, &diff.aggregate_after);
    encode_i64(&mut scratch, diff.aggregate_delta.total_mod_count_delta);
    encode_i64(&mut scratch, diff.aggregate_delta.passed_mod_count_delta);
    encode_i64(&mut scratch, diff.aggregate_delta.warned_mod_count_delta);
    encode_i64(&mut scratch, diff.aggregate_delta.blocked_mod_count_delta);
    encode_i64(&mut scratch, diff.aggregate_delta.total_file_count_delta);
    encode_i64(&mut scratch, diff.aggregate_delta.total_bytes_delta);
    encode_i32(&mut scratch, diff.aggregate_delta.peak_file_count_bps_delta);
    encode_i32(
        &mut scratch,
        diff.aggregate_delta.peak_total_bytes_bps_delta,
    );
    encode_i32(
        &mut scratch,
        diff.aggregate_delta.peak_override_ratio_bps_delta,
    );

    blake3_hex(&scratch)
}

/// 返回指定逻辑序号的历史快照文件名。
#[must_use]
pub fn mod_sandbox_audit_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{MOD_SANDBOX_AUDIT_FILE_EXTENSION}")
}

/// 从历史快照文件名解析逻辑序号。
#[must_use]
pub fn parse_mod_sandbox_audit_history_sequence(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix("seq_")?;
    let digits = rest.strip_suffix(MOD_SANDBOX_AUDIT_FILE_EXTENSION)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().filter(|&v| v >= 1)
}

fn parse_history_backup_sequence(file_name: &str) -> Option<u64> {
    let bak_ext = format!("{MOD_SANDBOX_AUDIT_FILE_EXTENSION}{MOD_SANDBOX_AUDIT_BACKUP_SUFFIX}");
    let rest = file_name.strip_prefix("seq_")?;
    let digits = rest.strip_suffix(&bak_ext)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().filter(|&v| v >= 1)
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_SANDBOX_AUDIT_BACKUP_SUFFIX);
    PathBuf::from(os)
}

// ============================================================================
// Windows-Compatible Atomic LF Writer & Store Save Helper
// ============================================================================

/// 原子 LF 写入文本文件（同目录临时文件 + Windows 兼容 `read+write` `sync_all` + `rename`）。
pub fn write_mod_sandbox_audit_store_atomic_lf(path: &Path, content: &str) -> Result<(), String> {
    let normalized = if content.contains("\r\n") {
        content.replace("\r\n", "\n")
    } else {
        content.to_owned()
    };
    let final_content = if normalized.ends_with('\n') {
        normalized
    } else {
        format!("{normalized}\n")
    };
    write_atomic_bytes(path, final_content.as_bytes())
}

fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory `{}`: {err}", parent.display()))?;
    }
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_name = format!(
        ".{file_name}.{}.{seq}{MOD_SANDBOX_AUDIT_TEMP_SUFFIX}",
        std::process::id()
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };
    {
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|err| format!("failed to create temp file `{}`: {err}", tmp_path.display()))?;
        file.write_all(bytes)
            .map_err(|err| format!("failed to write temp file `{}`: {err}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|err| format!("failed to sync temp file `{}`: {err}", tmp_path.display()))?;
    }
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to atomically rename `{}` -> `{}`: {err}",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}

/// 将快照按 Persist 层目录契约写入存储目录（写 `history/seq_{seq:020}.sandbox_audit.ron` + 原子更新 `active`）。
pub fn save_mod_sandbox_audit_snapshot_to_store(
    store_dir: &Path,
    snap: &ModSandboxAuditSnapshotRecord,
) -> Result<(), String> {
    snap.validate()?;
    let encoded = serialize_mod_sandbox_audit_snapshot_to_canonical_ron(snap)?;
    let history_dir = store_dir.join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME);
    fs::create_dir_all(&history_dir)
        .map_err(|err| format!("failed to create `{}`: {err}", history_dir.display()))?;

    let history_path = history_dir.join(mod_sandbox_audit_history_file_name(snap.snapshot_seq));
    write_mod_sandbox_audit_store_atomic_lf(&history_path, &encoded)?;

    let active_path = store_dir.join(MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME);
    write_mod_sandbox_audit_store_atomic_lf(&active_path, &encoded)?;
    Ok(())
}

// ============================================================================
// Canonical RON & JSON Serialization (Exact Match to Persist)
// ============================================================================

/// 将 Mod 沙箱审计快照序列化为规范 LF 结尾 RON 字符串。
pub fn serialize_mod_sandbox_audit_snapshot_to_canonical_ron(
    snap: &ModSandboxAuditSnapshotRecord,
) -> Result<String, String> {
    snap.validate()?;
    let mut out = String::with_capacity(1024);
    write_snapshot_ron(&mut out, snap, 0);
    out.push('\n');
    Ok(out)
}

/// 将 Mod 沙箱审计快照序列化为规范 LF 结尾 JSON 字符串。
pub fn serialize_mod_sandbox_audit_snapshot_to_canonical_json(
    snap: &ModSandboxAuditSnapshotRecord,
) -> Result<String, String> {
    snap.validate()?;
    let mut out = String::with_capacity(1024);
    out.push_str("{\n");
    write_spaces(&mut out, 2);
    let _ = writeln!(out, "\"schema_version\": {},", snap.schema_version);
    write_spaces(&mut out, 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", snap.snapshot_seq);

    write_spaces(&mut out, 2);
    out.push_str("\"policy\": ");
    write_policy_json(&mut out, &snap.policy, 2);
    out.push_str(",\n");

    write_spaces(&mut out, 2);
    out.push_str("\"policy_blake3_hex\": ");
    out.push_str(&json_escape(&snap.policy_blake3_hex));
    out.push_str(",\n");

    write_spaces(&mut out, 2);
    out.push_str("\"entries\": ");
    write_entries_json(&mut out, &snap.entries, 2);
    out.push_str(",\n");

    write_spaces(&mut out, 2);
    out.push_str("\"tags\": ");
    write_string_set_json(&mut out, &snap.tags, 2);
    out.push_str(",\n");

    write_spaces(&mut out, 2);
    out.push_str("\"metadata\": ");
    write_string_map_json(&mut out, &snap.metadata, 2);
    out.push_str(",\n");

    write_spaces(&mut out, 2);
    out.push_str("\"ledger_blake3_hex\": ");
    out.push_str(&json_escape(&snap.ledger_blake3_hex));
    out.push_str(",\n");

    write_spaces(&mut out, 2);
    out.push_str("\"content_blake3_hex\": ");
    out.push_str(&json_escape(&snap.content_blake3_hex));
    out.push('\n');
    out.push_str("}\n");
    Ok(out)
}

fn push_ron_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("    ");
    }
}

fn write_spaces(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn ron_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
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
    out
}

fn write_string_set_ron(out: &mut String, set: &BTreeSet<String>, depth: usize) {
    if set.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for item in set {
        push_ron_indent(out, depth + 1);
        out.push_str(&ron_escape_str(item));
        out.push_str(",\n");
    }
    push_ron_indent(out, depth);
    out.push(']');
}

fn write_string_map_ron(out: &mut String, map: &BTreeMap<String, String>, depth: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (k, v) in map {
        push_ron_indent(out, depth + 1);
        out.push_str(&ron_escape_str(k));
        out.push_str(": ");
        out.push_str(&ron_escape_str(v));
        out.push_str(",\n");
    }
    push_ron_indent(out, depth);
    out.push('}');
}

fn write_u64_map_ron(out: &mut String, map: &BTreeMap<String, u64>, depth: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (k, v) in map {
        push_ron_indent(out, depth + 1);
        out.push_str(&ron_escape_str(k));
        let _ = writeln!(out, ": {v},");
    }
    push_ron_indent(out, depth);
    out.push('}');
}

fn write_policy_ron(out: &mut String, p: &ModSandboxAuditPolicyRecord, depth: usize) {
    out.push_str("(\n");
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "preset: {},", p.preset.as_str());
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "max_file_count: {},", p.max_file_count);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "max_total_bytes: {},", p.max_total_bytes);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "max_single_file_bytes: {},", p.max_single_file_bytes);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "max_path_depth: {},", p.max_path_depth);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "max_override_ratio_bps: {},", p.max_override_ratio_bps);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "warning_threshold_bps: {},", p.warning_threshold_bps);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "require_content_digest: {},", p.require_content_digest);
    push_ron_indent(out, depth + 1);
    out.push_str("allowed_extensions: ");
    write_string_set_ron(out, &p.allowed_extensions, depth + 1);
    out.push_str(",\n");
    push_ron_indent(out, depth + 1);
    out.push_str("denied_extensions: ");
    write_string_set_ron(out, &p.denied_extensions, depth + 1);
    out.push_str(",\n");
    push_ron_indent(out, depth + 1);
    out.push_str("allowed_mount_prefixes: ");
    write_string_set_ron(out, &p.allowed_mount_prefixes, depth + 1);
    out.push_str(",\n");
    push_ron_indent(out, depth + 1);
    out.push_str("denied_mount_prefixes: ");
    write_string_set_ron(out, &p.denied_mount_prefixes, depth + 1);
    out.push_str(",\n");
    push_ron_indent(out, depth + 1);
    out.push_str("allowed_mount_domains: ");
    write_string_set_ron(out, &p.allowed_mount_domains, depth + 1);
    out.push_str(",\n");
    push_ron_indent(out, depth + 1);
    out.push_str("denied_mount_domains: ");
    write_string_set_ron(out, &p.denied_mount_domains, depth + 1);
    out.push_str(",\n");
    push_ron_indent(out, depth);
    out.push(')');
}

fn write_utilization_ron(out: &mut String, u: &ModSandboxAuditQuotaMetrics, depth: usize) {
    out.push_str("(\n");
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "file_count: {},", u.file_count);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "file_count_bps: {},", u.file_count_bps);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "total_bytes: {},", u.total_bytes);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "total_bytes_bps: {},", u.total_bytes_bps);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "largest_file_bytes: {},", u.largest_file_bytes);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "largest_file_bps: {},", u.largest_file_bps);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "max_observed_path_depth: {},",
        u.max_observed_path_depth
    );
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "override_entry_count: {},", u.override_entry_count);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "override_ratio_bps: {},", u.override_ratio_bps);
    push_ron_indent(out, depth);
    out.push(')');
}

fn write_ledger_entry_ron(out: &mut String, e: &ModSandboxAuditLedgerEntryRecord, depth: usize) {
    out.push_str("(\n");
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "mod_id: {},", ron_escape_str(&e.mod_id));
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "package_kind: {},", e.package_kind.as_str());
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "verdict: {},", e.verdict.as_str());
    push_ron_indent(out, depth + 1);
    out.push_str("utilization: ");
    write_utilization_ron(out, &e.utilization, depth + 1);
    out.push_str(",\n");
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "warning_count: {},", e.warning_count);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "block_count: {},", e.block_count);
    push_ron_indent(out, depth + 1);
    out.push_str("violation_counts: ");
    write_u64_map_ron(out, &e.violation_counts, depth + 1);
    out.push_str(",\n");
    push_ron_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "report_blake3_hex: {},",
        ron_escape_str(&e.report_blake3_hex)
    );
    push_ron_indent(out, depth);
    out.push(')');
}

fn write_snapshot_ron(out: &mut String, s: &ModSandboxAuditSnapshotRecord, depth: usize) {
    out.push_str("(\n");
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "schema_version: {},", s.schema_version);
    push_ron_indent(out, depth + 1);
    let _ = writeln!(out, "snapshot_seq: {},", s.snapshot_seq);
    push_ron_indent(out, depth + 1);
    out.push_str("policy: ");
    write_policy_ron(out, &s.policy, depth + 1);
    out.push_str(",\n");
    push_ron_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "policy_blake3_hex: {},",
        ron_escape_str(&s.policy_blake3_hex)
    );
    push_ron_indent(out, depth + 1);
    out.push_str("entries: ");
    if s.entries.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for entry in &s.entries {
            push_ron_indent(out, depth + 2);
            write_ledger_entry_ron(out, entry, depth + 2);
            out.push_str(",\n");
        }
        push_ron_indent(out, depth + 1);
        out.push_str("],\n");
    }
    push_ron_indent(out, depth + 1);
    out.push_str("tags: ");
    write_string_set_ron(out, &s.tags, depth + 1);
    out.push_str(",\n");
    push_ron_indent(out, depth + 1);
    out.push_str("metadata: ");
    write_string_map_ron(out, &s.metadata, depth + 1);
    out.push_str(",\n");
    push_ron_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "ledger_blake3_hex: {},",
        ron_escape_str(&s.ledger_blake3_hex)
    );
    push_ron_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "content_blake3_hex: {},",
        ron_escape_str(&s.content_blake3_hex)
    );
    push_ron_indent(out, depth);
    out.push(')');
}

fn write_string_set_json(out: &mut String, values: &BTreeSet<String>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = values.len();
    for (idx, value) in values.iter().enumerate() {
        write_spaces(out, indent + 2);
        out.push_str(&json_escape(value));
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_spaces(out, indent);
    out.push(']');
}

fn write_string_map_json(out: &mut String, map: &BTreeMap<String, String>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = map.len();
    for (idx, (key, value)) in map.iter().enumerate() {
        write_spaces(out, indent + 2);
        out.push_str(&json_escape(key));
        out.push_str(": ");
        out.push_str(&json_escape(value));
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_spaces(out, indent);
    out.push('}');
}

fn write_u64_map_json(out: &mut String, map: &BTreeMap<String, u64>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = map.len();
    for (idx, (key, value)) in map.iter().enumerate() {
        write_spaces(out, indent + 2);
        out.push_str(&json_escape(key));
        let _ = write!(out, ": {value}");
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_spaces(out, indent);
    out.push('}');
}

fn write_policy_json(out: &mut String, policy: &ModSandboxAuditPolicyRecord, indent: usize) {
    out.push_str("{\n");
    write_spaces(out, indent + 2);
    let _ = writeln!(out, "\"preset\": {},", json_escape(policy.preset.as_str()));
    write_spaces(out, indent + 2);
    let _ = writeln!(out, "\"max_file_count\": {},", policy.max_file_count);
    write_spaces(out, indent + 2);
    let _ = writeln!(out, "\"max_total_bytes\": {},", policy.max_total_bytes);
    write_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"max_single_file_bytes\": {},",
        policy.max_single_file_bytes
    );
    write_spaces(out, indent + 2);
    let _ = writeln!(out, "\"max_path_depth\": {},", policy.max_path_depth);
    write_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"max_override_ratio_bps\": {},",
        policy.max_override_ratio_bps
    );
    write_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"warning_threshold_bps\": {},",
        policy.warning_threshold_bps
    );
    write_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"require_content_digest\": {},",
        policy.require_content_digest
    );

    write_spaces(out, indent + 2);
    out.push_str("\"allowed_extensions\": ");
    write_string_set_json(out, &policy.allowed_extensions, indent + 2);
    out.push_str(",\n");

    write_spaces(out, indent + 2);
    out.push_str("\"denied_extensions\": ");
    write_string_set_json(out, &policy.denied_extensions, indent + 2);
    out.push_str(",\n");

    write_spaces(out, indent + 2);
    out.push_str("\"allowed_mount_prefixes\": ");
    write_string_set_json(out, &policy.allowed_mount_prefixes, indent + 2);
    out.push_str(",\n");

    write_spaces(out, indent + 2);
    out.push_str("\"denied_mount_prefixes\": ");
    write_string_set_json(out, &policy.denied_mount_prefixes, indent + 2);
    out.push_str(",\n");

    write_spaces(out, indent + 2);
    out.push_str("\"allowed_mount_domains\": ");
    write_string_set_json(out, &policy.allowed_mount_domains, indent + 2);
    out.push_str(",\n");

    write_spaces(out, indent + 2);
    out.push_str("\"denied_mount_domains\": ");
    write_string_set_json(out, &policy.denied_mount_domains, indent + 2);
    out.push('\n');

    write_spaces(out, indent);
    out.push('}');
}

fn write_utilization_json(out: &mut String, util: &ModSandboxAuditQuotaMetrics, indent: usize) {
    out.push_str("{\n");
    write_spaces(out, indent + 2);
    let _ = writeln!(out, "\"file_count\": {},", util.file_count);
    write_spaces(out, indent + 2);
    let _ = writeln!(out, "\"file_count_bps\": {},", util.file_count_bps);
    write_spaces(out, indent + 2);
    let _ = writeln!(out, "\"total_bytes\": {},", util.total_bytes);
    write_spaces(out, indent + 2);
    let _ = writeln!(out, "\"total_bytes_bps\": {},", util.total_bytes_bps);
    write_spaces(out, indent + 2);
    let _ = writeln!(out, "\"largest_file_bytes\": {},", util.largest_file_bytes);
    write_spaces(out, indent + 2);
    let _ = writeln!(out, "\"largest_file_bps\": {},", util.largest_file_bps);
    write_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"max_observed_path_depth\": {},",
        util.max_observed_path_depth
    );
    write_spaces(out, indent + 2);
    let _ = writeln!(
        out,
        "\"override_entry_count\": {},",
        util.override_entry_count
    );
    write_spaces(out, indent + 2);
    let _ = writeln!(out, "\"override_ratio_bps\": {}", util.override_ratio_bps);
    write_spaces(out, indent);
    out.push('}');
}

fn write_entries_json(
    out: &mut String,
    entries: &[ModSandboxAuditLedgerEntryRecord],
    indent: usize,
) {
    if entries.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = entries.len();
    for (idx, entry) in entries.iter().enumerate() {
        write_spaces(out, indent + 2);
        out.push_str("{\n");

        write_spaces(out, indent + 4);
        let _ = writeln!(out, "\"mod_id\": {},", json_escape(&entry.mod_id));

        write_spaces(out, indent + 4);
        let _ = writeln!(
            out,
            "\"package_kind\": {},",
            json_escape(entry.package_kind.as_str())
        );

        write_spaces(out, indent + 4);
        let _ = writeln!(out, "\"verdict\": {},", json_escape(entry.verdict.as_str()));

        write_spaces(out, indent + 4);
        out.push_str("\"utilization\": ");
        write_utilization_json(out, &entry.utilization, indent + 4);
        out.push_str(",\n");

        write_spaces(out, indent + 4);
        let _ = writeln!(out, "\"warning_count\": {},", entry.warning_count);
        write_spaces(out, indent + 4);
        let _ = writeln!(out, "\"block_count\": {},", entry.block_count);

        write_spaces(out, indent + 4);
        out.push_str("\"violation_counts\": ");
        write_u64_map_json(out, &entry.violation_counts, indent + 4);
        out.push_str(",\n");

        write_spaces(out, indent + 4);
        let _ = writeln!(
            out,
            "\"report_blake3_hex\": {}",
            json_escape(&entry.report_blake3_hex)
        );

        write_spaces(out, indent + 2);
        out.push('}');
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_spaces(out, indent);
    out.push(']');
}

// ============================================================================
// Pure Offline Strict RON & JSON Parsers
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum RonValue {
    Bool(bool),
    U64(u64),
    Str(String),
    Ident(String),
    List(Vec<Self>),
    Map(Vec<(String, Self)>),
    Struct(BTreeMap<String, Self>),
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.bytes.len() && self.bytes[self.pos] == b'/' {
                if self.bytes[self.pos + 1] == b'/' {
                    self.pos += 2;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    continue;
                }
                if self.bytes[self.pos + 1] == b'*' {
                    self.pos += 2;
                    let mut depth = 1usize;
                    while self.pos < self.bytes.len() && depth > 0 {
                        if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'/'
                            && self.bytes[self.pos + 1] == b'*'
                        {
                            depth += 1;
                            self.pos += 2;
                        } else if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'*'
                            && self.bytes[self.pos + 1] == b'/'
                        {
                            depth -= 1;
                            self.pos += 2;
                        } else {
                            self.pos += 1;
                        }
                    }
                    if depth != 0 {
                        return Err(String::from("unterminated block comment in RON"));
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn enter_nesting(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_RON_NESTING_DEPTH {
            return Err(format!(
                "RON nesting depth {} exceeds limit {MAX_RON_NESTING_DEPTH}",
                self.depth
            ));
        }
        Ok(())
    }

    fn leave_nesting(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF in RON"));
        };
        match b {
            b'"' => self.parse_string().map(RonValue::Str),
            b'(' => self.parse_struct(),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'0'..=b'9' => self.parse_u64().map(RonValue::U64),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let ident = self.parse_ident()?;
                if ident.eq_ignore_ascii_case("nan")
                    || ident.eq_ignore_ascii_case("inf")
                    || ident.eq_ignore_ascii_case("infinity")
                {
                    return Err(format!("non-finite float literal `{ident}` is forbidden"));
                }
                match ident.as_str() {
                    "true" => Ok(RonValue::Bool(true)),
                    "false" => Ok(RonValue::Bool(false)),
                    _ => {
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b'(') {
                            self.parse_struct()
                        } else {
                            Ok(RonValue::Ident(ident))
                        }
                    }
                }
            }
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {} in RON",
                self.pos
            )),
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|e| format!("invalid UTF-8 identifier: {e}"))
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            return Err(format!(
                "floating-point literals are not supported at offset {}",
                self.pos
            ));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| format!("invalid UTF-8 integer: {e}"))?
            .replace('_', "");
        raw.parse::<u64>()
            .map_err(|e| format!("invalid u64 `{raw}`: {e}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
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
                if self.pos >= self.bytes.len() {
                    return Err(String::from("unterminated escape sequence in RON string"));
                }
                let esc = self.bytes[self.pos];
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
                            return Err(String::from("expected '{' in \\u{...} escape"));
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(String::from("unterminated \\u{...} escape"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                            .map_err(|e| format!("invalid utf-8 in unicode escape: {e}"))?;
                        self.pos += 1;
                        let cp = u32::from_str_radix(hex, 16)
                            .map_err(|e| format!("invalid hex in \\u{{{hex}}}: {e}"))?;
                        let ch = char::from_u32(cp)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{cp:x}"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!("unsupported escape \\x{other:02x} in RON string"));
                    }
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|e| format!("invalid UTF-8 in RON string: {e}"))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated string literal in RON"))
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.pos += 1;
        self.enter_nesting()?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.leave_nesting();
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.leave_nesting();
                    return Ok(RonValue::List(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.pos += 1;
        self.enter_nesting()?;
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.leave_nesting();
                return Ok(RonValue::Map(entries));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after map key at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.leave_nesting();
                    return Ok(RonValue::Map(entries));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        self.pos += 1;
        self.enter_nesting()?;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.leave_nesting();
                return Ok(RonValue::Struct(fields));
            }
            let name = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after struct field `{name}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if fields.insert(name.clone(), val).is_some() {
                return Err(format!("duplicate struct field `{name}` in RON"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    self.leave_nesting();
                    return Ok(RonValue::Struct(fields));
                }
                _ => return Err(format!("expected ',' or ')' at offset {}", self.pos)),
            }
        }
    }
}

fn parse_ron_root(input: &str) -> Result<RonValue, String> {
    if input.len() > MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "RON payload size {} exceeds limit {MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let mut parser = RonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "unexpected trailing characters at offset {} in RON",
            parser.pos
        ));
    }
    Ok(val)
}

fn expect_struct<'a>(
    val: &'a RonValue,
    ctx: &str,
) -> Result<&'a BTreeMap<String, RonValue>, String> {
    match val {
        RonValue::Struct(m) => Ok(m),
        _ => Err(format!("{ctx}: expected RON struct")),
    }
}

fn deny_unknown_ron_fields(
    map: &BTreeMap<String, RonValue>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx}: unknown field `{key}`"));
        }
    }
    Ok(())
}

fn req_ron<'a>(
    map: &'a BTreeMap<String, RonValue>,
    field: &str,
    ctx: &str,
) -> Result<&'a RonValue, String> {
    map.get(field)
        .ok_or_else(|| format!("{ctx}: missing required field `{field}`"))
}

fn ron_str(val: &RonValue, ctx: &str) -> Result<String, String> {
    match val {
        RonValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("{ctx}: expected string")),
    }
}

fn ron_bool(val: &RonValue, ctx: &str) -> Result<bool, String> {
    match val {
        RonValue::Bool(b) => Ok(*b),
        _ => Err(format!("{ctx}: expected bool")),
    }
}

fn ron_u64(val: &RonValue, ctx: &str) -> Result<u64, String> {
    match val {
        RonValue::U64(n) => Ok(*n),
        _ => Err(format!("{ctx}: expected u64")),
    }
}

fn ron_u32(val: &RonValue, ctx: &str) -> Result<u32, String> {
    let n = ron_u64(val, ctx)?;
    u32::try_from(n).map_err(|_| format!("{ctx}: value {n} exceeds u32::MAX"))
}

fn ron_ident<'a>(val: &'a RonValue, ctx: &str) -> Result<&'a str, String> {
    match val {
        RonValue::Ident(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected enum variant identifier")),
    }
}

fn ron_string_set(val: &RonValue, ctx: &str) -> Result<BTreeSet<String>, String> {
    let RonValue::List(items) = val else {
        return Err(format!("{ctx}: expected list of strings"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(ron_str(item, ctx)?);
    }
    Ok(set)
}

fn ron_string_map(val: &RonValue, ctx: &str) -> Result<BTreeMap<String, String>, String> {
    let RonValue::Map(entries) = val else {
        return Err(format!("{ctx}: expected map of strings"));
    };
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        if map.insert(k.clone(), ron_str(v, ctx)?).is_some() {
            return Err(format!("{ctx}: duplicate map key `{k}`"));
        }
    }
    Ok(map)
}

fn ron_u64_map(val: &RonValue, ctx: &str) -> Result<BTreeMap<String, u64>, String> {
    let RonValue::Map(entries) = val else {
        return Err(format!("{ctx}: expected map of u64"));
    };
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        if map.insert(k.clone(), ron_u64(v, ctx)?).is_some() {
            return Err(format!("{ctx}: duplicate map key `{k}`"));
        }
    }
    Ok(map)
}

fn decode_policy_ron(val: &RonValue, ctx: &str) -> Result<ModSandboxAuditPolicyRecord, String> {
    let m = expect_struct(val, ctx)?;
    deny_unknown_ron_fields(
        m,
        &[
            "preset",
            "max_file_count",
            "max_total_bytes",
            "max_single_file_bytes",
            "max_path_depth",
            "max_override_ratio_bps",
            "warning_threshold_bps",
            "require_content_digest",
            "allowed_extensions",
            "denied_extensions",
            "allowed_mount_prefixes",
            "denied_mount_prefixes",
            "allowed_mount_domains",
            "denied_mount_domains",
        ],
        ctx,
    )?;
    let preset_ident = ron_ident(req_ron(m, "preset", ctx)?, "policy.preset")?;
    let preset = ModSandboxAuditPolicyPreset::from_exact_str(preset_ident)
        .ok_or_else(|| format!("{ctx}: unknown ModSandboxPolicyPreset `{preset_ident}`"))?;
    Ok(ModSandboxAuditPolicyRecord {
        preset,
        max_file_count: ron_u64(req_ron(m, "max_file_count", ctx)?, "policy.max_file_count")?,
        max_total_bytes: ron_u64(
            req_ron(m, "max_total_bytes", ctx)?,
            "policy.max_total_bytes",
        )?,
        max_single_file_bytes: ron_u64(
            req_ron(m, "max_single_file_bytes", ctx)?,
            "policy.max_single_file_bytes",
        )?,
        max_path_depth: ron_u32(req_ron(m, "max_path_depth", ctx)?, "policy.max_path_depth")?,
        max_override_ratio_bps: ron_u32(
            req_ron(m, "max_override_ratio_bps", ctx)?,
            "policy.max_override_ratio_bps",
        )?,
        warning_threshold_bps: ron_u32(
            req_ron(m, "warning_threshold_bps", ctx)?,
            "policy.warning_threshold_bps",
        )?,
        require_content_digest: ron_bool(
            req_ron(m, "require_content_digest", ctx)?,
            "policy.require_content_digest",
        )?,
        allowed_extensions: ron_string_set(
            req_ron(m, "allowed_extensions", ctx)?,
            "policy.allowed_extensions",
        )?,
        denied_extensions: ron_string_set(
            req_ron(m, "denied_extensions", ctx)?,
            "policy.denied_extensions",
        )?,
        allowed_mount_prefixes: ron_string_set(
            req_ron(m, "allowed_mount_prefixes", ctx)?,
            "policy.allowed_mount_prefixes",
        )?,
        denied_mount_prefixes: ron_string_set(
            req_ron(m, "denied_mount_prefixes", ctx)?,
            "policy.denied_mount_prefixes",
        )?,
        allowed_mount_domains: ron_string_set(
            req_ron(m, "allowed_mount_domains", ctx)?,
            "policy.allowed_mount_domains",
        )?,
        denied_mount_domains: ron_string_set(
            req_ron(m, "denied_mount_domains", ctx)?,
            "policy.denied_mount_domains",
        )?,
    })
}

fn decode_utilization_ron(
    val: &RonValue,
    ctx: &str,
) -> Result<ModSandboxAuditQuotaMetrics, String> {
    let m = expect_struct(val, ctx)?;
    deny_unknown_ron_fields(
        m,
        &[
            "file_count",
            "file_count_bps",
            "total_bytes",
            "total_bytes_bps",
            "largest_file_bytes",
            "largest_file_bps",
            "max_observed_path_depth",
            "override_entry_count",
            "override_ratio_bps",
        ],
        ctx,
    )?;
    Ok(ModSandboxAuditQuotaMetrics {
        file_count: ron_u64(req_ron(m, "file_count", ctx)?, "utilization.file_count")?,
        file_count_bps: ron_u32(
            req_ron(m, "file_count_bps", ctx)?,
            "utilization.file_count_bps",
        )?,
        total_bytes: ron_u64(req_ron(m, "total_bytes", ctx)?, "utilization.total_bytes")?,
        total_bytes_bps: ron_u32(
            req_ron(m, "total_bytes_bps", ctx)?,
            "utilization.total_bytes_bps",
        )?,
        largest_file_bytes: ron_u64(
            req_ron(m, "largest_file_bytes", ctx)?,
            "utilization.largest_file_bytes",
        )?,
        largest_file_bps: ron_u32(
            req_ron(m, "largest_file_bps", ctx)?,
            "utilization.largest_file_bps",
        )?,
        max_observed_path_depth: ron_u32(
            req_ron(m, "max_observed_path_depth", ctx)?,
            "utilization.max_observed_path_depth",
        )?,
        override_entry_count: ron_u64(
            req_ron(m, "override_entry_count", ctx)?,
            "utilization.override_entry_count",
        )?,
        override_ratio_bps: ron_u32(
            req_ron(m, "override_ratio_bps", ctx)?,
            "utilization.override_ratio_bps",
        )?,
    })
}

fn decode_ledger_entry_ron(
    val: &RonValue,
    ctx: &str,
) -> Result<ModSandboxAuditLedgerEntryRecord, String> {
    let m = expect_struct(val, ctx)?;
    deny_unknown_ron_fields(
        m,
        &[
            "mod_id",
            "package_kind",
            "verdict",
            "utilization",
            "warning_count",
            "block_count",
            "violation_counts",
            "report_blake3_hex",
        ],
        ctx,
    )?;
    let pkg_ident = ron_ident(req_ron(m, "package_kind", ctx)?, "entry.package_kind")?;
    let package_kind = ModSandboxAuditPackageKind::from_exact_str(pkg_ident)
        .ok_or_else(|| format!("{ctx}: unknown ModSandboxPackageKind `{pkg_ident}`"))?;
    let verdict_ident = ron_ident(req_ron(m, "verdict", ctx)?, "entry.verdict")?;
    let verdict = ModSandboxAuditVerdictKind::from_exact_str(verdict_ident)
        .ok_or_else(|| format!("{ctx}: unknown ModSandboxVerdict `{verdict_ident}`"))?;
    Ok(ModSandboxAuditLedgerEntryRecord {
        mod_id: ron_str(req_ron(m, "mod_id", ctx)?, "entry.mod_id")?,
        package_kind,
        verdict,
        utilization: decode_utilization_ron(req_ron(m, "utilization", ctx)?, "entry.utilization")?,
        warning_count: ron_u64(req_ron(m, "warning_count", ctx)?, "entry.warning_count")?,
        block_count: ron_u64(req_ron(m, "block_count", ctx)?, "entry.block_count")?,
        violation_counts: ron_u64_map(
            req_ron(m, "violation_counts", ctx)?,
            "entry.violation_counts",
        )?,
        report_blake3_hex: ron_str(
            req_ron(m, "report_blake3_hex", ctx)?,
            "entry.report_blake3_hex",
        )?,
    })
}

/// 从规范 RON 文本解析快照（严格拒绝未知字段；调用方应随后调用 `.validate()`）。
pub fn parse_mod_sandbox_audit_snapshot_from_ron(
    input: &str,
) -> Result<ModSandboxAuditSnapshotRecord, String> {
    let root = parse_ron_root(input)?;
    let ctx = "ModSandboxAuditSnapshot";
    let m = expect_struct(&root, ctx)?;
    deny_unknown_ron_fields(
        m,
        &[
            "schema_version",
            "snapshot_seq",
            "policy",
            "policy_blake3_hex",
            "entries",
            "tags",
            "metadata",
            "ledger_blake3_hex",
            "content_blake3_hex",
        ],
        ctx,
    )?;

    let RonValue::List(entry_vals) = req_ron(m, "entries", ctx)? else {
        return Err(String::from("entries: expected list"));
    };
    let mut entries = Vec::with_capacity(entry_vals.len());
    for item in entry_vals {
        entries.push(decode_ledger_entry_ron(item, "entries[]")?);
    }

    Ok(ModSandboxAuditSnapshotRecord {
        schema_version: ron_u32(req_ron(m, "schema_version", ctx)?, "schema_version")?,
        snapshot_seq: ron_u64(req_ron(m, "snapshot_seq", ctx)?, "snapshot_seq")?,
        policy: decode_policy_ron(req_ron(m, "policy", ctx)?, "policy")?,
        policy_blake3_hex: ron_str(req_ron(m, "policy_blake3_hex", ctx)?, "policy_blake3_hex")?,
        entries,
        tags: ron_string_set(req_ron(m, "tags", ctx)?, "tags")?,
        metadata: ron_string_map(req_ron(m, "metadata", ctx)?, "metadata")?,
        ledger_blake3_hex: ron_str(req_ron(m, "ledger_blake3_hex", ctx)?, "ledger_blake3_hex")?,
        content_blake3_hex: ron_str(req_ron(m, "content_blake3_hex", ctx)?, "content_blake3_hex")?,
    })
}

fn json_req<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
    ctx: &str,
) -> Result<&'a ParsedJson, String> {
    obj.get(key)
        .ok_or_else(|| format!("{ctx}: missing JSON field `{key}`"))
}

fn deny_unknown_json_fields(
    obj: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx}: unknown JSON field `{key}`"));
        }
    }
    Ok(())
}

fn json_str(v: &ParsedJson, ctx: &str) -> Result<String, String> {
    v.as_str()
        .map(ToOwned::to_owned)
        .map_err(|err| format!("{ctx}: expected JSON string ({err})"))
}

fn json_bool(v: &ParsedJson, ctx: &str) -> Result<bool, String> {
    v.as_bool()
        .map_err(|err| format!("{ctx}: expected JSON bool ({err})"))
}

fn json_u64(v: &ParsedJson, ctx: &str) -> Result<u64, String> {
    v.as_u64()
        .map_err(|err| format!("{ctx}: expected JSON u64 ({err})"))
}

fn json_u32(v: &ParsedJson, ctx: &str) -> Result<u32, String> {
    let n = json_u64(v, ctx)?;
    u32::try_from(n).map_err(|_| format!("{ctx}: value {n} exceeds u32::MAX"))
}

fn json_string_set(v: &ParsedJson, ctx: &str) -> Result<BTreeSet<String>, String> {
    let arr = v
        .as_array()
        .map_err(|err| format!("{ctx}: expected JSON array ({err})"))?;
    let mut set = BTreeSet::new();
    for item in arr {
        set.insert(json_str(item, ctx)?);
    }
    Ok(set)
}

fn json_string_map(v: &ParsedJson, ctx: &str) -> Result<BTreeMap<String, String>, String> {
    let obj = v
        .as_object()
        .map_err(|err| format!("{ctx}: expected JSON object ({err})"))?;
    let mut map = BTreeMap::new();
    for (k, val) in obj {
        map.insert(k.clone(), json_str(val, ctx)?);
    }
    Ok(map)
}

fn json_u64_map(v: &ParsedJson, ctx: &str) -> Result<BTreeMap<String, u64>, String> {
    let obj = v
        .as_object()
        .map_err(|err| format!("{ctx}: expected JSON object ({err})"))?;
    let mut map = BTreeMap::new();
    for (k, val) in obj {
        map.insert(k.clone(), json_u64(val, ctx)?);
    }
    Ok(map)
}

/// 从规范 JSON 文本解析快照（严格拒绝未知字段；调用方应随后调用 `.validate()`）。
pub fn parse_mod_sandbox_audit_snapshot_from_json(
    input: &str,
) -> Result<ModSandboxAuditSnapshotRecord, String> {
    if input.len() > MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "JSON payload size {} exceeds limit {MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let parsed = ParsedJson::parse(input).map_err(|e| format!("invalid snapshot JSON: {e}"))?;
    let obj = parsed
        .as_object()
        .map_err(|e| format!("snapshot JSON root must be object ({e})"))?;
    let ctx = "ModSandboxAuditSnapshot";
    deny_unknown_json_fields(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "policy",
            "policy_blake3_hex",
            "entries",
            "tags",
            "metadata",
            "ledger_blake3_hex",
            "content_blake3_hex",
        ],
        ctx,
    )?;

    let p_obj = json_req(obj, "policy", ctx)?
        .as_object()
        .map_err(|e| format!("policy must be JSON object ({e})"))?;
    deny_unknown_json_fields(
        p_obj,
        &[
            "preset",
            "max_file_count",
            "max_total_bytes",
            "max_single_file_bytes",
            "max_path_depth",
            "max_override_ratio_bps",
            "warning_threshold_bps",
            "require_content_digest",
            "allowed_extensions",
            "denied_extensions",
            "allowed_mount_prefixes",
            "denied_mount_prefixes",
            "allowed_mount_domains",
            "denied_mount_domains",
        ],
        "policy",
    )?;
    let preset_str = json_str(json_req(p_obj, "preset", "policy")?, "policy.preset")?;
    let preset = ModSandboxAuditPolicyPreset::from_exact_str(&preset_str)
        .ok_or_else(|| format!("unknown ModSandboxPolicyPreset `{preset_str}`"))?;
    let policy = ModSandboxAuditPolicyRecord {
        preset,
        max_file_count: json_u64(
            json_req(p_obj, "max_file_count", "policy")?,
            "policy.max_file_count",
        )?,
        max_total_bytes: json_u64(
            json_req(p_obj, "max_total_bytes", "policy")?,
            "policy.max_total_bytes",
        )?,
        max_single_file_bytes: json_u64(
            json_req(p_obj, "max_single_file_bytes", "policy")?,
            "policy.max_single_file_bytes",
        )?,
        max_path_depth: json_u32(
            json_req(p_obj, "max_path_depth", "policy")?,
            "policy.max_path_depth",
        )?,
        max_override_ratio_bps: json_u32(
            json_req(p_obj, "max_override_ratio_bps", "policy")?,
            "policy.max_override_ratio_bps",
        )?,
        warning_threshold_bps: json_u32(
            json_req(p_obj, "warning_threshold_bps", "policy")?,
            "policy.warning_threshold_bps",
        )?,
        require_content_digest: json_bool(
            json_req(p_obj, "require_content_digest", "policy")?,
            "policy.require_content_digest",
        )?,
        allowed_extensions: json_string_set(
            json_req(p_obj, "allowed_extensions", "policy")?,
            "policy.allowed_extensions",
        )?,
        denied_extensions: json_string_set(
            json_req(p_obj, "denied_extensions", "policy")?,
            "policy.denied_extensions",
        )?,
        allowed_mount_prefixes: json_string_set(
            json_req(p_obj, "allowed_mount_prefixes", "policy")?,
            "policy.allowed_mount_prefixes",
        )?,
        denied_mount_prefixes: json_string_set(
            json_req(p_obj, "denied_mount_prefixes", "policy")?,
            "policy.denied_mount_prefixes",
        )?,
        allowed_mount_domains: json_string_set(
            json_req(p_obj, "allowed_mount_domains", "policy")?,
            "policy.allowed_mount_domains",
        )?,
        denied_mount_domains: json_string_set(
            json_req(p_obj, "denied_mount_domains", "policy")?,
            "policy.denied_mount_domains",
        )?,
    };

    let entries_arr = json_req(obj, "entries", ctx)?
        .as_array()
        .map_err(|e| format!("entries must be JSON array ({e})"))?;
    let mut entries = Vec::with_capacity(entries_arr.len());
    for item in entries_arr {
        let eo = item
            .as_object()
            .map_err(|e| format!("entry must be JSON object ({e})"))?;
        deny_unknown_json_fields(
            eo,
            &[
                "mod_id",
                "package_kind",
                "verdict",
                "utilization",
                "warning_count",
                "block_count",
                "violation_counts",
                "report_blake3_hex",
            ],
            "entries[]",
        )?;
        let pkg_str = json_str(json_req(eo, "package_kind", "entry")?, "entry.package_kind")?;
        let package_kind = ModSandboxAuditPackageKind::from_exact_str(&pkg_str)
            .ok_or_else(|| format!("unknown ModSandboxPackageKind `{pkg_str}`"))?;
        let verdict_str = json_str(json_req(eo, "verdict", "entry")?, "entry.verdict")?;
        let verdict = ModSandboxAuditVerdictKind::from_exact_str(&verdict_str)
            .ok_or_else(|| format!("unknown ModSandboxVerdict `{verdict_str}`"))?;

        let uo = json_req(eo, "utilization", "entry")?
            .as_object()
            .map_err(|e| format!("entry.utilization must be JSON object ({e})"))?;
        deny_unknown_json_fields(
            uo,
            &[
                "file_count",
                "file_count_bps",
                "total_bytes",
                "total_bytes_bps",
                "largest_file_bytes",
                "largest_file_bps",
                "max_observed_path_depth",
                "override_entry_count",
                "override_ratio_bps",
            ],
            "entry.utilization",
        )?;
        let utilization = ModSandboxAuditQuotaMetrics {
            file_count: json_u64(json_req(uo, "file_count", "utilization")?, "file_count")?,
            file_count_bps: json_u32(
                json_req(uo, "file_count_bps", "utilization")?,
                "file_count_bps",
            )?,
            total_bytes: json_u64(json_req(uo, "total_bytes", "utilization")?, "total_bytes")?,
            total_bytes_bps: json_u32(
                json_req(uo, "total_bytes_bps", "utilization")?,
                "total_bytes_bps",
            )?,
            largest_file_bytes: json_u64(
                json_req(uo, "largest_file_bytes", "utilization")?,
                "largest_file_bytes",
            )?,
            largest_file_bps: json_u32(
                json_req(uo, "largest_file_bps", "utilization")?,
                "largest_file_bps",
            )?,
            max_observed_path_depth: json_u32(
                json_req(uo, "max_observed_path_depth", "utilization")?,
                "max_observed_path_depth",
            )?,
            override_entry_count: json_u64(
                json_req(uo, "override_entry_count", "utilization")?,
                "override_entry_count",
            )?,
            override_ratio_bps: json_u32(
                json_req(uo, "override_ratio_bps", "utilization")?,
                "override_ratio_bps",
            )?,
        };

        entries.push(ModSandboxAuditLedgerEntryRecord {
            mod_id: json_str(json_req(eo, "mod_id", "entry")?, "entry.mod_id")?,
            package_kind,
            verdict,
            utilization,
            warning_count: json_u64(
                json_req(eo, "warning_count", "entry")?,
                "entry.warning_count",
            )?,
            block_count: json_u64(json_req(eo, "block_count", "entry")?, "entry.block_count")?,
            violation_counts: json_u64_map(
                json_req(eo, "violation_counts", "entry")?,
                "entry.violation_counts",
            )?,
            report_blake3_hex: json_str(
                json_req(eo, "report_blake3_hex", "entry")?,
                "entry.report_blake3_hex",
            )?,
        });
    }

    Ok(ModSandboxAuditSnapshotRecord {
        schema_version: json_u32(json_req(obj, "schema_version", ctx)?, "schema_version")?,
        snapshot_seq: json_u64(json_req(obj, "snapshot_seq", ctx)?, "snapshot_seq")?,
        policy,
        policy_blake3_hex: json_str(
            json_req(obj, "policy_blake3_hex", ctx)?,
            "policy_blake3_hex",
        )?,
        entries,
        tags: json_string_set(json_req(obj, "tags", ctx)?, "tags")?,
        metadata: json_string_map(json_req(obj, "metadata", ctx)?, "metadata")?,
        ledger_blake3_hex: json_str(
            json_req(obj, "ledger_blake3_hex", ctx)?,
            "ledger_blake3_hex",
        )?,
        content_blake3_hex: json_str(
            json_req(obj, "content_blake3_hex", ctx)?,
            "content_blake3_hex",
        )?,
    })
}

/// 自动识别 RON 或 JSON 格式并解析快照。
pub fn parse_mod_sandbox_audit_snapshot_auto(
    input: &str,
) -> Result<ModSandboxAuditSnapshotRecord, String> {
    let trimmed = input.trim_start();
    if trimmed.starts_with('{') {
        parse_mod_sandbox_audit_snapshot_from_json(trimmed)
    } else {
        parse_mod_sandbox_audit_snapshot_from_ron(input)
    }
}

// ============================================================================
// Store Scanning & Integrity Helpers
// ============================================================================

fn collect_sorted_dir_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries = BTreeMap::new();
    let rd = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory `{}`: {err}", dir.display()))?;
    for entry in rd {
        let entry = entry
            .map_err(|err| format!("failed to iterate directory `{}`: {err}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        entries.insert(name, entry.path());
    }
    Ok(entries.into_iter().collect())
}

fn load_and_verify_snapshot_file(
    path: &Path,
    role: &str,
    expected_seq: Option<u64>,
    allow_json: bool,
) -> (
    Option<ModSandboxAuditSnapshotRecord>,
    ModSandboxAuditStoreFileCheck,
) {
    let display_path = normalize_display_path(path);
    if !path.is_file() {
        return (
            None,
            ModSandboxAuditStoreFileCheck {
                role: role.to_owned(),
                path: display_path,
                sequence: expected_seq,
                status: ModSandboxAuditStoreIntegrityStatus::Missing,
                policy_blake3_hex: None,
                ledger_blake3_hex: None,
                content_blake3_hex: None,
                message: String::from("file does not exist"),
            },
        );
    }
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => {
            return (
                None,
                ModSandboxAuditStoreFileCheck {
                    role: role.to_owned(),
                    path: display_path,
                    sequence: expected_seq,
                    status: ModSandboxAuditStoreIntegrityStatus::Corrupted,
                    policy_blake3_hex: None,
                    ledger_blake3_hex: None,
                    content_blake3_hex: None,
                    message: format!("failed to read UTF-8 file: {err}"),
                },
            );
        }
    };
    let snap_res = if allow_json {
        parse_mod_sandbox_audit_snapshot_auto(&raw)
    } else {
        parse_mod_sandbox_audit_snapshot_from_ron(&raw)
    };
    let snap = match snap_res {
        Ok(s) => s,
        Err(err) => {
            return (
                None,
                ModSandboxAuditStoreFileCheck {
                    role: role.to_owned(),
                    path: display_path,
                    sequence: expected_seq,
                    status: ModSandboxAuditStoreIntegrityStatus::Corrupted,
                    policy_blake3_hex: None,
                    ledger_blake3_hex: None,
                    content_blake3_hex: None,
                    message: format!("snapshot decode failed: {err}"),
                },
            );
        }
    };
    if let Some(exp) = expected_seq
        && snap.snapshot_seq != exp
    {
        return (
            Some(snap.clone()),
            ModSandboxAuditStoreFileCheck {
                role: role.to_owned(),
                path: display_path,
                sequence: Some(snap.snapshot_seq),
                status: ModSandboxAuditStoreIntegrityStatus::SchemaInvalid,
                policy_blake3_hex: Some(snap.policy_blake3_hex),
                ledger_blake3_hex: Some(snap.ledger_blake3_hex),
                content_blake3_hex: Some(snap.content_blake3_hex),
                message: format!(
                    "filename sequence {exp} does not match snapshot_seq {}",
                    snap.snapshot_seq
                ),
            },
        );
    }
    if let Err(err) = snap.validate() {
        let status = if err.contains("integrity mismatch") || err.contains("blake3") {
            ModSandboxAuditStoreIntegrityStatus::DigestMismatch
        } else {
            ModSandboxAuditStoreIntegrityStatus::SchemaInvalid
        };
        return (
            Some(snap.clone()),
            ModSandboxAuditStoreFileCheck {
                role: role.to_owned(),
                path: display_path,
                sequence: Some(snap.snapshot_seq),
                status,
                policy_blake3_hex: Some(snap.policy_blake3_hex),
                ledger_blake3_hex: Some(snap.ledger_blake3_hex),
                content_blake3_hex: Some(snap.content_blake3_hex),
                message: err,
            },
        );
    }
    let check = ModSandboxAuditStoreFileCheck {
        role: role.to_owned(),
        path: display_path,
        sequence: Some(snap.snapshot_seq),
        status: ModSandboxAuditStoreIntegrityStatus::Valid,
        policy_blake3_hex: Some(snap.policy_blake3_hex.clone()),
        ledger_blake3_hex: Some(snap.ledger_blake3_hex.clone()),
        content_blake3_hex: Some(snap.content_blake3_hex.clone()),
        message: String::from("ok"),
    };
    (Some(snap), check)
}

fn collect_temp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    let mut temps = BTreeSet::new();
    for dir in [
        store_dir.to_path_buf(),
        store_dir.join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME),
        store_dir.join(MOD_SANDBOX_AUDIT_QUARANTINE_DIR_NAME),
    ] {
        for (name, path) in collect_sorted_dir_entries(&dir)? {
            if path.is_file() && name.ends_with(MOD_SANDBOX_AUDIT_TEMP_SUFFIX) {
                temps.insert(normalize_display_path(&path));
            }
        }
    }
    Ok(temps.into_iter().collect())
}

fn collect_quarantine_files(store_dir: &Path) -> Result<Vec<String>, String> {
    let q_dir = store_dir.join(MOD_SANDBOX_AUDIT_QUARANTINE_DIR_NAME);
    Ok(collect_sorted_dir_entries(&q_dir)?
        .into_iter()
        .filter(|(_, p)| p.is_file())
        .map(|(name, _)| name)
        .collect())
}

// ============================================================================
// Core Operations: inspect, verify, diff, audit, rollback, recover, export
// ============================================================================

/// 执行 `inspect`：检查当前激活快照、历史版本环摘要、隔离区坏文件清单与策略/账本摘要。
pub fn inspect_mod_sandbox_audit_store_cli(
    opts: &ModSandboxAuditStoreInspectOptions,
) -> Result<ModSandboxAuditStoreInspectReport, HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }

    let active_path = opts.store_dir.join(MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME);
    let (active_snap, active_check) =
        load_and_verify_snapshot_file(&active_path, "active", None, false);
    let backup_exists = backup_path_for(&active_path).is_file();

    let mut issues = Vec::new();
    if active_check.status != ModSandboxAuditStoreIntegrityStatus::Valid
        && active_check.status != ModSandboxAuditStoreIntegrityStatus::Missing
    {
        issues.push(format!(
            "active snapshot invalid ({}): {}",
            active_check.status.as_str(),
            active_check.message
        ));
    }

    let history_dir = opts.store_dir.join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME);
    let mut history_sequences = Vec::new();
    let mut history_summaries = Vec::new();
    for (name, path) in collect_sorted_dir_entries(&history_dir).map_err(|err| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "IO_ERROR",
            &err,
            opts.format,
        )
    })? {
        if let Some(seq) = parse_mod_sandbox_audit_history_sequence(&name) {
            history_sequences.push(seq);
            let (snap_opt, chk) = load_and_verify_snapshot_file(&path, "history", Some(seq), false);
            if chk.status == ModSandboxAuditStoreIntegrityStatus::Valid
                && let Some(snap) = snap_opt
            {
                history_summaries.push(snap.summary());
            } else {
                issues.push(format!(
                    "history seq {seq} invalid ({}): {}",
                    chk.status.as_str(),
                    chk.message
                ));
            }
        }
    }

    let quarantine_files = collect_quarantine_files(&opts.store_dir).map_err(|err| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "IO_ERROR",
            &err,
            opts.format,
        )
    })?;
    let temp_files = collect_temp_files(&opts.store_dir).map_err(|err| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "IO_ERROR",
            &err,
            opts.format,
        )
    })?;

    Ok(ModSandboxAuditStoreInspectReport {
        store_dir: normalize_display_path(&opts.store_dir),
        active_status: active_check.status,
        active_summary: active_snap
            .filter(|_| active_check.status == ModSandboxAuditStoreIntegrityStatus::Valid)
            .map(|s| s.summary()),
        backup_exists,
        history_count: history_sequences.len(),
        history_sequences,
        history_summaries,
        quarantine_files,
        temp_files,
        issues,
    })
}

/// 执行 `verify`：严格校验激活快照与历史版本环（schema、单调序号、域分离 BLAKE3 摘要）。
pub fn verify_mod_sandbox_audit_store_cli(
    opts: &ModSandboxAuditStoreVerifyOptions,
) -> Result<ModSandboxAuditStoreVerifyReport, HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }

    let mut checked_files = Vec::new();
    let mut issues = Vec::new();
    let mut valid_history: BTreeMap<u64, ModSandboxAuditSnapshotRecord> = BTreeMap::new();

    if let Some(seq) = opts.target_seq {
        if seq == 0 {
            return Err(make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "INVALID_SEQUENCE",
                "target sequence must be >= 1",
                opts.format,
            ));
        }
        let path = opts
            .store_dir
            .join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME)
            .join(mod_sandbox_audit_history_file_name(seq));
        let (snap_opt, chk) = load_and_verify_snapshot_file(&path, "history", Some(seq), false);
        if chk.status != ModSandboxAuditStoreIntegrityStatus::Valid {
            issues.push(format!(
                "history seq {seq} failed ({}): {}",
                chk.status.as_str(),
                chk.message
            ));
        } else if let Some(snap) = snap_opt {
            valid_history.insert(seq, snap);
        }
        checked_files.push(chk);
    } else {
        let active_path = opts.store_dir.join(MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME);
        let (active_snap, active_chk) =
            load_and_verify_snapshot_file(&active_path, "active", None, false);
        if active_chk.status != ModSandboxAuditStoreIntegrityStatus::Valid {
            issues.push(format!(
                "active snapshot failed ({}): {}",
                active_chk.status.as_str(),
                active_chk.message
            ));
        }
        checked_files.push(active_chk);

        let history_dir = opts.store_dir.join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME);
        let mut prev_seq: Option<u64> = None;
        for (name, path) in collect_sorted_dir_entries(&history_dir).map_err(|err| {
            make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                opts.format,
            )
        })? {
            if let Some(seq) = parse_mod_sandbox_audit_history_sequence(&name) {
                if let Some(prev) = prev_seq
                    && seq <= prev
                {
                    issues.push(format!(
                        "history sequence not strictly increasing: {prev} -> {seq}"
                    ));
                }
                prev_seq = Some(seq);
                let (snap_opt, chk) =
                    load_and_verify_snapshot_file(&path, "history", Some(seq), false);
                if chk.status != ModSandboxAuditStoreIntegrityStatus::Valid {
                    issues.push(format!(
                        "history seq {seq} failed ({}): {}",
                        chk.status.as_str(),
                        chk.message
                    ));
                } else if let Some(snap) = snap_opt {
                    valid_history.insert(seq, snap);
                }
                checked_files.push(chk);
            } else if opts.strict {
                issues.push(format!("strict mode: unexpected file in history/: {name}"));
            }
        }

        if let Some(active) = &active_snap
            && let Some(hist) = valid_history.get(&active.snapshot_seq)
            && (hist.content_blake3_hex != active.content_blake3_hex
                || hist.ledger_blake3_hex != active.ledger_blake3_hex
                || hist.policy_blake3_hex != active.policy_blake3_hex)
        {
            issues.push(format!(
                "active snapshot seq {} digest mismatch against history ring (active={}, history={})",
                active.snapshot_seq, active.content_blake3_hex, hist.content_blake3_hex
            ));
        }

        if opts.strict {
            let temps = collect_temp_files(&opts.store_dir).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "IO_ERROR",
                    &err,
                    opts.format,
                )
            })?;
            for t in temps {
                issues.push(format!("strict mode: lingering temp file `{t}`"));
            }
            let q_files = collect_quarantine_files(&opts.store_dir).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "IO_ERROR",
                    &err,
                    opts.format,
                )
            })?;
            for q in q_files {
                issues.push(format!("strict mode: quarantined file present `{q}`"));
            }
            if backup_path_for(&active_path).is_file() {
                issues.push(String::from(
                    "strict mode: lingering active backup `.bak` file present",
                ));
            }
        }
    }

    Ok(ModSandboxAuditStoreVerifyReport {
        store_dir: normalize_display_path(&opts.store_dir),
        passed: issues.is_empty(),
        strict: opts.strict,
        checked_files,
        issues,
    })
}

/// 执行 `diff`：对比历史环中两版逻辑序号或两个独立快照文件的策略与账本差异。
pub fn diff_mod_sandbox_audit_store_cli(
    opts: &ModSandboxAuditStoreDiffOptions,
) -> Result<ModSandboxAuditStoreDiffReport, HubError> {
    let (from_snap, to_snap, from_source, to_source) = match &opts.target {
        ModSandboxAuditStoreDiffTarget::HistorySequences {
            store_dir,
            from_seq,
            to_seq,
        } => {
            if !store_dir.is_dir() {
                return Err(make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "STORE_DIR_NOT_FOUND",
                    &format!("store directory `{}` does not exist", store_dir.display()),
                    opts.format,
                ));
            }
            if *from_seq == 0 || *to_seq == 0 {
                return Err(make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "INVALID_SEQUENCE",
                    "from-seq and to-seq must be >= 1",
                    opts.format,
                ));
            }
            let from_path = store_dir
                .join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME)
                .join(mod_sandbox_audit_history_file_name(*from_seq));
            let to_path = store_dir
                .join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME)
                .join(mod_sandbox_audit_history_file_name(*to_seq));
            let from_s = load_required_verified_snapshot(
                &from_path,
                "from",
                Some(*from_seq),
                false,
                opts.format,
            )?;
            let to_s =
                load_required_verified_snapshot(&to_path, "to", Some(*to_seq), false, opts.format)?;
            (
                from_s,
                to_s,
                format!("seq:{from_seq}"),
                format!("seq:{to_seq}"),
            )
        }
        ModSandboxAuditStoreDiffTarget::SnapshotFiles { from_file, to_file } => {
            let from_s =
                load_required_verified_snapshot(from_file, "from", None, true, opts.format)?;
            let to_s = load_required_verified_snapshot(to_file, "to", None, true, opts.format)?;
            (
                from_s,
                to_s,
                normalize_display_path(from_file),
                normalize_display_path(to_file),
            )
        }
    };

    let diff = compute_mod_sandbox_audit_snapshot_diff(&from_snap, &to_snap).map_err(|err| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED,
            "DIFF_VERIFY_FAILED",
            &err,
            opts.format,
        )
    })?;

    let mut gate_violations = Vec::new();
    if opts.fail_on_change && !diff.is_empty() {
        gate_violations.push(format!(
            "FAIL_ON_CHANGE: policy_changed={} entry_diffs={}",
            diff.policy_changed,
            diff.entry_diffs.len()
        ));
    }
    if opts.fail_on_policy_change && diff.policy_changed {
        gate_violations.push(String::from(
            "FAIL_ON_POLICY_CHANGE: sandbox quota policy changed between snapshots",
        ));
    }
    if opts.fail_on_newly_blocked && !diff.newly_blocked_mods.is_empty() {
        let mods: Vec<&str> = diff.newly_blocked_mods.iter().map(String::as_str).collect();
        gate_violations.push(format!(
            "FAIL_ON_NEWLY_BLOCKED: {} newly blocked mod(s): {}",
            mods.len(),
            mods.join(", ")
        ));
    }
    if opts.fail_on_newly_warned && !diff.newly_warned_mods.is_empty() {
        let mods: Vec<&str> = diff.newly_warned_mods.iter().map(String::as_str).collect();
        gate_violations.push(format!(
            "FAIL_ON_NEWLY_WARNED: {} newly warned mod(s): {}",
            mods.len(),
            mods.join(", ")
        ));
    }

    Ok(ModSandboxAuditStoreDiffReport {
        from_source,
        to_source,
        diff,
        passed: gate_violations.is_empty(),
        gate_violations,
    })
}

/// 执行 `audit`：离线策略与合规门禁审计。
pub fn audit_mod_sandbox_audit_store_cli(
    opts: &ModSandboxAuditStoreAuditOptions,
) -> Result<ModSandboxAuditStoreAuditReport, HubError> {
    if let Some(bps) = opts.max_peak_file_count_bps
        && bps > MOD_SANDBOX_AUDIT_BPS_SCALE
    {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_BPS_THRESHOLD",
            &format!(
                "max_peak_file_count_bps ({bps}) must not exceed {MOD_SANDBOX_AUDIT_BPS_SCALE}"
            ),
            opts.format,
        ));
    }
    if let Some(bps) = opts.max_peak_total_bytes_bps
        && bps > MOD_SANDBOX_AUDIT_BPS_SCALE
    {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_BPS_THRESHOLD",
            &format!(
                "max_peak_total_bytes_bps ({bps}) must not exceed {MOD_SANDBOX_AUDIT_BPS_SCALE}"
            ),
            opts.format,
        ));
    }
    if let Some(bps) = opts.max_peak_override_ratio_bps
        && bps > MOD_SANDBOX_AUDIT_BPS_SCALE
    {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_BPS_THRESHOLD",
            &format!(
                "max_peak_override_ratio_bps ({bps}) must not exceed {MOD_SANDBOX_AUDIT_BPS_SCALE}"
            ),
            opts.format,
        ));
    }

    let (snap, target_label, quarantine_files) = if let Some(file_path) = &opts.file_path {
        let s = load_required_verified_snapshot(file_path, "file", None, true, opts.format)?;
        (s, normalize_display_path(file_path), Vec::new())
    } else if let Some(store_dir) = &opts.store_dir {
        if !store_dir.is_dir() {
            return Err(make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "STORE_DIR_NOT_FOUND",
                &format!("store directory `{}` does not exist", store_dir.display()),
                opts.format,
            ));
        }
        let target_path = match opts.target_seq {
            Some(seq) => {
                if seq == 0 {
                    return Err(make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "INVALID_SEQUENCE",
                        "target sequence must be >= 1",
                        opts.format,
                    ));
                }
                store_dir
                    .join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME)
                    .join(mod_sandbox_audit_history_file_name(seq))
            }
            None => store_dir.join(MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME),
        };
        let s = load_required_verified_snapshot(
            &target_path,
            "audit_target",
            opts.target_seq,
            false,
            opts.format,
        )?;
        let q_files = collect_quarantine_files(store_dir).map_err(|err| {
            make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                opts.format,
            )
        })?;
        (s, normalize_display_path(store_dir), q_files)
    } else {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_AUDIT_TARGET",
            "audit requires either <store_dir> / --store <dir> or --file <path>",
            opts.format,
        ));
    };

    let summary = snap.summary();
    let blocked_mods: Vec<String> = snap.blocked_mods().into_iter().collect();
    let warned_mods: Vec<String> = snap.warned_mods().into_iter().collect();
    let mut gate_violations = Vec::new();

    if blocked_mods.len() > opts.max_blocked_mods {
        gate_violations.push(format!(
            "BLOCKED_MODS_EXCEEDED: {} blocked mod(s) exceed max_blocked_mods {} ({})",
            blocked_mods.len(),
            opts.max_blocked_mods,
            blocked_mods.join(", ")
        ));
    }
    if let Some(max_warned) = opts.max_warned_mods
        && warned_mods.len() > max_warned
    {
        gate_violations.push(format!(
            "WARNED_MODS_EXCEEDED: {} warned mod(s) exceed max_warned_mods {} ({})",
            warned_mods.len(),
            max_warned,
            warned_mods.join(", ")
        ));
    }
    if opts.disallow_quarantine_files && !quarantine_files.is_empty() {
        gate_violations.push(format!(
            "QUARANTINE_FILES_PRESENT: {} quarantined corrupt file(s) present ({})",
            quarantine_files.len(),
            quarantine_files.join(", ")
        ));
    }
    if let Some(required_preset) = opts.require_preset
        && snap.policy.preset != required_preset
    {
        gate_violations.push(format!(
            "POLICY_PRESET_MISMATCH: active preset {} does not match required {}",
            snap.policy.preset.as_str(),
            required_preset.as_str()
        ));
    }
    if opts.require_content_digest && !snap.policy.require_content_digest {
        gate_violations.push(String::from(
            "CONTENT_DIGEST_NOT_REQUIRED: policy.require_content_digest is false",
        ));
    }
    if let Some(limit) = opts.max_peak_file_count_bps
        && summary.peak_file_count_bps > limit
    {
        gate_violations.push(format!(
            "PEAK_FILE_COUNT_BPS_EXCEEDED: {} bps > limit {} bps",
            summary.peak_file_count_bps, limit
        ));
    }
    if let Some(limit) = opts.max_peak_total_bytes_bps
        && summary.peak_total_bytes_bps > limit
    {
        gate_violations.push(format!(
            "PEAK_TOTAL_BYTES_BPS_EXCEEDED: {} bps > limit {} bps",
            summary.peak_total_bytes_bps, limit
        ));
    }
    if let Some(limit) = opts.max_peak_override_ratio_bps
        && summary.peak_override_ratio_bps > limit
    {
        gate_violations.push(format!(
            "PEAK_OVERRIDE_RATIO_BPS_EXCEEDED: {} bps > limit {} bps",
            summary.peak_override_ratio_bps, limit
        ));
    }

    Ok(ModSandboxAuditStoreAuditReport {
        target: target_label,
        snapshot_summary: summary,
        blocked_mods,
        warned_mods,
        quarantine_files,
        passed: gate_violations.is_empty(),
        gate_violations,
    })
}

/// 执行 `rollback`：原子回滚当前生效快照至指定历史逻辑序号。
pub fn rollback_mod_sandbox_audit_store_cli(
    opts: &ModSandboxAuditStoreRollbackOptions,
) -> Result<ModSandboxAuditStoreRollbackReport, HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }
    if opts.to_seq == 0 {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_SEQUENCE",
            "rollback --to-seq must be >= 1",
            opts.format,
        ));
    }

    let history_path = opts
        .store_dir
        .join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME)
        .join(mod_sandbox_audit_history_file_name(opts.to_seq));
    let target = load_required_verified_snapshot(
        &history_path,
        "rollback_target",
        Some(opts.to_seq),
        false,
        opts.format,
    )?;

    let active_path = opts.store_dir.join(MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME);
    let (active_snap, active_chk) =
        load_and_verify_snapshot_file(&active_path, "active", None, false);
    let previous_active_seq = if active_chk.status == ModSandboxAuditStoreIntegrityStatus::Valid {
        active_snap.map(|s| s.snapshot_seq)
    } else {
        None
    };

    if !opts.dry_run {
        let encoded =
            serialize_mod_sandbox_audit_snapshot_to_canonical_ron(&target).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "SERIALIZE_ERROR",
                    &err,
                    opts.format,
                )
            })?;
        let bak_path = backup_path_for(&active_path);
        if active_path.is_file()
            && let Ok(prev_bytes) = fs::read(&active_path)
        {
            write_atomic_bytes(&bak_path, &prev_bytes).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "IO_ERROR",
                    &err,
                    opts.format,
                )
            })?;
        }
        write_mod_sandbox_audit_store_atomic_lf(&active_path, &encoded).map_err(|err| {
            make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                opts.format,
            )
        })?;
        // Readback verification before removing committed backup
        let (rb_opt, rb_chk) = load_and_verify_snapshot_file(
            &active_path,
            "active_readback",
            Some(opts.to_seq),
            false,
        );
        let rb_matches = rb_chk.status == ModSandboxAuditStoreIntegrityStatus::Valid
            && rb_opt.is_some_and(|s| {
                s.content_blake3_hex == target.content_blake3_hex
                    && s.ledger_blake3_hex == target.ledger_blake3_hex
            });
        if !rb_matches {
            return Err(make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED,
                "ROLLBACK_READBACK_FAILED",
                &format!("readback verification failed: {}", rb_chk.message),
                opts.format,
            ));
        }
        if bak_path.is_file() {
            let _ = fs::remove_file(&bak_path);
        }
    }

    Ok(ModSandboxAuditStoreRollbackReport {
        store_dir: normalize_display_path(&opts.store_dir),
        dry_run: opts.dry_run,
        previous_active_seq,
        restored_seq: target.snapshot_seq,
        policy_blake3_hex: target.policy_blake3_hex,
        ledger_blake3_hex: target.ledger_blake3_hex,
        content_blake3_hex: target.content_blake3_hex,
        applied: !opts.dry_run,
    })
}

/// 执行 `recover`：幂等崩溃恢复与损坏隔离（与 `ModSandboxAuditStore::recover()` 语义对齐）。
pub fn recover_mod_sandbox_audit_store_cli(
    opts: &ModSandboxAuditStoreRecoverOptions,
) -> Result<ModSandboxAuditStoreRecoverReport, HubError> {
    if opts.max_quarantine_files == 0
        || opts.max_quarantine_files > MOD_SANDBOX_AUDIT_MAX_QUARANTINE_LIMIT
    {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_LIMIT",
            &format!(
                "max_quarantine_files must be in 1..={MOD_SANDBOX_AUDIT_MAX_QUARANTINE_LIMIT}"
            ),
            opts.format,
        ));
    }
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }

    let history_dir = opts.store_dir.join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME);
    let quarantine_dir = opts.store_dir.join(MOD_SANDBOX_AUDIT_QUARANTINE_DIR_NAME);
    let active_path = opts.store_dir.join(MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME);
    let active_bak = backup_path_for(&active_path);

    let mut removed_temp_files = Vec::new();
    let mut cleaned_backups = Vec::new();
    let mut restored_history_sequences = Vec::new();
    let mut quarantined_files = Vec::new();

    // 1. Clean lingering .tmp files in root and history/
    for dir in [&opts.store_dir, &history_dir] {
        for (name, path) in collect_sorted_dir_entries(dir).map_err(|err| {
            make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                opts.format,
            )
        })? {
            if path.is_file() && name.ends_with(MOD_SANDBOX_AUDIT_TEMP_SUFFIX) {
                if !opts.dry_run {
                    fs::remove_file(&path).map_err(|err| {
                        make_hub_error(
                            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                            "IO_ERROR",
                            &format!("failed to remove temp file `{}`: {err}", path.display()),
                            opts.format,
                        )
                    })?;
                }
                removed_temp_files.push(normalize_display_path(&path));
            }
        }
    }
    removed_temp_files.sort();

    // 2. Scan history/ for corrupt files and backups
    let mut valid_history_seqs: BTreeSet<u64> = BTreeSet::new();
    if history_dir.is_dir() {
        let mut candidate_seqs = BTreeSet::new();
        for (name, _) in collect_sorted_dir_entries(&history_dir).map_err(|err| {
            make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                opts.format,
            )
        })? {
            if let Some(seq) = parse_history_backup_sequence(&name) {
                candidate_seqs.insert(seq);
            } else if let Some(seq) = parse_mod_sandbox_audit_history_sequence(&name) {
                candidate_seqs.insert(seq);
            }
        }

        for seq in candidate_seqs {
            let primary_path = history_dir.join(mod_sandbox_audit_history_file_name(seq));
            let bak_path = backup_path_for(&primary_path);
            let primary_exists = primary_path.is_file();
            let bak_exists = bak_path.is_file();

            if primary_exists {
                let (_, chk) =
                    load_and_verify_snapshot_file(&primary_path, "history", Some(seq), false);
                if chk.status == ModSandboxAuditStoreIntegrityStatus::Valid {
                    valid_history_seqs.insert(seq);
                    if bak_exists {
                        if !opts.dry_run {
                            fs::remove_file(&bak_path).map_err(|err| {
                                make_hub_error(
                                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                                    "IO_ERROR",
                                    &format!(
                                        "failed to remove stale backup `{}`: {err}",
                                        bak_path.display()
                                    ),
                                    opts.format,
                                )
                            })?;
                        }
                        cleaned_backups.push(normalize_display_path(&bak_path));
                    }
                } else {
                    let rec = quarantine_corrupt_file(
                        &quarantine_dir,
                        &primary_path,
                        chk.status,
                        &chk.message,
                        opts.dry_run,
                        opts.format,
                    )?;
                    quarantined_files.push(rec);

                    if bak_exists {
                        let (_, bak_chk) = load_and_verify_snapshot_file(
                            &bak_path,
                            "history_backup",
                            Some(seq),
                            false,
                        );
                        if bak_chk.status == ModSandboxAuditStoreIntegrityStatus::Valid {
                            if !opts.dry_run {
                                let bytes = fs::read(&bak_path).map_err(|err| {
                                    make_hub_error(
                                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                                        "IO_ERROR",
                                        &format!(
                                            "failed to read backup `{}`: {err}",
                                            bak_path.display()
                                        ),
                                        opts.format,
                                    )
                                })?;
                                write_atomic_bytes(&primary_path, &bytes).map_err(|err| {
                                    make_hub_error(
                                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                                        "IO_ERROR",
                                        &err,
                                        opts.format,
                                    )
                                })?;
                                fs::remove_file(&bak_path).map_err(|err| {
                                    make_hub_error(
                                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                                        "IO_ERROR",
                                        &format!(
                                            "failed to remove restored backup `{}`: {err}",
                                            bak_path.display()
                                        ),
                                        opts.format,
                                    )
                                })?;
                            }
                            restored_history_sequences.push(seq);
                            valid_history_seqs.insert(seq);
                        } else {
                            let bak_rec = quarantine_corrupt_file(
                                &quarantine_dir,
                                &bak_path,
                                bak_chk.status,
                                &bak_chk.message,
                                opts.dry_run,
                                opts.format,
                            )?;
                            quarantined_files.push(bak_rec);
                        }
                    }
                }
            } else if bak_exists {
                let (_, bak_chk) =
                    load_and_verify_snapshot_file(&bak_path, "history_backup", Some(seq), false);
                if bak_chk.status == ModSandboxAuditStoreIntegrityStatus::Valid {
                    if !opts.dry_run {
                        let bytes = fs::read(&bak_path).map_err(|err| {
                            make_hub_error(
                                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                                "IO_ERROR",
                                &format!("failed to read backup `{}`: {err}", bak_path.display()),
                                opts.format,
                            )
                        })?;
                        write_atomic_bytes(&primary_path, &bytes).map_err(|err| {
                            make_hub_error(
                                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                                "IO_ERROR",
                                &err,
                                opts.format,
                            )
                        })?;
                        fs::remove_file(&bak_path).map_err(|err| {
                            make_hub_error(
                                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                                "IO_ERROR",
                                &format!(
                                    "failed to remove restored backup `{}`: {err}",
                                    bak_path.display()
                                ),
                                opts.format,
                            )
                        })?;
                    }
                    restored_history_sequences.push(seq);
                    valid_history_seqs.insert(seq);
                } else {
                    let bak_rec = quarantine_corrupt_file(
                        &quarantine_dir,
                        &bak_path,
                        bak_chk.status,
                        &bak_chk.message,
                        opts.dry_run,
                        opts.format,
                    )?;
                    quarantined_files.push(bak_rec);
                }
            }
        }
    }

    // 3. Check & recover active snapshot
    let active_exists = active_path.is_file();
    let active_bak_exists = active_bak.is_file();
    let (active_recovery_source, active_seq) = if active_exists {
        let (snap_opt, active_chk) =
            load_and_verify_snapshot_file(&active_path, "active", None, false);
        if active_chk.status == ModSandboxAuditStoreIntegrityStatus::Valid
            && let Some(valid_active) = snap_opt
        {
            if active_bak_exists {
                if !opts.dry_run {
                    fs::remove_file(&active_bak).map_err(|err| {
                        make_hub_error(
                            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                            "IO_ERROR",
                            &format!(
                                "failed to remove stale active backup `{}`: {err}",
                                active_bak.display()
                            ),
                            opts.format,
                        )
                    })?;
                }
                cleaned_backups.push(normalize_display_path(&active_bak));
            }
            (
                ModSandboxAuditStoreRecoverySource::PrimaryIntact,
                Some(valid_active.snapshot_seq),
            )
        } else {
            let rec = quarantine_corrupt_file(
                &quarantine_dir,
                &active_path,
                active_chk.status,
                &active_chk.message,
                opts.dry_run,
                opts.format,
            )?;
            quarantined_files.push(rec);
            recover_active_fallback(
                &active_path,
                &active_bak,
                &history_dir,
                &quarantine_dir,
                &valid_history_seqs,
                opts.dry_run,
                opts.format,
                &mut quarantined_files,
            )?
        }
    } else if active_bak_exists {
        recover_active_fallback(
            &active_path,
            &active_bak,
            &history_dir,
            &quarantine_dir,
            &valid_history_seqs,
            opts.dry_run,
            opts.format,
            &mut quarantined_files,
        )?
    } else {
        (ModSandboxAuditStoreRecoverySource::Empty, None)
    };

    cleaned_backups.sort();
    restored_history_sequences.sort();

    // 4. Prune quarantine directory beyond max_quarantine_files
    let mut existing_q: BTreeSet<String> = collect_quarantine_files(&opts.store_dir)
        .map_err(|err| {
            make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                opts.format,
            )
        })?
        .into_iter()
        .collect();
    if opts.dry_run {
        for rec in &quarantined_files {
            if let Some(name) = Path::new(&rec.quarantined_path)
                .file_name()
                .and_then(|n| n.to_str())
            {
                existing_q.insert(name.to_owned());
            }
        }
    }
    let all_q: Vec<String> = existing_q.into_iter().collect();
    let mut pruned_quarantine_files = Vec::new();
    if all_q.len() > opts.max_quarantine_files {
        let excess = all_q.len() - opts.max_quarantine_files;
        for name in all_q.into_iter().take(excess) {
            if !opts.dry_run {
                let path = quarantine_dir.join(&name);
                if path.is_file() {
                    fs::remove_file(&path).map_err(|err| {
                        make_hub_error(
                            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                            "IO_ERROR",
                            &format!(
                                "failed to prune quarantine file `{}`: {err}",
                                path.display()
                            ),
                            opts.format,
                        )
                    })?;
                }
            }
            pruned_quarantine_files.push(name);
        }
    }

    let had_recovery_actions = !removed_temp_files.is_empty()
        || !cleaned_backups.is_empty()
        || !restored_history_sequences.is_empty()
        || !quarantined_files.is_empty()
        || !pruned_quarantine_files.is_empty()
        || matches!(
            active_recovery_source,
            ModSandboxAuditStoreRecoverySource::BackupFile
                | ModSandboxAuditStoreRecoverySource::LatestValidHistory
                | ModSandboxAuditStoreRecoverySource::DegradedToEmpty
        );

    Ok(ModSandboxAuditStoreRecoverReport {
        store_dir: normalize_display_path(&opts.store_dir),
        dry_run: opts.dry_run,
        active_recovery_source,
        active_seq,
        had_recovery_actions,
        removed_temp_files,
        cleaned_backups,
        restored_history_sequences,
        quarantined_files,
        pruned_quarantine_files,
    })
}

#[expect(clippy::too_many_arguments)]
fn recover_active_fallback(
    active_path: &Path,
    active_bak: &Path,
    history_dir: &Path,
    quarantine_dir: &Path,
    valid_history_seqs: &BTreeSet<u64>,
    dry_run: bool,
    fmt: ModSandboxAuditStoreOutputFormat,
    quarantined_files: &mut Vec<ModSandboxAuditStoreQuarantineRecord>,
) -> Result<(ModSandboxAuditStoreRecoverySource, Option<u64>), HubError> {
    if active_bak.is_file() {
        let (bak_opt, bak_chk) =
            load_and_verify_snapshot_file(active_bak, "active_backup", None, false);
        if bak_chk.status == ModSandboxAuditStoreIntegrityStatus::Valid
            && let Some(valid_bak) = bak_opt
        {
            if !dry_run {
                let bytes = fs::read(active_bak).map_err(|err| {
                    make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "IO_ERROR",
                        &format!(
                            "failed to read active backup `{}`: {err}",
                            active_bak.display()
                        ),
                        fmt,
                    )
                })?;
                write_atomic_bytes(active_path, &bytes).map_err(|err| {
                    make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "IO_ERROR",
                        &err,
                        fmt,
                    )
                })?;
                fs::remove_file(active_bak).map_err(|err| {
                    make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "IO_ERROR",
                        &format!(
                            "failed to remove restored active backup `{}`: {err}",
                            active_bak.display()
                        ),
                        fmt,
                    )
                })?;
            }
            return Ok((
                ModSandboxAuditStoreRecoverySource::BackupFile,
                Some(valid_bak.snapshot_seq),
            ));
        }
        let rec = quarantine_corrupt_file(
            quarantine_dir,
            active_bak,
            bak_chk.status,
            &bak_chk.message,
            dry_run,
            fmt,
        )?;
        quarantined_files.push(rec);
    }

    for &seq in valid_history_seqs.iter().rev() {
        let hist_path = history_dir.join(mod_sandbox_audit_history_file_name(seq));
        let (hist_opt, hist_chk) =
            load_and_verify_snapshot_file(&hist_path, "history", Some(seq), false);
        if hist_chk.status == ModSandboxAuditStoreIntegrityStatus::Valid
            && let Some(valid_hist) = hist_opt
        {
            if !dry_run {
                let bytes = fs::read(&hist_path).map_err(|err| {
                    make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "IO_ERROR",
                        &format!(
                            "failed to read fallback history `{}`: {err}",
                            hist_path.display()
                        ),
                        fmt,
                    )
                })?;
                write_atomic_bytes(active_path, &bytes).map_err(|err| {
                    make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "IO_ERROR",
                        &err,
                        fmt,
                    )
                })?;
            }
            return Ok((
                ModSandboxAuditStoreRecoverySource::LatestValidHistory,
                Some(valid_hist.snapshot_seq),
            ));
        }
    }

    Ok((ModSandboxAuditStoreRecoverySource::DegradedToEmpty, None))
}

fn quarantine_corrupt_file(
    quarantine_dir: &Path,
    bad_path: &Path,
    status: ModSandboxAuditStoreIntegrityStatus,
    reason: &str,
    dry_run: bool,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> Result<ModSandboxAuditStoreQuarantineRecord, HubError> {
    let raw_bytes = fs::read(bad_path).map_err(|err| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "IO_ERROR",
            &format!(
                "failed to read corrupt file `{}`: {err}",
                bad_path.display()
            ),
            fmt,
        )
    })?;
    let raw_blake3_hex = blake3_hex(&raw_bytes);
    let short_hash = &raw_blake3_hex[..16];
    let base_name = bad_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    let target_name =
        format!("{base_name}.corrupt.{short_hash}{MOD_SANDBOX_AUDIT_QUARANTINE_SUFFIX}");
    let quarantined_path = quarantine_dir.join(target_name);

    if !dry_run {
        write_atomic_bytes(&quarantined_path, &raw_bytes).map_err(|err| {
            make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                fmt,
            )
        })?;
        fs::remove_file(bad_path).map_err(|err| {
            make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &format!(
                    "failed to remove quarantined source `{}`: {err}",
                    bad_path.display()
                ),
                fmt,
            )
        })?;
    }

    let error_code = match status {
        ModSandboxAuditStoreIntegrityStatus::DigestMismatch => {
            "MOD_SANDBOX_AUDIT_INTEGRITY_MISMATCH"
        }
        ModSandboxAuditStoreIntegrityStatus::SchemaInvalid => "MOD_SANDBOX_AUDIT_SCHEMA_INVALID",
        _ => "MOD_SANDBOX_AUDIT_CORRUPTED",
    };

    Ok(ModSandboxAuditStoreQuarantineRecord {
        original_path: normalize_display_path(bad_path),
        quarantined_path: normalize_display_path(&quarantined_path),
        raw_blake3_hex,
        error_code,
        reason: reason.to_owned(),
    })
}

/// 执行 `export`：将指定快照导出为规范 LF 结尾 RON 或 JSON。
pub fn export_mod_sandbox_audit_store_cli(
    opts: &ModSandboxAuditStoreExportOptions,
) -> Result<String, HubError> {
    let err_fmt = match opts.export_format {
        ModSandboxAuditStoreExportFormat::Json => ModSandboxAuditStoreOutputFormat::Json,
        ModSandboxAuditStoreExportFormat::Ron => ModSandboxAuditStoreOutputFormat::Ron,
    };

    let snap = if let Some(file_path) = &opts.file_path {
        load_required_verified_snapshot(file_path, "file", None, true, err_fmt)?
    } else if let Some(store_dir) = &opts.store_dir {
        if !store_dir.is_dir() {
            return Err(make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "STORE_DIR_NOT_FOUND",
                &format!("store directory `{}` does not exist", store_dir.display()),
                err_fmt,
            ));
        }
        let target_path = match opts.target_seq {
            Some(seq) => {
                if seq == 0 {
                    return Err(make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "INVALID_SEQUENCE",
                        "export --seq must be >= 1",
                        err_fmt,
                    ));
                }
                store_dir
                    .join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME)
                    .join(mod_sandbox_audit_history_file_name(seq))
            }
            None => store_dir.join(MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME),
        };
        load_required_verified_snapshot(
            &target_path,
            "export_target",
            opts.target_seq,
            false,
            err_fmt,
        )?
    } else {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_EXPORT_TARGET",
            "export requires either <store_dir> / --store <dir> or --file <path>",
            err_fmt,
        ));
    };

    let rendered = match opts.export_format {
        ModSandboxAuditStoreExportFormat::Ron => {
            serialize_mod_sandbox_audit_snapshot_to_canonical_ron(&snap)
        }
        ModSandboxAuditStoreExportFormat::Json => {
            serialize_mod_sandbox_audit_snapshot_to_canonical_json(&snap)
        }
    }
    .map_err(|err| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "EXPORT_SERIALIZE_ERROR",
            &err,
            err_fmt,
        )
    })?;

    if let Some(out_path) = &opts.out_path {
        write_mod_sandbox_audit_store_atomic_lf(out_path, &rendered).map_err(|err| {
            make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "OUT_WRITE_FAILED",
                &err,
                err_fmt,
            )
        })?;
    }

    Ok(rendered.trim_end_matches('\n').to_owned())
}

fn load_required_verified_snapshot(
    path: &Path,
    role: &str,
    expected_seq: Option<u64>,
    allow_json: bool,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> Result<ModSandboxAuditSnapshotRecord, HubError> {
    let (snap_opt, chk) = load_and_verify_snapshot_file(path, role, expected_seq, allow_json);
    if chk.status == ModSandboxAuditStoreIntegrityStatus::Missing {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "SNAPSHOT_NOT_FOUND",
            &format!("snapshot `{}` not found", chk.path),
            fmt,
        ));
    }
    if chk.status != ModSandboxAuditStoreIntegrityStatus::Valid {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED,
            "SNAPSHOT_VERIFY_FAILED",
            &format!(
                "snapshot `{}` failed verification ({}): {}",
                chk.path,
                chk.status.as_str(),
                chk.message
            ),
            fmt,
        ));
    }
    snap_opt.ok_or_else(|| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED,
            "SNAPSHOT_VERIFY_FAILED",
            &format!("snapshot `{}` could not be loaded", chk.path),
            fmt,
        )
    })
}

// ============================================================================
// Error Builders & Deterministic Renderers (text | json | ron)
// ============================================================================

fn json_string_array(items: &[String]) -> String {
    if items.is_empty() {
        return String::from("[]");
    }
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(", "))
}

fn json_string_set_inline(items: &BTreeSet<String>) -> String {
    if items.is_empty() {
        return String::from("[]");
    }
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(", "))
}

fn json_u64_array(items: &[u64]) -> String {
    if items.is_empty() {
        return String::from("[]");
    }
    let inner: Vec<String> = items.iter().map(u64::to_string).collect();
    format!("[{}]", inner.join(", "))
}

fn ron_string_array_inline(items: &[String]) -> String {
    if items.is_empty() {
        return String::from("[]");
    }
    let inner: Vec<String> = items.iter().map(|s| ron_escape_str(s)).collect();
    format!("[{}]", inner.join(", "))
}

fn ron_u64_array_inline(items: &[u64]) -> String {
    if items.is_empty() {
        return String::from("[]");
    }
    let inner: Vec<String> = items.iter().map(u64::to_string).collect();
    format!("[{}]", inner.join(", "))
}

fn make_hub_error(
    exit_code: u8,
    code: &'static str,
    message: &str,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> HubError {
    let report = match fmt {
        ModSandboxAuditStoreOutputFormat::Json => format!(
            "{{\n  \"command\": \"mod-sandbox-audit-store\",\n  \"error_code\": {},\n  \"exit_code\": {exit_code},\n  \"message\": {},\n  \"schema_version\": {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"failed\"\n}}",
            json_escape(code),
            json_escape(message)
        ),
        ModSandboxAuditStoreOutputFormat::Ron => format!(
            "(\n    command: \"mod-sandbox-audit-store\",\n    error_code: {},\n    exit_code: {exit_code},\n    message: {},\n    schema_version: {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"failed\",\n)",
            ron_escape_str(code),
            ron_escape_str(message)
        ),
        ModSandboxAuditStoreOutputFormat::Text => {
            format!("mod-sandbox-audit-store: status=failed code={code} message={message}")
        }
    };
    if exit_code == EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED {
        HubError::ModSandboxAuditStoreVerifyFailed { code, report }
    } else if exit_code == EXIT_MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION {
        HubError::ModSandboxAuditStoreAuditViolation { code, report }
    } else {
        HubError::ModSandboxAuditStoreIoOrFormatError { code, report }
    }
}

fn maybe_write_out(
    out_path: Option<&Path>,
    rendered: &str,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> Result<(), HubError> {
    if let Some(path) = out_path {
        write_mod_sandbox_audit_store_atomic_lf(path, rendered).map_err(|err| {
            make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "OUT_WRITE_FAILED",
                &err,
                fmt,
            )
        })?;
    }
    Ok(())
}

fn render_summary_json(s: &ModSandboxAuditStoreSnapshotSummary) -> String {
    format!(
        "{{\"blocked_mod_count\": {}, \"content_blake3_hex\": {}, \"ledger_blake3_hex\": {}, \"passed_mod_count\": {}, \"peak_file_count_bps\": {}, \"peak_override_ratio_bps\": {}, \"peak_total_bytes_bps\": {}, \"policy_blake3_hex\": {}, \"policy_preset\": {}, \"require_content_digest\": {}, \"snapshot_seq\": {}, \"total_bytes\": {}, \"total_file_count\": {}, \"total_mod_count\": {}, \"warned_mod_count\": {}}}",
        s.blocked_mod_count,
        json_escape(&s.content_blake3_hex),
        json_escape(&s.ledger_blake3_hex),
        s.passed_mod_count,
        s.peak_file_count_bps,
        s.peak_override_ratio_bps,
        s.peak_total_bytes_bps,
        json_escape(&s.policy_blake3_hex),
        json_escape(s.policy_preset.as_str()),
        s.require_content_digest,
        s.snapshot_seq,
        s.total_bytes,
        s.total_file_count,
        s.total_mod_count,
        s.warned_mod_count
    )
}

fn render_inspect_report(
    r: &ModSandboxAuditStoreInspectReport,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> String {
    match fmt {
        ModSandboxAuditStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-sandbox-audit-store inspect: store_dir={} active={} backup={} history={} quarantine={} tmp={}",
                r.store_dir,
                r.active_status.as_str(),
                r.backup_exists,
                r.history_count,
                r.quarantine_files.len(),
                r.temp_files.len()
            );
            if let Some(s) = &r.active_summary {
                let _ = writeln!(
                    out,
                    "  active_snapshot: seq={} preset={} mods={} (pass={}, warn={}, block={}) files={} bytes={} peak_bps=(file={}, bytes={}, override={}) content={}",
                    s.snapshot_seq,
                    s.policy_preset.as_str(),
                    s.total_mod_count,
                    s.passed_mod_count,
                    s.warned_mod_count,
                    s.blocked_mod_count,
                    s.total_file_count,
                    s.total_bytes,
                    s.peak_file_count_bps,
                    s.peak_total_bytes_bps,
                    s.peak_override_ratio_bps,
                    s.content_blake3_hex
                );
            }
            for hs in &r.history_summaries {
                let _ = writeln!(
                    out,
                    "  history: seq={} preset={} mods={} warn={} block={} content={}",
                    hs.snapshot_seq,
                    hs.policy_preset.as_str(),
                    hs.total_mod_count,
                    hs.warned_mod_count,
                    hs.blocked_mod_count,
                    hs.content_blake3_hex
                );
            }
            for q in &r.quarantine_files {
                let _ = writeln!(out, "  quarantine: {q}");
            }
            for issue in &r.issues {
                let _ = writeln!(out, "  issue: {issue}");
            }
            out.trim_end().to_owned()
        }
        ModSandboxAuditStoreOutputFormat::Json => {
            let active_json = match &r.active_summary {
                Some(s) => render_summary_json(s),
                None => String::from("null"),
            };
            let history_summaries_json: Vec<String> = r
                .history_summaries
                .iter()
                .map(render_summary_json)
                .collect();
            format!(
                "{{\n  \"action\": \"inspect\",\n  \"active_status\": {},\n  \"active_summary\": {active_json},\n  \"backup_exists\": {},\n  \"command\": \"mod-sandbox-audit-store\",\n  \"history_count\": {},\n  \"history_sequences\": {},\n  \"history_summaries\": [{}],\n  \"issues\": {},\n  \"quarantine_files\": {},\n  \"schema_version\": {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"ok\",\n  \"store_dir\": {},\n  \"temp_files\": {}\n}}",
                json_escape(r.active_status.as_str()),
                r.backup_exists,
                r.history_count,
                json_u64_array(&r.history_sequences),
                history_summaries_json.join(", "),
                json_string_array(&r.issues),
                json_string_array(&r.quarantine_files),
                json_escape(&r.store_dir),
                json_string_array(&r.temp_files)
            )
        }
        ModSandboxAuditStoreOutputFormat::Ron => {
            let active_seq_ron = match &r.active_summary {
                Some(s) => format!("Some({})", s.snapshot_seq),
                None => String::from("None"),
            };
            format!(
                "(\n    action: \"inspect\",\n    active_seq: {active_seq_ron},\n    active_status: {},\n    backup_exists: {},\n    command: \"mod-sandbox-audit-store\",\n    history_count: {},\n    history_sequences: {},\n    issues: {},\n    quarantine_files: {},\n    schema_version: {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"ok\",\n    store_dir: {},\n    temp_files: {},\n)",
                ron_escape_str(r.active_status.as_str()),
                r.backup_exists,
                r.history_count,
                ron_u64_array_inline(&r.history_sequences),
                ron_string_array_inline(&r.issues),
                ron_string_array_inline(&r.quarantine_files),
                ron_escape_str(&r.store_dir),
                ron_string_array_inline(&r.temp_files)
            )
        }
    }
}

fn render_verify_report(
    r: &ModSandboxAuditStoreVerifyReport,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> String {
    let status = if r.passed { "ok" } else { "failed" };
    match fmt {
        ModSandboxAuditStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-sandbox-audit-store verify: status={status} store_dir={} strict={} checked={} issues={}",
                r.store_dir,
                r.strict,
                r.checked_files.len(),
                r.issues.len()
            );
            for chk in &r.checked_files {
                let _ = writeln!(
                    out,
                    "  file: role={} status={} seq={:?} path={} message={}",
                    chk.role,
                    chk.status.as_str(),
                    chk.sequence,
                    chk.path,
                    chk.message
                );
            }
            for issue in &r.issues {
                let _ = writeln!(out, "  issue: {issue}");
            }
            out.trim_end().to_owned()
        }
        ModSandboxAuditStoreOutputFormat::Json => {
            let files_json: Vec<String> = r
                .checked_files
                .iter()
                .map(|c| {
                    let seq_s = c
                        .sequence
                        .map_or_else(|| String::from("null"), |v| v.to_string());
                    let pol_s = c
                        .policy_blake3_hex
                        .as_deref()
                        .map_or_else(|| String::from("null"), json_escape);
                    let led_s = c
                        .ledger_blake3_hex
                        .as_deref()
                        .map_or_else(|| String::from("null"), json_escape);
                    let cnt_s = c
                        .content_blake3_hex
                        .as_deref()
                        .map_or_else(|| String::from("null"), json_escape);
                    format!(
                        "{{\"content_blake3_hex\": {cnt_s}, \"ledger_blake3_hex\": {led_s}, \"message\": {}, \"path\": {}, \"policy_blake3_hex\": {pol_s}, \"role\": {}, \"sequence\": {seq_s}, \"status\": {}}}",
                        json_escape(&c.message),
                        json_escape(&c.path),
                        json_escape(&c.role),
                        json_escape(c.status.as_str())
                    )
                })
                .collect();
            format!(
                "{{\n  \"action\": \"verify\",\n  \"checked_files\": [{}],\n  \"command\": \"mod-sandbox-audit-store\",\n  \"issues\": {},\n  \"passed\": {},\n  \"schema_version\": {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"{status}\",\n  \"store_dir\": {},\n  \"strict\": {}\n}}",
                files_json.join(", "),
                json_string_array(&r.issues),
                r.passed,
                json_escape(&r.store_dir),
                r.strict
            )
        }
        ModSandboxAuditStoreOutputFormat::Ron => format!(
            "(\n    action: \"verify\",\n    checked_count: {},\n    command: \"mod-sandbox-audit-store\",\n    issues: {},\n    passed: {},\n    schema_version: {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"{status}\",\n    store_dir: {},\n    strict: {},\n)",
            r.checked_files.len(),
            ron_string_array_inline(&r.issues),
            r.passed,
            ron_escape_str(&r.store_dir),
            r.strict
        ),
    }
}

fn render_diff_report(
    r: &ModSandboxAuditStoreDiffReport,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> String {
    let status = if r.passed { "ok" } else { "failed" };
    let d = &r.diff;
    match fmt {
        ModSandboxAuditStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-sandbox-audit-store diff: status={status} from={} (seq={}) to={} (seq={}) policy_changed={} added={} removed={} modified={} unchanged={} diff_blake3={}",
                r.from_source,
                d.from_seq,
                r.to_source,
                d.to_seq,
                d.policy_changed,
                d.added_count,
                d.removed_count,
                d.modified_count,
                d.unchanged_count,
                d.diff_blake3_hex
            );
            if d.policy_changed {
                let _ = writeln!(
                    out,
                    "  policy_diff: preset={}->{} max_files_delta={} max_bytes_delta={} require_digest={}->{}",
                    d.policy_diff.preset_before.as_str(),
                    d.policy_diff.preset_after.as_str(),
                    d.policy_diff.max_file_count_delta,
                    d.policy_diff.max_total_bytes_delta,
                    d.policy_diff.require_content_digest_before,
                    d.policy_diff.require_content_digest_after
                );
            }
            let _ = writeln!(
                out,
                "  verdicts: newly_blocked={} unblocked={} newly_warned={} resolved_warned={}",
                d.newly_blocked_mods.len(),
                d.unblocked_mods.len(),
                d.newly_warned_mods.len(),
                d.resolved_warned_mods.len()
            );
            let _ = writeln!(
                out,
                "  aggregate_delta: mods={} files={} bytes={} peak_file_bps={} peak_bytes_bps={} peak_override_bps={}",
                d.aggregate_delta.total_mod_count_delta,
                d.aggregate_delta.total_file_count_delta,
                d.aggregate_delta.total_bytes_delta,
                d.aggregate_delta.peak_file_count_bps_delta,
                d.aggregate_delta.peak_total_bytes_bps_delta,
                d.aggregate_delta.peak_override_ratio_bps_delta
            );
            for e in &d.entry_diffs {
                let _ = writeln!(
                    out,
                    "  entry: mod={} kind={} files_delta={} bytes_delta={} total_bytes_bps_delta={}",
                    e.mod_id,
                    e.kind.as_str(),
                    e.utilization_delta.file_count_delta,
                    e.utilization_delta.total_bytes_delta,
                    e.utilization_delta.total_bytes_bps_delta
                );
            }
            for v in &r.gate_violations {
                let _ = writeln!(out, "  violation: {v}");
            }
            out.trim_end().to_owned()
        }
        ModSandboxAuditStoreOutputFormat::Json => {
            let entry_diffs_json: Vec<String> = d
                .entry_diffs
                .iter()
                .map(|e| {
                    let before_v = e
                        .before
                        .as_ref()
                        .map_or_else(|| String::from("null"), |b| json_escape(b.verdict.as_str()));
                    let after_v = e
                        .after
                        .as_ref()
                        .map_or_else(|| String::from("null"), |a| json_escape(a.verdict.as_str()));
                    format!(
                        "{{\"after_verdict\": {after_v}, \"before_verdict\": {before_v}, \"file_count_bps_delta\": {}, \"file_count_delta\": {}, \"kind\": {}, \"largest_file_bps_delta\": {}, \"largest_file_bytes_delta\": {}, \"max_observed_path_depth_delta\": {}, \"mod_id\": {}, \"override_entry_count_delta\": {}, \"override_ratio_bps_delta\": {}, \"total_bytes_bps_delta\": {}, \"total_bytes_delta\": {}}}",
                        e.utilization_delta.file_count_bps_delta,
                        e.utilization_delta.file_count_delta,
                        json_escape(e.kind.as_str()),
                        e.utilization_delta.largest_file_bps_delta,
                        e.utilization_delta.largest_file_bytes_delta,
                        e.utilization_delta.max_observed_path_depth_delta,
                        json_escape(&e.mod_id),
                        e.utilization_delta.override_entry_count_delta,
                        e.utilization_delta.override_ratio_bps_delta,
                        e.utilization_delta.total_bytes_bps_delta,
                        e.utilization_delta.total_bytes_delta
                    )
                })
                .collect();
            let pd = &d.policy_diff;
            let ad = &d.aggregate_delta;
            format!(
                "{{\n  \"action\": \"diff\",\n  \"added_count\": {},\n  \"aggregate_delta\": {{\"blocked_mod_count_delta\": {}, \"passed_mod_count_delta\": {}, \"peak_file_count_bps_delta\": {}, \"peak_override_ratio_bps_delta\": {}, \"peak_total_bytes_bps_delta\": {}, \"total_bytes_delta\": {}, \"total_file_count_delta\": {}, \"total_mod_count_delta\": {}, \"warned_mod_count_delta\": {}}},\n  \"command\": \"mod-sandbox-audit-store\",\n  \"diff_blake3_hex\": {},\n  \"entry_diffs\": [{}],\n  \"from_ledger_blake3_hex\": {},\n  \"from_policy_blake3_hex\": {},\n  \"from_seq\": {},\n  \"from_source\": {},\n  \"gate_violations\": {},\n  \"modified_count\": {},\n  \"newly_blocked_mods\": {},\n  \"newly_warned_mods\": {},\n  \"passed\": {},\n  \"policy_changed\": {},\n  \"policy_diff\": {{\"max_file_count_delta\": {}, \"max_override_ratio_bps_delta\": {}, \"max_path_depth_delta\": {}, \"max_single_file_bytes_delta\": {}, \"max_total_bytes_delta\": {}, \"preset_after\": {}, \"preset_before\": {}, \"require_content_digest_after\": {}, \"require_content_digest_before\": {}, \"warning_threshold_bps_delta\": {}}},\n  \"removed_count\": {},\n  \"resolved_warned_mods\": {},\n  \"schema_version\": {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"{status}\",\n  \"to_ledger_blake3_hex\": {},\n  \"to_policy_blake3_hex\": {},\n  \"to_seq\": {},\n  \"to_source\": {},\n  \"unblocked_mods\": {},\n  \"unchanged_count\": {}\n}}",
                d.added_count,
                ad.blocked_mod_count_delta,
                ad.passed_mod_count_delta,
                ad.peak_file_count_bps_delta,
                ad.peak_override_ratio_bps_delta,
                ad.peak_total_bytes_bps_delta,
                ad.total_bytes_delta,
                ad.total_file_count_delta,
                ad.total_mod_count_delta,
                ad.warned_mod_count_delta,
                json_escape(&d.diff_blake3_hex),
                entry_diffs_json.join(", "),
                json_escape(&d.from_ledger_blake3_hex),
                json_escape(&d.from_policy_blake3_hex),
                d.from_seq,
                json_escape(&r.from_source),
                json_string_array(&r.gate_violations),
                d.modified_count,
                json_string_set_inline(&d.newly_blocked_mods),
                json_string_set_inline(&d.newly_warned_mods),
                r.passed,
                d.policy_changed,
                pd.max_file_count_delta,
                pd.max_override_ratio_bps_delta,
                pd.max_path_depth_delta,
                pd.max_single_file_bytes_delta,
                pd.max_total_bytes_delta,
                json_escape(pd.preset_after.as_str()),
                json_escape(pd.preset_before.as_str()),
                pd.require_content_digest_after,
                pd.require_content_digest_before,
                pd.warning_threshold_bps_delta,
                d.removed_count,
                json_string_set_inline(&d.resolved_warned_mods),
                json_escape(&d.to_ledger_blake3_hex),
                json_escape(&d.to_policy_blake3_hex),
                d.to_seq,
                json_escape(&r.to_source),
                json_string_set_inline(&d.unblocked_mods),
                d.unchanged_count
            )
        }
        ModSandboxAuditStoreOutputFormat::Ron => format!(
            "(\n    action: \"diff\",\n    added_count: {},\n    command: \"mod-sandbox-audit-store\",\n    diff_blake3_hex: {},\n    from_seq: {},\n    gate_violations: {},\n    modified_count: {},\n    passed: {},\n    policy_changed: {},\n    removed_count: {},\n    schema_version: {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"{status}\",\n    to_seq: {},\n    unchanged_count: {},\n)",
            d.added_count,
            ron_escape_str(&d.diff_blake3_hex),
            d.from_seq,
            ron_string_array_inline(&r.gate_violations),
            d.modified_count,
            r.passed,
            d.policy_changed,
            d.removed_count,
            d.to_seq,
            d.unchanged_count
        ),
    }
}

fn render_audit_report(
    r: &ModSandboxAuditStoreAuditReport,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> String {
    let status = if r.passed { "ok" } else { "failed" };
    match fmt {
        ModSandboxAuditStoreOutputFormat::Text => {
            let mut out = String::new();
            let s = &r.snapshot_summary;
            let _ = writeln!(
                out,
                "mod-sandbox-audit-store audit: status={status} target={} seq={} preset={} blocked={} warned={} quarantine={} violations={}",
                r.target,
                s.snapshot_seq,
                s.policy_preset.as_str(),
                r.blocked_mods.len(),
                r.warned_mods.len(),
                r.quarantine_files.len(),
                r.gate_violations.len()
            );
            for v in &r.gate_violations {
                let _ = writeln!(out, "  violation: {v}");
            }
            out.trim_end().to_owned()
        }
        ModSandboxAuditStoreOutputFormat::Json => format!(
            "{{\n  \"action\": \"audit\",\n  \"blocked_mods\": {},\n  \"command\": \"mod-sandbox-audit-store\",\n  \"gate_violations\": {},\n  \"passed\": {},\n  \"quarantine_files\": {},\n  \"schema_version\": {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"snapshot_summary\": {},\n  \"status\": \"{status}\",\n  \"target\": {},\n  \"warned_mods\": {}\n}}",
            json_string_array(&r.blocked_mods),
            json_string_array(&r.gate_violations),
            r.passed,
            json_string_array(&r.quarantine_files),
            render_summary_json(&r.snapshot_summary),
            json_escape(&r.target),
            json_string_array(&r.warned_mods)
        ),
        ModSandboxAuditStoreOutputFormat::Ron => format!(
            "(\n    action: \"audit\",\n    blocked_mods: {},\n    command: \"mod-sandbox-audit-store\",\n    gate_violations: {},\n    passed: {},\n    quarantine_files: {},\n    schema_version: {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n    snapshot_seq: {},\n    status: \"{status}\",\n    target: {},\n    warned_mods: {},\n)",
            ron_string_array_inline(&r.blocked_mods),
            ron_string_array_inline(&r.gate_violations),
            r.passed,
            ron_string_array_inline(&r.quarantine_files),
            r.snapshot_summary.snapshot_seq,
            ron_escape_str(&r.target),
            ron_string_array_inline(&r.warned_mods)
        ),
    }
}

fn render_rollback_report(
    r: &ModSandboxAuditStoreRollbackReport,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> String {
    match fmt {
        ModSandboxAuditStoreOutputFormat::Text => format!(
            "mod-sandbox-audit-store rollback: status=ok store_dir={} dry_run={} applied={} previous_seq={:?} restored_seq={} content={}",
            r.store_dir,
            r.dry_run,
            r.applied,
            r.previous_active_seq,
            r.restored_seq,
            r.content_blake3_hex
        ),
        ModSandboxAuditStoreOutputFormat::Json => {
            let prev_json = r
                .previous_active_seq
                .map_or_else(|| String::from("null"), |v| v.to_string());
            format!(
                "{{\n  \"action\": \"rollback\",\n  \"applied\": {},\n  \"command\": \"mod-sandbox-audit-store\",\n  \"content_blake3_hex\": {},\n  \"dry_run\": {},\n  \"ledger_blake3_hex\": {},\n  \"policy_blake3_hex\": {},\n  \"previous_active_seq\": {prev_json},\n  \"restored_seq\": {},\n  \"schema_version\": {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"ok\",\n  \"store_dir\": {}\n}}",
                r.applied,
                json_escape(&r.content_blake3_hex),
                r.dry_run,
                json_escape(&r.ledger_blake3_hex),
                json_escape(&r.policy_blake3_hex),
                r.restored_seq,
                json_escape(&r.store_dir)
            )
        }
        ModSandboxAuditStoreOutputFormat::Ron => {
            let prev_ron = r
                .previous_active_seq
                .map_or_else(|| String::from("None"), |v| format!("Some({v})"));
            format!(
                "(\n    action: \"rollback\",\n    applied: {},\n    command: \"mod-sandbox-audit-store\",\n    content_blake3_hex: {},\n    dry_run: {},\n    ledger_blake3_hex: {},\n    policy_blake3_hex: {},\n    previous_active_seq: {prev_ron},\n    restored_seq: {},\n    schema_version: {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"ok\",\n    store_dir: {},\n)",
                r.applied,
                ron_escape_str(&r.content_blake3_hex),
                r.dry_run,
                ron_escape_str(&r.ledger_blake3_hex),
                ron_escape_str(&r.policy_blake3_hex),
                r.restored_seq,
                ron_escape_str(&r.store_dir)
            )
        }
    }
}

fn render_recover_report(
    r: &ModSandboxAuditStoreRecoverReport,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> String {
    match fmt {
        ModSandboxAuditStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-sandbox-audit-store recover: status=ok store_dir={} dry_run={} source={} active_seq={:?} actions={} tmp_removed={} backups_cleaned={} history_restored={} quarantined={} pruned_quarantine={}",
                r.store_dir,
                r.dry_run,
                r.active_recovery_source.as_str(),
                r.active_seq,
                r.had_recovery_actions,
                r.removed_temp_files.len(),
                r.cleaned_backups.len(),
                r.restored_history_sequences.len(),
                r.quarantined_files.len(),
                r.pruned_quarantine_files.len()
            );
            for q in &r.quarantined_files {
                let _ = writeln!(
                    out,
                    "  quarantined: {} -> {} code={} blake3={}",
                    q.original_path, q.quarantined_path, q.error_code, q.raw_blake3_hex
                );
            }
            out.trim_end().to_owned()
        }
        ModSandboxAuditStoreOutputFormat::Json => {
            let active_seq_json = r
                .active_seq
                .map_or_else(|| String::from("null"), |v| v.to_string());
            let q_json: Vec<String> = r
                .quarantined_files
                .iter()
                .map(|q| {
                    format!(
                        "{{\"error_code\": {}, \"original_path\": {}, \"quarantined_path\": {}, \"raw_blake3_hex\": {}, \"reason\": {}}}",
                        json_escape(q.error_code),
                        json_escape(&q.original_path),
                        json_escape(&q.quarantined_path),
                        json_escape(&q.raw_blake3_hex),
                        json_escape(&q.reason)
                    )
                })
                .collect();
            format!(
                "{{\n  \"action\": \"recover\",\n  \"active_recovery_source\": {},\n  \"active_seq\": {active_seq_json},\n  \"cleaned_backups\": {},\n  \"command\": \"mod-sandbox-audit-store\",\n  \"dry_run\": {},\n  \"had_recovery_actions\": {},\n  \"pruned_quarantine_files\": {},\n  \"quarantined_files\": [{}],\n  \"removed_temp_files\": {},\n  \"restored_history_sequences\": {},\n  \"schema_version\": {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"ok\",\n  \"store_dir\": {}\n}}",
                json_escape(r.active_recovery_source.as_str()),
                json_string_array(&r.cleaned_backups),
                r.dry_run,
                r.had_recovery_actions,
                json_string_array(&r.pruned_quarantine_files),
                q_json.join(", "),
                json_string_array(&r.removed_temp_files),
                json_u64_array(&r.restored_history_sequences),
                json_escape(&r.store_dir)
            )
        }
        ModSandboxAuditStoreOutputFormat::Ron => {
            let active_seq_ron = r
                .active_seq
                .map_or_else(|| String::from("None"), |v| format!("Some({v})"));
            format!(
                "(\n    action: \"recover\",\n    active_recovery_source: {},\n    active_seq: {active_seq_ron},\n    cleaned_backups: {},\n    command: \"mod-sandbox-audit-store\",\n    dry_run: {},\n    had_recovery_actions: {},\n    pruned_quarantine_files: {},\n    quarantined_count: {},\n    removed_temp_files: {},\n    restored_history_sequences: {},\n    schema_version: {MOD_SANDBOX_AUDIT_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"ok\",\n    store_dir: {},\n)",
                ron_escape_str(r.active_recovery_source.as_str()),
                ron_string_array_inline(&r.cleaned_backups),
                r.dry_run,
                r.had_recovery_actions,
                ron_string_array_inline(&r.pruned_quarantine_files),
                r.quarantined_files.len(),
                ron_string_array_inline(&r.removed_temp_files),
                ron_u64_array_inline(&r.restored_history_sequences),
                ron_escape_str(&r.store_dir)
            )
        }
    }
}

// ============================================================================
// CLI Usage, Parsing & Subcommand Entrypoint
// ============================================================================

/// 返回 `mod-sandbox-audit-store` 子命令帮助文本。
#[must_use]
pub const fn mod_sandbox_audit_store_usage_text() -> &'static str {
    concat!(
        "Usage:\n",
        "  unbound-engine-hub mod-sandbox-audit-store inspect (<store_dir> | --store <store_dir>) [--json | --ron | --format <text|json|ron>] [--out <path>]\n",
        "  unbound-engine-hub mod-sandbox-audit-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <n>] [--json | --ron | --format <text|json|ron>] [--out <path>]\n",
        "  unbound-engine-hub mod-sandbox-audit-store diff (<store_dir> | --store <store_dir>) --from-seq <n> --to-seq <n> [GATES] [FORMAT]\n",
        "  unbound-engine-hub mod-sandbox-audit-store diff --from-file <path> --to-file <path> [GATES] [FORMAT]\n",
        "  unbound-engine-hub mod-sandbox-audit-store audit (<store_dir> | --store <store_dir> | --file <path>) [--seq <n>] [--max-blocked-mods <n>] [--max-warned-mods <n>] [--allow-quarantine] [--require-preset <Strict|Standard|Permissive|Custom>] [--require-content-digest] [--max-peak-file-count-bps <bps>] [--max-peak-total-bytes-bps <bps>] [--max-peak-override-ratio-bps <bps>] [FORMAT]\n",
        "  unbound-engine-hub mod-sandbox-audit-store rollback (<store_dir> | --store <store_dir>) --to-seq <n> [--dry-run] [FORMAT]\n",
        "  unbound-engine-hub mod-sandbox-audit-store recover (<store_dir> | --store <store_dir>) [--max-quarantine <n>] [--dry-run] [FORMAT]\n",
        "  unbound-engine-hub mod-sandbox-audit-store export (<store_dir> | --store <store_dir> | --file <path>) [--seq <n>] [--export-format <ron|json> | --ron | --json] [--out <path>]\n",
        "\n",
        "Exit codes:\n",
        "  0    success\n",
        "  162  snapshot/store verification failed\n",
        "  163  audit or diff compliance gate violation\n",
        "  164  IO, argument, missing target, or format error"
    )
}

/// 分发并执行 `mod-sandbox-audit-store` 子命令。
pub fn run_mod_sandbox_audit_store_subcommand(args: &[String]) -> Result<String, HubError> {
    let fallback_fmt = detect_requested_format(args);
    let Some((action, rest)) = args.split_first() else {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_ACTION",
            "missing action (expected inspect|verify|diff|audit|rollback|recover|export)",
            fallback_fmt,
        ));
    };

    match action.as_str() {
        "-h" | "--help" | "help" => Ok(mod_sandbox_audit_store_usage_text().to_owned()),
        "inspect" => {
            let opts = parse_inspect_args(rest)?;
            let report = inspect_mod_sandbox_audit_store_cli(&opts)?;
            let rendered = render_inspect_report(&report, opts.format);
            maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            Ok(rendered)
        }
        "verify" => {
            let opts = parse_verify_args(rest)?;
            let report = verify_mod_sandbox_audit_store_cli(&opts)?;
            let rendered = render_verify_report(&report, opts.format);
            maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            if report.passed {
                Ok(rendered)
            } else {
                Err(HubError::ModSandboxAuditStoreVerifyFailed {
                    code: "MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED",
                    report: rendered,
                })
            }
        }
        "diff" => {
            let opts = parse_diff_args(rest)?;
            let report = diff_mod_sandbox_audit_store_cli(&opts)?;
            let rendered = render_diff_report(&report, opts.format);
            maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            if report.passed {
                Ok(rendered)
            } else {
                Err(HubError::ModSandboxAuditStoreAuditViolation {
                    code: "MOD_SANDBOX_AUDIT_STORE_DIFF_VIOLATION",
                    report: rendered,
                })
            }
        }
        "audit" => {
            let opts = parse_audit_args(rest)?;
            let report = audit_mod_sandbox_audit_store_cli(&opts)?;
            let rendered = render_audit_report(&report, opts.format);
            maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            if report.passed {
                Ok(rendered)
            } else {
                Err(HubError::ModSandboxAuditStoreAuditViolation {
                    code: "MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION",
                    report: rendered,
                })
            }
        }
        "rollback" => {
            let opts = parse_rollback_args(rest)?;
            let report = rollback_mod_sandbox_audit_store_cli(&opts)?;
            let rendered = render_rollback_report(&report, opts.format);
            maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            Ok(rendered)
        }
        "recover" => {
            let opts = parse_recover_args(rest)?;
            let report = recover_mod_sandbox_audit_store_cli(&opts)?;
            let rendered = render_recover_report(&report, opts.format);
            maybe_write_out(opts.out_path.as_deref(), &rendered, opts.format)?;
            Ok(rendered)
        }
        "export" => {
            let opts = parse_export_args(rest)?;
            export_mod_sandbox_audit_store_cli(&opts)
        }
        other => Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "UNKNOWN_ACTION",
            &format!(
                "unknown action `{other}` (expected inspect|verify|diff|audit|rollback|recover|export)"
            ),
            fallback_fmt,
        )),
    }
}

fn detect_requested_format(args: &[String]) -> ModSandboxAuditStoreOutputFormat {
    let mut i = 0usize;
    let mut fmt = ModSandboxAuditStoreOutputFormat::Text;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => fmt = ModSandboxAuditStoreOutputFormat::Json,
            "--ron" => fmt = ModSandboxAuditStoreOutputFormat::Ron,
            "--format" | "--export-format" => {
                if let Some(val) = args.get(i + 1) {
                    if let Ok(parsed) = ModSandboxAuditStoreOutputFormat::parse(val) {
                        fmt = parsed;
                    }
                    i += 1;
                }
            }
            arg => {
                if let Some(val) = arg
                    .strip_prefix("--format=")
                    .or_else(|| arg.strip_prefix("--export-format="))
                    && let Ok(parsed) = ModSandboxAuditStoreOutputFormat::parse(val)
                {
                    fmt = parsed;
                }
            }
        }
        i += 1;
    }
    fmt
}

fn next_arg_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> Result<&'a str, HubError> {
    *idx += 1;
    args.get(*idx).map(String::as_str).ok_or_else(|| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_FLAG_VALUE",
            &format!("flag `{flag}` requires a value"),
            fmt,
        )
    })
}

fn parse_u64_arg(
    raw: &str,
    flag: &str,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_INTEGER",
            &format!("invalid u64 `{raw}` for `{flag}`"),
            fmt,
        )
    })
}

fn parse_usize_arg(
    raw: &str,
    flag: &str,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_INTEGER",
            &format!("invalid usize `{raw}` for `{flag}`"),
            fmt,
        )
    })
}

fn parse_u32_arg(
    raw: &str,
    flag: &str,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> Result<u32, HubError> {
    raw.parse::<u32>().map_err(|_| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_INTEGER",
            &format!("invalid u32 `{raw}` for `{flag}`"),
            fmt,
        )
    })
}

fn parse_format_arg(
    raw: &str,
    fmt: ModSandboxAuditStoreOutputFormat,
) -> Result<ModSandboxAuditStoreOutputFormat, HubError> {
    ModSandboxAuditStoreOutputFormat::parse(raw).map_err(|err| {
        make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_FORMAT",
            &err,
            fmt,
        )
    })
}

fn parse_inspect_args(args: &[String]) -> Result<ModSandboxAuditStoreInspectOptions, HubError> {
    let fallback_fmt = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut format = ModSandboxAuditStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    fallback_fmt,
                )?));
            }
            "--json" => format = ModSandboxAuditStoreOutputFormat::Json,
            "--ron" => format = ModSandboxAuditStoreOutputFormat::Ron,
            "--format" => {
                let raw = next_arg_value(args, &mut i, "--format", fallback_fmt)?;
                format = parse_format_arg(raw, fallback_fmt)?;
            }
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    fallback_fmt,
                )?));
            }
            _ if arg.starts_with("--store=") => {
                store_dir = Some(PathBuf::from(&arg["--store=".len()..]));
            }
            _ if arg.starts_with("--format=") => {
                format = parse_format_arg(&arg["--format=".len()..], fallback_fmt)?;
            }
            _ if arg.starts_with("--out=") => {
                out_path = Some(PathBuf::from(&arg["--out=".len()..]));
            }
            _ if arg.starts_with('-') => {
                return Err(make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "UNKNOWN_FLAG",
                    &format!("unknown flag `{arg}` for inspect"),
                    fallback_fmt,
                ));
            }
            pos => {
                if store_dir.is_none() {
                    store_dir = Some(PathBuf::from(pos));
                } else {
                    return Err(make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "UNEXPECTED_ARGUMENT",
                        &format!("unexpected positional argument `{pos}` for inspect"),
                        fallback_fmt,
                    ));
                }
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_STORE_DIR",
            "inspect requires <store_dir> or --store <store_dir>",
            fallback_fmt,
        ));
    };

    Ok(ModSandboxAuditStoreInspectOptions {
        store_dir,
        format,
        out_path,
    })
}

fn parse_verify_args(args: &[String]) -> Result<ModSandboxAuditStoreVerifyOptions, HubError> {
    let fallback_fmt = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut format = ModSandboxAuditStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    fallback_fmt,
                )?));
            }
            "--strict" => strict = true,
            "--seq" => {
                let raw = next_arg_value(args, &mut i, "--seq", fallback_fmt)?;
                target_seq = Some(parse_u64_arg(raw, "--seq", fallback_fmt)?);
            }
            "--json" => format = ModSandboxAuditStoreOutputFormat::Json,
            "--ron" => format = ModSandboxAuditStoreOutputFormat::Ron,
            "--format" => {
                let raw = next_arg_value(args, &mut i, "--format", fallback_fmt)?;
                format = parse_format_arg(raw, fallback_fmt)?;
            }
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    fallback_fmt,
                )?));
            }
            _ if arg.starts_with("--store=") => {
                store_dir = Some(PathBuf::from(&arg["--store=".len()..]));
            }
            _ if arg.starts_with("--seq=") => {
                target_seq = Some(parse_u64_arg(
                    &arg["--seq=".len()..],
                    "--seq",
                    fallback_fmt,
                )?);
            }
            _ if arg.starts_with("--format=") => {
                format = parse_format_arg(&arg["--format=".len()..], fallback_fmt)?;
            }
            _ if arg.starts_with("--out=") => {
                out_path = Some(PathBuf::from(&arg["--out=".len()..]));
            }
            _ if arg.starts_with('-') => {
                return Err(make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "UNKNOWN_FLAG",
                    &format!("unknown flag `{arg}` for verify"),
                    fallback_fmt,
                ));
            }
            pos => {
                if store_dir.is_none() {
                    store_dir = Some(PathBuf::from(pos));
                } else {
                    return Err(make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "UNEXPECTED_ARGUMENT",
                        &format!("unexpected positional argument `{pos}` for verify"),
                        fallback_fmt,
                    ));
                }
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_STORE_DIR",
            "verify requires <store_dir> or --store <store_dir>",
            fallback_fmt,
        ));
    };

    Ok(ModSandboxAuditStoreVerifyOptions {
        store_dir,
        strict,
        target_seq,
        format,
        out_path,
    })
}

fn parse_diff_args(args: &[String]) -> Result<ModSandboxAuditStoreDiffOptions, HubError> {
    let fallback_fmt = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut from_file: Option<PathBuf> = None;
    let mut to_file: Option<PathBuf> = None;
    let mut fail_on_change = false;
    let mut fail_on_policy_change = false;
    let mut fail_on_newly_blocked = false;
    let mut fail_on_newly_warned = false;
    let mut format = ModSandboxAuditStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    fallback_fmt,
                )?));
            }
            "--from-seq" => {
                let raw = next_arg_value(args, &mut i, "--from-seq", fallback_fmt)?;
                from_seq = Some(parse_u64_arg(raw, "--from-seq", fallback_fmt)?);
            }
            "--to-seq" => {
                let raw = next_arg_value(args, &mut i, "--to-seq", fallback_fmt)?;
                to_seq = Some(parse_u64_arg(raw, "--to-seq", fallback_fmt)?);
            }
            "--from-file" => {
                from_file = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--from-file",
                    fallback_fmt,
                )?));
            }
            "--to-file" => {
                to_file = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--to-file",
                    fallback_fmt,
                )?));
            }
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-policy-change" => fail_on_policy_change = true,
            "--fail-on-newly-blocked" => fail_on_newly_blocked = true,
            "--fail-on-newly-warned" => fail_on_newly_warned = true,
            "--json" => format = ModSandboxAuditStoreOutputFormat::Json,
            "--ron" => format = ModSandboxAuditStoreOutputFormat::Ron,
            "--format" => {
                let raw = next_arg_value(args, &mut i, "--format", fallback_fmt)?;
                format = parse_format_arg(raw, fallback_fmt)?;
            }
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    fallback_fmt,
                )?));
            }
            _ if arg.starts_with("--store=") => {
                store_dir = Some(PathBuf::from(&arg["--store=".len()..]));
            }
            _ if arg.starts_with("--from-seq=") => {
                from_seq = Some(parse_u64_arg(
                    &arg["--from-seq=".len()..],
                    "--from-seq",
                    fallback_fmt,
                )?);
            }
            _ if arg.starts_with("--to-seq=") => {
                to_seq = Some(parse_u64_arg(
                    &arg["--to-seq=".len()..],
                    "--to-seq",
                    fallback_fmt,
                )?);
            }
            _ if arg.starts_with("--from-file=") => {
                from_file = Some(PathBuf::from(&arg["--from-file=".len()..]));
            }
            _ if arg.starts_with("--to-file=") => {
                to_file = Some(PathBuf::from(&arg["--to-file=".len()..]));
            }
            _ if arg.starts_with("--format=") => {
                format = parse_format_arg(&arg["--format=".len()..], fallback_fmt)?;
            }
            _ if arg.starts_with("--out=") => {
                out_path = Some(PathBuf::from(&arg["--out=".len()..]));
            }
            _ if arg.starts_with('-') => {
                return Err(make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "UNKNOWN_FLAG",
                    &format!("unknown flag `{arg}` for diff"),
                    fallback_fmt,
                ));
            }
            pos => {
                if store_dir.is_none() {
                    store_dir = Some(PathBuf::from(pos));
                } else {
                    return Err(make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "UNEXPECTED_ARGUMENT",
                        &format!("unexpected positional argument `{pos}` for diff"),
                        fallback_fmt,
                    ));
                }
            }
        }
        i += 1;
    }

    let target = match (from_file, to_file, store_dir, from_seq, to_seq) {
        (Some(ff), Some(tf), _, None, None) => ModSandboxAuditStoreDiffTarget::SnapshotFiles {
            from_file: ff,
            to_file: tf,
        },
        (None, None, Some(sd), Some(fs), Some(ts)) => {
            ModSandboxAuditStoreDiffTarget::HistorySequences {
                store_dir: sd,
                from_seq: fs,
                to_seq: ts,
            }
        }
        _ => {
            return Err(make_hub_error(
                EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                "INVALID_DIFF_TARGET",
                "diff requires either (<store_dir> --from-seq <n> --to-seq <n>) or (--from-file <path> --to-file <path>)",
                fallback_fmt,
            ));
        }
    };

    Ok(ModSandboxAuditStoreDiffOptions {
        target,
        fail_on_change,
        fail_on_policy_change,
        fail_on_newly_blocked,
        fail_on_newly_warned,
        format,
        out_path,
    })
}

fn parse_audit_args(args: &[String]) -> Result<ModSandboxAuditStoreAuditOptions, HubError> {
    let fallback_fmt = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut target_seq: Option<u64> = None;
    let mut file_path: Option<PathBuf> = None;
    let mut max_blocked_mods: usize = 0;
    let mut max_warned_mods: Option<usize> = None;
    let mut disallow_quarantine_files = true;
    let mut require_preset: Option<ModSandboxAuditPolicyPreset> = None;
    let mut require_content_digest = false;
    let mut max_peak_file_count_bps: Option<u32> = None;
    let mut max_peak_total_bytes_bps: Option<u32> = None;
    let mut max_peak_override_ratio_bps: Option<u32> = None;
    let mut format = ModSandboxAuditStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    fallback_fmt,
                )?));
            }
            "--file" => {
                file_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--file",
                    fallback_fmt,
                )?));
            }
            "--seq" => {
                let raw = next_arg_value(args, &mut i, "--seq", fallback_fmt)?;
                target_seq = Some(parse_u64_arg(raw, "--seq", fallback_fmt)?);
            }
            "--max-blocked-mods" => {
                let raw = next_arg_value(args, &mut i, "--max-blocked-mods", fallback_fmt)?;
                max_blocked_mods = parse_usize_arg(raw, "--max-blocked-mods", fallback_fmt)?;
            }
            "--max-warned-mods" => {
                let raw = next_arg_value(args, &mut i, "--max-warned-mods", fallback_fmt)?;
                max_warned_mods = Some(parse_usize_arg(raw, "--max-warned-mods", fallback_fmt)?);
            }
            "--allow-quarantine" => disallow_quarantine_files = false,
            "--require-preset" => {
                let raw = next_arg_value(args, &mut i, "--require-preset", fallback_fmt)?;
                let preset = ModSandboxAuditPolicyPreset::parse_cli(raw).ok_or_else(|| {
                    make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "INVALID_PRESET",
                        &format!(
                            "unknown preset `{raw}` (expected Strict|Standard|Permissive|Custom)"
                        ),
                        fallback_fmt,
                    )
                })?;
                require_preset = Some(preset);
            }
            "--require-content-digest" => require_content_digest = true,
            "--max-peak-file-count-bps" => {
                let raw = next_arg_value(args, &mut i, "--max-peak-file-count-bps", fallback_fmt)?;
                max_peak_file_count_bps = Some(parse_u32_arg(
                    raw,
                    "--max-peak-file-count-bps",
                    fallback_fmt,
                )?);
            }
            "--max-peak-total-bytes-bps" => {
                let raw = next_arg_value(args, &mut i, "--max-peak-total-bytes-bps", fallback_fmt)?;
                max_peak_total_bytes_bps = Some(parse_u32_arg(
                    raw,
                    "--max-peak-total-bytes-bps",
                    fallback_fmt,
                )?);
            }
            "--max-peak-override-ratio-bps" => {
                let raw =
                    next_arg_value(args, &mut i, "--max-peak-override-ratio-bps", fallback_fmt)?;
                max_peak_override_ratio_bps = Some(parse_u32_arg(
                    raw,
                    "--max-peak-override-ratio-bps",
                    fallback_fmt,
                )?);
            }
            "--json" => format = ModSandboxAuditStoreOutputFormat::Json,
            "--ron" => format = ModSandboxAuditStoreOutputFormat::Ron,
            "--format" => {
                let raw = next_arg_value(args, &mut i, "--format", fallback_fmt)?;
                format = parse_format_arg(raw, fallback_fmt)?;
            }
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    fallback_fmt,
                )?));
            }
            _ if arg.starts_with("--store=") => {
                store_dir = Some(PathBuf::from(&arg["--store=".len()..]));
            }
            _ if arg.starts_with("--file=") => {
                file_path = Some(PathBuf::from(&arg["--file=".len()..]));
            }
            _ if arg.starts_with("--seq=") => {
                target_seq = Some(parse_u64_arg(
                    &arg["--seq=".len()..],
                    "--seq",
                    fallback_fmt,
                )?);
            }
            _ if arg.starts_with("--max-blocked-mods=") => {
                max_blocked_mods = parse_usize_arg(
                    &arg["--max-blocked-mods=".len()..],
                    "--max-blocked-mods",
                    fallback_fmt,
                )?;
            }
            _ if arg.starts_with("--max-warned-mods=") => {
                max_warned_mods = Some(parse_usize_arg(
                    &arg["--max-warned-mods=".len()..],
                    "--max-warned-mods",
                    fallback_fmt,
                )?);
            }
            _ if arg.starts_with("--require-preset=") => {
                let raw = &arg["--require-preset=".len()..];
                let preset = ModSandboxAuditPolicyPreset::parse_cli(raw).ok_or_else(|| {
                    make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "INVALID_PRESET",
                        &format!(
                            "unknown preset `{raw}` (expected Strict|Standard|Permissive|Custom)"
                        ),
                        fallback_fmt,
                    )
                })?;
                require_preset = Some(preset);
            }
            _ if arg.starts_with("--max-peak-file-count-bps=") => {
                max_peak_file_count_bps = Some(parse_u32_arg(
                    &arg["--max-peak-file-count-bps=".len()..],
                    "--max-peak-file-count-bps",
                    fallback_fmt,
                )?);
            }
            _ if arg.starts_with("--max-peak-total-bytes-bps=") => {
                max_peak_total_bytes_bps = Some(parse_u32_arg(
                    &arg["--max-peak-total-bytes-bps=".len()..],
                    "--max-peak-total-bytes-bps",
                    fallback_fmt,
                )?);
            }
            _ if arg.starts_with("--max-peak-override-ratio-bps=") => {
                max_peak_override_ratio_bps = Some(parse_u32_arg(
                    &arg["--max-peak-override-ratio-bps=".len()..],
                    "--max-peak-override-ratio-bps",
                    fallback_fmt,
                )?);
            }
            _ if arg.starts_with("--format=") => {
                format = parse_format_arg(&arg["--format=".len()..], fallback_fmt)?;
            }
            _ if arg.starts_with("--out=") => {
                out_path = Some(PathBuf::from(&arg["--out=".len()..]));
            }
            _ if arg.starts_with('-') => {
                return Err(make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "UNKNOWN_FLAG",
                    &format!("unknown flag `{arg}` for audit"),
                    fallback_fmt,
                ));
            }
            pos => {
                if store_dir.is_none() {
                    store_dir = Some(PathBuf::from(pos));
                } else {
                    return Err(make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "UNEXPECTED_ARGUMENT",
                        &format!("unexpected positional argument `{pos}` for audit"),
                        fallback_fmt,
                    ));
                }
            }
        }
        i += 1;
    }

    if store_dir.is_none() && file_path.is_none() {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_AUDIT_TARGET",
            "audit requires <store_dir>, --store <store_dir>, or --file <path>",
            fallback_fmt,
        ));
    }

    Ok(ModSandboxAuditStoreAuditOptions {
        store_dir,
        target_seq,
        file_path,
        max_blocked_mods,
        max_warned_mods,
        disallow_quarantine_files,
        require_preset,
        require_content_digest,
        max_peak_file_count_bps,
        max_peak_total_bytes_bps,
        max_peak_override_ratio_bps,
        format,
        out_path,
    })
}

fn parse_rollback_args(args: &[String]) -> Result<ModSandboxAuditStoreRollbackOptions, HubError> {
    let fallback_fmt = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut to_seq: Option<u64> = None;
    let mut dry_run = false;
    let mut format = ModSandboxAuditStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    fallback_fmt,
                )?));
            }
            "--to-seq" | "--seq" => {
                let raw = next_arg_value(args, &mut i, arg, fallback_fmt)?;
                to_seq = Some(parse_u64_arg(raw, arg, fallback_fmt)?);
            }
            "--dry-run" => dry_run = true,
            "--json" => format = ModSandboxAuditStoreOutputFormat::Json,
            "--ron" => format = ModSandboxAuditStoreOutputFormat::Ron,
            "--format" => {
                let raw = next_arg_value(args, &mut i, "--format", fallback_fmt)?;
                format = parse_format_arg(raw, fallback_fmt)?;
            }
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    fallback_fmt,
                )?));
            }
            _ if arg.starts_with("--store=") => {
                store_dir = Some(PathBuf::from(&arg["--store=".len()..]));
            }
            _ if arg.starts_with("--to-seq=") => {
                to_seq = Some(parse_u64_arg(
                    &arg["--to-seq=".len()..],
                    "--to-seq",
                    fallback_fmt,
                )?);
            }
            _ if arg.starts_with("--seq=") => {
                to_seq = Some(parse_u64_arg(
                    &arg["--seq=".len()..],
                    "--seq",
                    fallback_fmt,
                )?);
            }
            _ if arg.starts_with("--format=") => {
                format = parse_format_arg(&arg["--format=".len()..], fallback_fmt)?;
            }
            _ if arg.starts_with("--out=") => {
                out_path = Some(PathBuf::from(&arg["--out=".len()..]));
            }
            _ if arg.starts_with('-') => {
                return Err(make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "UNKNOWN_FLAG",
                    &format!("unknown flag `{arg}` for rollback"),
                    fallback_fmt,
                ));
            }
            pos => {
                if store_dir.is_none() {
                    store_dir = Some(PathBuf::from(pos));
                } else {
                    return Err(make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "UNEXPECTED_ARGUMENT",
                        &format!("unexpected positional argument `{pos}` for rollback"),
                        fallback_fmt,
                    ));
                }
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_STORE_DIR",
            "rollback requires <store_dir> or --store <store_dir>",
            fallback_fmt,
        ));
    };
    let Some(to_seq) = to_seq else {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_TO_SEQ",
            "rollback requires --to-seq <n>",
            fallback_fmt,
        ));
    };

    Ok(ModSandboxAuditStoreRollbackOptions {
        store_dir,
        to_seq,
        dry_run,
        format,
        out_path,
    })
}

fn parse_recover_args(args: &[String]) -> Result<ModSandboxAuditStoreRecoverOptions, HubError> {
    let fallback_fmt = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut max_quarantine_files = MOD_SANDBOX_AUDIT_DEFAULT_MAX_QUARANTINE;
    let mut dry_run = false;
    let mut format = ModSandboxAuditStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    fallback_fmt,
                )?));
            }
            "--max-quarantine" => {
                let raw = next_arg_value(args, &mut i, "--max-quarantine", fallback_fmt)?;
                max_quarantine_files = parse_usize_arg(raw, "--max-quarantine", fallback_fmt)?;
            }
            "--dry-run" => dry_run = true,
            "--json" => format = ModSandboxAuditStoreOutputFormat::Json,
            "--ron" => format = ModSandboxAuditStoreOutputFormat::Ron,
            "--format" => {
                let raw = next_arg_value(args, &mut i, "--format", fallback_fmt)?;
                format = parse_format_arg(raw, fallback_fmt)?;
            }
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    fallback_fmt,
                )?));
            }
            _ if arg.starts_with("--store=") => {
                store_dir = Some(PathBuf::from(&arg["--store=".len()..]));
            }
            _ if arg.starts_with("--max-quarantine=") => {
                max_quarantine_files = parse_usize_arg(
                    &arg["--max-quarantine=".len()..],
                    "--max-quarantine",
                    fallback_fmt,
                )?;
            }
            _ if arg.starts_with("--format=") => {
                format = parse_format_arg(&arg["--format=".len()..], fallback_fmt)?;
            }
            _ if arg.starts_with("--out=") => {
                out_path = Some(PathBuf::from(&arg["--out=".len()..]));
            }
            _ if arg.starts_with('-') => {
                return Err(make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "UNKNOWN_FLAG",
                    &format!("unknown flag `{arg}` for recover"),
                    fallback_fmt,
                ));
            }
            pos => {
                if store_dir.is_none() {
                    store_dir = Some(PathBuf::from(pos));
                } else {
                    return Err(make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "UNEXPECTED_ARGUMENT",
                        &format!("unexpected positional argument `{pos}` for recover"),
                        fallback_fmt,
                    ));
                }
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_STORE_DIR",
            "recover requires <store_dir> or --store <store_dir>",
            fallback_fmt,
        ));
    };

    Ok(ModSandboxAuditStoreRecoverOptions {
        store_dir,
        max_quarantine_files,
        dry_run,
        format,
        out_path,
    })
}

fn parse_export_args(args: &[String]) -> Result<ModSandboxAuditStoreExportOptions, HubError> {
    let fallback_fmt = detect_requested_format(args);
    let mut store_dir: Option<PathBuf> = None;
    let mut target_seq: Option<u64> = None;
    let mut file_path: Option<PathBuf> = None;
    let mut export_format = ModSandboxAuditStoreExportFormat::Ron;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    fallback_fmt,
                )?));
            }
            "--file" => {
                file_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--file",
                    fallback_fmt,
                )?));
            }
            "--seq" => {
                let raw = next_arg_value(args, &mut i, "--seq", fallback_fmt)?;
                target_seq = Some(parse_u64_arg(raw, "--seq", fallback_fmt)?);
            }
            "--ron" => export_format = ModSandboxAuditStoreExportFormat::Ron,
            "--json" => export_format = ModSandboxAuditStoreExportFormat::Json,
            "--export-format" | "--format" => {
                let raw = next_arg_value(args, &mut i, arg, fallback_fmt)?;
                export_format = ModSandboxAuditStoreExportFormat::parse(raw).map_err(|err| {
                    make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "INVALID_EXPORT_FORMAT",
                        &err,
                        fallback_fmt,
                    )
                })?;
            }
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    fallback_fmt,
                )?));
            }
            _ if arg.starts_with("--store=") => {
                store_dir = Some(PathBuf::from(&arg["--store=".len()..]));
            }
            _ if arg.starts_with("--file=") => {
                file_path = Some(PathBuf::from(&arg["--file=".len()..]));
            }
            _ if arg.starts_with("--seq=") => {
                target_seq = Some(parse_u64_arg(
                    &arg["--seq=".len()..],
                    "--seq",
                    fallback_fmt,
                )?);
            }
            _ if arg.starts_with("--export-format=") => {
                let raw = &arg["--export-format=".len()..];
                export_format = ModSandboxAuditStoreExportFormat::parse(raw).map_err(|err| {
                    make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "INVALID_EXPORT_FORMAT",
                        &err,
                        fallback_fmt,
                    )
                })?;
            }
            _ if arg.starts_with("--format=") => {
                let raw = &arg["--format=".len()..];
                export_format = ModSandboxAuditStoreExportFormat::parse(raw).map_err(|err| {
                    make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "INVALID_EXPORT_FORMAT",
                        &err,
                        fallback_fmt,
                    )
                })?;
            }
            _ if arg.starts_with("--out=") => {
                out_path = Some(PathBuf::from(&arg["--out=".len()..]));
            }
            _ if arg.starts_with('-') => {
                return Err(make_hub_error(
                    EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                    "UNKNOWN_FLAG",
                    &format!("unknown flag `{arg}` for export"),
                    fallback_fmt,
                ));
            }
            pos => {
                if store_dir.is_none() {
                    store_dir = Some(PathBuf::from(pos));
                } else {
                    return Err(make_hub_error(
                        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
                        "UNEXPECTED_ARGUMENT",
                        &format!("unexpected positional argument `{pos}` for export"),
                        fallback_fmt,
                    ));
                }
            }
        }
        i += 1;
    }

    if store_dir.is_none() && file_path.is_none() {
        return Err(make_hub_error(
            EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_EXPORT_TARGET",
            "export requires <store_dir>, --store <store_dir>, or --file <path>",
            fallback_fmt,
        ));
    }

    Ok(ModSandboxAuditStoreExportOptions {
        store_dir,
        target_seq,
        file_path,
        export_format,
        out_path,
    })
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(tag: &str) -> String {
        blake3_hex(tag.as_bytes())
    }

    fn make_entry(
        policy: &ModSandboxAuditPolicyRecord,
        mod_id: &str,
        verdict: ModSandboxAuditVerdictKind,
        file_count: u64,
        total_bytes: u64,
    ) -> ModSandboxAuditLedgerEntryRecord {
        let util = ModSandboxAuditQuotaMetrics::from_counts(
            policy,
            file_count,
            total_bytes,
            total_bytes / 2,
            3,
            file_count / 4,
        );
        let (warning_count, block_count, violations) = match verdict {
            ModSandboxAuditVerdictKind::Pass => (0, 0, BTreeMap::new()),
            ModSandboxAuditVerdictKind::Warn => {
                let mut map = BTreeMap::new();
                map.insert(String::from("quota_warning"), 1);
                (1, 0, map)
            }
            ModSandboxAuditVerdictKind::Block => {
                let mut map = BTreeMap::new();
                map.insert(String::from("denied_extension"), 2);
                (0, 2, map)
            }
        };
        ModSandboxAuditLedgerEntryRecord::new(
            mod_id,
            ModSandboxAuditPackageKind::FullBundle,
            verdict,
            util,
            warning_count,
            block_count,
            violations,
            sample_digest(mod_id),
        )
        .expect("valid entry")
    }

    #[test]
    fn snapshot_ron_and_json_roundtrip_is_deterministic_and_byte_exact() {
        let policy = ModSandboxAuditPolicyRecord::strict();
        let e1 = make_entry(
            &policy,
            "alpha.pack",
            ModSandboxAuditVerdictKind::Pass,
            40,
            4096,
        );
        let e2 = make_entry(
            &policy,
            "beta.pack",
            ModSandboxAuditVerdictKind::Warn,
            200,
            65536,
        );

        let snap_a =
            ModSandboxAuditSnapshotRecord::new(1, policy.clone(), vec![e2.clone(), e1.clone()])
                .expect("build snap_a");
        let snap_b =
            ModSandboxAuditSnapshotRecord::new(1, policy, vec![e1, e2]).expect("build snap_b");
        assert_eq!(snap_a, snap_b);

        let ron_a = serialize_mod_sandbox_audit_snapshot_to_canonical_ron(&snap_a).expect("ron");
        let ron_b = serialize_mod_sandbox_audit_snapshot_to_canonical_ron(&snap_b).expect("ron");
        assert_eq!(ron_a, ron_b);
        assert!(ron_a.ends_with('\n') && !ron_a.contains("\r\n"));

        let parsed_ron = parse_mod_sandbox_audit_snapshot_from_ron(&ron_a).expect("parse ron");
        parsed_ron.validate().expect("validate parsed ron");
        assert_eq!(parsed_ron, snap_a);

        let json_a = serialize_mod_sandbox_audit_snapshot_to_canonical_json(&snap_a).expect("json");
        assert!(json_a.ends_with('\n') && !json_a.contains("\r\n"));
        let parsed_json = parse_mod_sandbox_audit_snapshot_from_json(&json_a).expect("parse json");
        parsed_json.validate().expect("validate parsed json");
        assert_eq!(parsed_json, snap_a);
    }

    #[test]
    fn diff_detects_policy_change_and_newly_blocked_mods_deterministically() {
        let p1 = ModSandboxAuditPolicyRecord::standard();
        let p2 = ModSandboxAuditPolicyRecord::strict();
        let s1 = ModSandboxAuditSnapshotRecord::new(
            1,
            p1.clone(),
            vec![make_entry(
                &p1,
                "core.audio",
                ModSandboxAuditVerdictKind::Pass,
                10,
                1024,
            )],
        )
        .expect("s1");
        let s2 = ModSandboxAuditSnapshotRecord::new(
            2,
            p2.clone(),
            vec![
                make_entry(
                    &p2,
                    "core.audio",
                    ModSandboxAuditVerdictKind::Warn,
                    20,
                    4096,
                ),
                make_entry(&p2, "rogue.mod", ModSandboxAuditVerdictKind::Block, 5, 2048),
            ],
        )
        .expect("s2");

        let diff_a = compute_mod_sandbox_audit_snapshot_diff(&s1, &s2).expect("diff_a");
        let diff_b = compute_mod_sandbox_audit_snapshot_diff(&s1, &s2).expect("diff_b");
        assert_eq!(diff_a, diff_b);
        assert!(diff_a.policy_changed);
        assert!(diff_a.newly_blocked_mods.contains("rogue.mod"));
        assert!(diff_a.newly_warned_mods.contains("core.audio"));
        assert_eq!(diff_a.added_count, 1);
        assert_eq!(diff_a.modified_count, 1);
        assert_eq!(diff_a.aggregate_delta.blocked_mod_count_delta, 1);
        assert_eq!(diff_a.diff_blake3_hex.len(), 64);
    }

    #[test]
    fn tampered_digest_fails_validation() {
        let policy = ModSandboxAuditPolicyRecord::standard();
        let mut snap = ModSandboxAuditSnapshotRecord::new(1, policy, Vec::new()).expect("snap");
        snap.content_blake3_hex = "0".repeat(64);
        let err = snap.validate().expect_err("tampered digest must fail");
        assert!(err.contains("content_blake3_hex"), "err={err}");
    }

    #[test]
    fn history_file_name_roundtrips() {
        let name = mod_sandbox_audit_history_file_name(42);
        assert_eq!(name, "seq_00000000000000000042.sandbox_audit.ron");
        assert_eq!(parse_mod_sandbox_audit_history_sequence(&name), Some(42));
        assert_eq!(
            parse_mod_sandbox_audit_history_sequence("seq_00000000000000000000.sandbox_audit.ron"),
            None
        );
    }
}

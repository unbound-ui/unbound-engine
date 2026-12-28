//! 确定性多源虚拟挂载层叠覆盖冲突仲裁器。
//!
//! 本模块作为 `crates/unbound-engine-assets` 中多源资产挂载（Base / DLC / Mod / Hotfix）
//! 的单一权威事实源（SSOT），在纯整数与规范化逻辑路径域内完成：
//! - 逻辑路径安全校验与大小写规范化（拒绝空路径、绝对路径、反斜杠、空段与 `..` 穿越）；
//! - 与注册顺序无关的确定性优先级覆盖与平局打破（`priority DESC, mount_id DESC`）；
//! - 墓碑（`MountEntryKind::Tombstone`）遮蔽语义，防止低优先级旧资产穿透复活；
//! - 全量冲突审计列表、容量硬上限防护、域隔离 BLAKE3 `state_hash()` 与 PIE 零残留隔离。

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

/// `AssetMountOverrideResolver::state_hash` 使用的固定 BLAKE3 域分隔前缀。
pub const ASSET_MOUNT_OVERRIDE_RESOLVER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.assets.asset_mount_override_resolver.v1";

/// 挂载源唯一标识（整数 ID，用于在同优先级下作为确定性平局打破依据）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MountSourceId(pub u32);

impl fmt::Display for MountSourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// 挂载源中单个逻辑路径暴露的条目类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MountEntryKind {
    /// 实体资产条目，携带 32 字节内容摘要与字节大小。
    Asset {
        content_hash: [u8; 32],
        size_bytes: u64,
    },
    /// 显式屏蔽墓碑（Whiteout / Tombstone），用于遮蔽低优先级挂载源中的同路径旧资产。
    Tombstone,
}

impl MountEntryKind {
    const fn as_tag(self) -> u8 {
        match self {
            Self::Asset { .. } => 0,
            Self::Tombstone => 1,
        }
    }
}

/// 挂载源元数据规格。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSourceSpec {
    /// 挂载源唯一标识。
    pub mount_id: MountSourceId,
    /// 数值越大优先级越高（如 Base=100, DLC=200, Mod=300, Hotfix=400）。
    pub priority: u32,
    /// 是否参与当前解析与冲突审计。
    pub enabled: bool,
}

/// 仲裁器容量硬上限配置（防止恶意或异常输入导致无界内存增长）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountResolverConfig {
    /// 允许注册的最大挂载源数量（必须大于 0）。
    pub max_mounts: usize,
    /// 单个挂载源允许注册的最大逻辑路径条目数（必须大于 0）。
    pub max_entries_per_mount: usize,
}

/// 逻辑路径在多源层叠仲裁后的最终解析结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedAssetMount {
    /// 规范化后的逻辑路径（小写、以 `/` 分隔的相对路径）。
    pub logical_path: String,
    /// 胜出挂载源标识。
    pub winner_mount: MountSourceId,
    /// 胜出挂载源的优先级。
    pub winner_priority: u32,
    /// 胜出层的条目类型（实资产或墓碑）。
    pub kind: MountEntryKind,
    /// 全部被胜出层遮蔽的已启用低序挂载源（按 `(priority DESC, mount_id DESC)` 确定性排列）。
    pub shadowed_mounts: Vec<MountSourceId>,
}

/// 多源虚拟挂载层叠覆盖仲裁器的错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountOverrideError {
    /// 配置参数非法（例如容量上限为 0）。
    InvalidConfig(&'static str),
    /// 逻辑路径未通过安全校验或格式非法。
    InvalidLogicalPath(&'static str),
    /// 目标挂载源未注册。
    MountNotFound(MountSourceId),
    /// 超过配置的挂载源或单源条目数量硬上限。
    CapacityExceeded,
}

impl fmt::Display for MountOverrideError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "invalid mount resolver config: {reason}"),
            Self::InvalidLogicalPath(reason) => write!(f, "invalid logical asset path: {reason}"),
            Self::MountNotFound(mount_id) => write!(f, "mount source {mount_id} not found"),
            Self::CapacityExceeded => write!(f, "mount resolver capacity limit exceeded"),
        }
    }
}

impl Error for MountOverrideError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MountSourceRecord {
    priority: u32,
    enabled: bool,
    entries: BTreeMap<String, MountEntryKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MountOverrideResolverSnapshot {
    mounts: BTreeMap<MountSourceId, MountSourceRecord>,
}

/// 确定性多源虚拟挂载层叠覆盖冲突仲裁器。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetMountOverrideResolver {
    config: MountResolverConfig,
    mounts: BTreeMap<MountSourceId, MountSourceRecord>,
    pie_snapshot: Option<MountOverrideResolverSnapshot>,
}

impl AssetMountOverrideResolver {
    /// 使用指定容量配置创建新的仲裁器实例。
    pub fn new(config: MountResolverConfig) -> Result<Self, MountOverrideError> {
        if config.max_mounts == 0 {
            return Err(MountOverrideError::InvalidConfig(
                "max_mounts must be greater than zero",
            ));
        }
        if config.max_entries_per_mount == 0 {
            return Err(MountOverrideError::InvalidConfig(
                "max_entries_per_mount must be greater than zero",
            ));
        }
        Ok(Self {
            config,
            mounts: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// 返回不可变容量配置。
    #[must_use]
    pub const fn config(&self) -> &MountResolverConfig {
        &self.config
    }

    /// 返回当前已注册的挂载源总数（包含已禁用挂载源）。
    #[must_use]
    pub fn mount_count(&self) -> usize {
        self.mounts.len()
    }

    /// 返回指定挂载源中已注册的逻辑路径条目数量。
    #[must_use]
    pub fn entry_count(&self, mount_id: MountSourceId) -> Option<usize> {
        self.mounts
            .get(&mount_id)
            .map(|record| record.entries.len())
    }

    /// 注册新挂载源或更新已有挂载源的优先级与启用状态（更新时保留已注册条目）。
    pub fn upsert_mount(&mut self, spec: MountSourceSpec) -> Result<(), MountOverrideError> {
        if let Some(existing) = self.mounts.get_mut(&spec.mount_id) {
            existing.priority = spec.priority;
            existing.enabled = spec.enabled;
            return Ok(());
        }
        if self.mounts.len() >= self.config.max_mounts {
            return Err(MountOverrideError::CapacityExceeded);
        }
        self.mounts.insert(
            spec.mount_id,
            MountSourceRecord {
                priority: spec.priority,
                enabled: spec.enabled,
                entries: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// 切换已注册挂载源的启用状态。
    pub fn set_mount_enabled(
        &mut self,
        mount_id: MountSourceId,
        enabled: bool,
    ) -> Result<(), MountOverrideError> {
        let Some(record) = self.mounts.get_mut(&mount_id) else {
            return Err(MountOverrideError::MountNotFound(mount_id));
        };
        record.enabled = enabled;
        Ok(())
    }

    /// 在指定挂载源下注册或覆盖一个规范化逻辑路径条目。
    pub fn register_entry(
        &mut self,
        mount_id: MountSourceId,
        logical_path: &str,
        kind: MountEntryKind,
    ) -> Result<(), MountOverrideError> {
        let normalized_path = normalize_and_validate_logical_path(logical_path)?;
        let Some(record) = self.mounts.get_mut(&mount_id) else {
            return Err(MountOverrideError::MountNotFound(mount_id));
        };
        if !record.entries.contains_key(&normalized_path)
            && record.entries.len() >= self.config.max_entries_per_mount
        {
            return Err(MountOverrideError::CapacityExceeded);
        }
        record.entries.insert(normalized_path, kind);
        Ok(())
    }

    /// 按确定性优先级规则解析单个逻辑路径，返回胜出层与全部被遮蔽层。
    ///
    /// - 仅从 `enabled == true` 的挂载源中筛选候选；
    /// - 严格按 `(priority DESC, mount_id DESC)` 打破平局；
    /// - 若胜出层为 `MountEntryKind::Tombstone`，仍返回 `Some(ResolvedAssetMount)`，
    ///   以阻断低优先级旧资产穿透复活。
    pub fn resolve(
        &self,
        logical_path: &str,
    ) -> Result<Option<ResolvedAssetMount>, MountOverrideError> {
        let normalized_path = normalize_and_validate_logical_path(logical_path)?;
        Ok(self.resolve_normalized(&normalized_path))
    }

    /// 列出全部存在多源覆盖冲突（至少存在一个被遮蔽已启用层）的逻辑路径仲裁结果。
    ///
    /// 返回结果严格按 `logical_path` 字典序升序排列，与挂载和条目注册顺序无关。
    #[must_use]
    pub fn list_conflicts(&self) -> Vec<ResolvedAssetMount> {
        let mut all_paths: BTreeSet<&str> = BTreeSet::new();
        for record in self.mounts.values() {
            if record.enabled {
                for path in record.entries.keys() {
                    all_paths.insert(path.as_str());
                }
            }
        }

        let mut conflicts = Vec::new();
        for path in all_paths {
            if let Some(resolved) = self.resolve_normalized(path)
                && !resolved.shadowed_mounts.is_empty()
            {
                conflicts.push(resolved);
            }
        }
        conflicts
    }

    /// 计算当前仲裁器全量权威状态的域隔离 BLAKE3 摘要。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_MOUNT_OVERRIDE_RESOLVER_STATE_HASH_DOMAIN);

        let max_mounts = u64::try_from(self.config.max_mounts).unwrap_or(u64::MAX);
        let max_entries_per_mount =
            u64::try_from(self.config.max_entries_per_mount).unwrap_or(u64::MAX);
        hasher.update(&max_mounts.to_le_bytes());
        hasher.update(&max_entries_per_mount.to_le_bytes());

        let mount_count = u64::try_from(self.mounts.len()).unwrap_or(u64::MAX);
        hasher.update(&mount_count.to_le_bytes());

        for (&mount_id, record) in &self.mounts {
            hasher.update(&mount_id.0.to_le_bytes());
            hasher.update(&record.priority.to_le_bytes());
            hasher.update(&[u8::from(record.enabled)]);

            let entry_count = u64::try_from(record.entries.len()).unwrap_or(u64::MAX);
            hasher.update(&entry_count.to_le_bytes());

            for (path, &kind) in &record.entries {
                let path_bytes = path.as_bytes();
                let path_len = u64::try_from(path_bytes.len()).unwrap_or(u64::MAX);
                hasher.update(&path_len.to_le_bytes());
                hasher.update(path_bytes);
                hasher.update(&[kind.as_tag()]);
                if let MountEntryKind::Asset {
                    content_hash,
                    size_bytes,
                } = kind
                {
                    hasher.update(&content_hash);
                    hasher.update(&size_bytes.to_le_bytes());
                }
            }
        }

        *hasher.finalize().as_bytes()
    }

    /// 重置 PIE 运行时状态：清空所有已注册挂载源与路径条目，保留不可变配置。
    pub fn reset_for_pie(&mut self) {
        self.mounts.clear();
    }

    fn resolve_normalized(&self, normalized_path: &str) -> Option<ResolvedAssetMount> {
        let mut candidates: Vec<(Reverse<u32>, Reverse<MountSourceId>, MountEntryKind)> = self
            .mounts
            .iter()
            .filter_map(|(&mount_id, record)| {
                if !record.enabled {
                    return None;
                }
                let &kind = record.entries.get(normalized_path)?;
                Some((Reverse(record.priority), Reverse(mount_id), kind))
            })
            .collect();

        if candidates.is_empty() {
            return None;
        }

        candidates.sort_by_key(|&(priority_key, mount_key, _)| (priority_key, mount_key));

        let (Reverse(winner_priority), Reverse(winner_mount), kind) = candidates[0];
        let shadowed_mounts = candidates[1..]
            .iter()
            .map(|&(_, Reverse(mount_id), _)| mount_id)
            .collect();

        Some(ResolvedAssetMount {
            logical_path: normalized_path.to_owned(),
            winner_mount,
            winner_priority,
            kind,
            shadowed_mounts,
        })
    }
}

impl PieParticipant for AssetMountOverrideResolver {
    fn participant_name(&self) -> &'static str {
        "assets.asset_mount_override_resolver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(MountOverrideResolverSnapshot {
            mounts: self.mounts.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.mounts = snapshot.mounts;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// 校验并规范化资产逻辑路径（统一转换为 ASCII 小写以消除跨平台大小写歧义）。
fn normalize_and_validate_logical_path(path: &str) -> Result<String, MountOverrideError> {
    if path.is_empty() {
        return Err(MountOverrideError::InvalidLogicalPath(
            "logical path must not be empty",
        ));
    }
    if path.bytes().any(|b| b == b'\0') {
        return Err(MountOverrideError::InvalidLogicalPath(
            "logical path must not contain NUL bytes",
        ));
    }
    if path.trim() != path {
        return Err(MountOverrideError::InvalidLogicalPath(
            "logical path must not have leading or trailing whitespace",
        ));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(MountOverrideError::InvalidLogicalPath(
            "logical path must not start with a root separator",
        ));
    }
    if path.contains('\\') {
        return Err(MountOverrideError::InvalidLogicalPath(
            "logical path must not contain backslashes",
        ));
    }
    if path.ends_with('/') {
        return Err(MountOverrideError::InvalidLogicalPath(
            "logical path must not end with a trailing slash",
        ));
    }
    if path.contains("//") {
        return Err(MountOverrideError::InvalidLogicalPath(
            "logical path must not contain consecutive slashes",
        ));
    }

    for segment in path.split('/') {
        if segment.is_empty() {
            return Err(MountOverrideError::InvalidLogicalPath(
                "logical path must not contain empty segments",
            ));
        }
        if segment == ".." {
            return Err(MountOverrideError::InvalidLogicalPath(
                "logical path must not contain parent directory traversal",
            ));
        }
        if segment == "." {
            return Err(MountOverrideError::InvalidLogicalPath(
                "logical path must not contain dot segments",
            ));
        }
    }

    Ok(path.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_config() -> MountResolverConfig {
        MountResolverConfig {
            max_mounts: 8,
            max_entries_per_mount: 16,
        }
    }

    fn asset(tag: u8, size_bytes: u64) -> MountEntryKind {
        MountEntryKind::Asset {
            content_hash: [tag; 32],
            size_bytes,
        }
    }

    #[test]
    fn invalid_config_rejects_zero_limits() {
        assert!(matches!(
            AssetMountOverrideResolver::new(MountResolverConfig {
                max_mounts: 0,
                max_entries_per_mount: 4,
            }),
            Err(MountOverrideError::InvalidConfig(_))
        ));
        assert!(matches!(
            AssetMountOverrideResolver::new(MountResolverConfig {
                max_mounts: 4,
                max_entries_per_mount: 0,
            }),
            Err(MountOverrideError::InvalidConfig(_))
        ));
    }

    #[test]
    fn invalid_logical_paths_are_rejected_without_panic() {
        let mut resolver = AssetMountOverrideResolver::new(default_config()).expect("有效配置");
        resolver
            .upsert_mount(MountSourceSpec {
                mount_id: MountSourceId(1),
                priority: 100,
                enabled: true,
            })
            .expect("注册挂载源");

        let invalid_paths = [
            "",
            "/textures/hero.png",
            "\\textures\\hero.png",
            "textures\\hero.png",
            "textures//hero.png",
            "textures/../secret.bin",
            "../secret.bin",
            "..",
            ".",
            "textures/./hero.png",
            "textures/hero.png/",
            " textures/hero.png",
            "textures/hero.png ",
            "textures/he\0ro.png",
        ];

        for bad in invalid_paths {
            assert!(
                matches!(
                    resolver.register_entry(MountSourceId(1), bad, asset(1, 64)),
                    Err(MountOverrideError::InvalidLogicalPath(_))
                ),
                "register_entry 应当拒绝非法路径: {bad:?}"
            );
            assert!(
                matches!(
                    resolver.resolve(bad),
                    Err(MountOverrideError::InvalidLogicalPath(_))
                ),
                "resolve 应当拒绝非法路径: {bad:?}"
            );
        }
    }

    #[test]
    fn priority_and_tie_break_are_order_independent() {
        let specs = [
            MountSourceSpec {
                mount_id: MountSourceId(10),
                priority: 100,
                enabled: true,
            },
            MountSourceSpec {
                mount_id: MountSourceId(20),
                priority: 300,
                enabled: true,
            },
            MountSourceSpec {
                mount_id: MountSourceId(35),
                priority: 300,
                enabled: true,
            },
            MountSourceSpec {
                mount_id: MountSourceId(99),
                priority: 500,
                enabled: false,
            },
        ];

        let mut forward = AssetMountOverrideResolver::new(default_config()).expect("有效配置");
        for spec in &specs {
            forward.upsert_mount(spec.clone()).expect("注册挂载源");
            forward
                .register_entry(
                    spec.mount_id,
                    "Textures/Hero.png",
                    asset(spec.mount_id.0 as u8, u64::from(spec.mount_id.0) * 10),
                )
                .expect("注册条目");
        }

        let mut reversed = AssetMountOverrideResolver::new(default_config()).expect("有效配置");
        for spec in specs.iter().rev() {
            reversed.upsert_mount(spec.clone()).expect("注册挂载源");
            reversed
                .register_entry(
                    spec.mount_id,
                    "textures/hero.png",
                    asset(spec.mount_id.0 as u8, u64::from(spec.mount_id.0) * 10),
                )
                .expect("注册条目");
        }

        assert_eq!(forward.state_hash(), reversed.state_hash());

        let resolved_a = forward
            .resolve("textures/hero.png")
            .expect("解析成功")
            .expect("存在命中");
        let resolved_b = reversed
            .resolve("TEXTURES/HERO.PNG")
            .expect("解析成功")
            .expect("存在命中");
        assert_eq!(resolved_a, resolved_b);
        assert_eq!(resolved_a.logical_path, "textures/hero.png");
        assert_eq!(resolved_a.winner_mount, MountSourceId(35));
        assert_eq!(resolved_a.winner_priority, 300);
        assert_eq!(
            resolved_a.shadowed_mounts,
            vec![MountSourceId(20), MountSourceId(10)]
        );
    }

    #[test]
    fn tombstone_shadows_lower_priority_asset_without_resurrection() {
        let mut resolver = AssetMountOverrideResolver::new(default_config()).expect("有效配置");
        resolver
            .upsert_mount(MountSourceSpec {
                mount_id: MountSourceId(1),
                priority: 100,
                enabled: true,
            })
            .expect("注册 Base");
        resolver
            .upsert_mount(MountSourceSpec {
                mount_id: MountSourceId(2),
                priority: 400,
                enabled: true,
            })
            .expect("注册 Hotfix");

        resolver
            .register_entry(MountSourceId(1), "audio/bgm.ogg", asset(7, 2048))
            .expect("注册 Base 资产");
        resolver
            .register_entry(MountSourceId(2), "audio/bgm.ogg", MountEntryKind::Tombstone)
            .expect("注册 Hotfix 墓碑");

        let resolved = resolver
            .resolve("audio/bgm.ogg")
            .expect("解析成功")
            .expect("应返回墓碑解析记录");
        assert_eq!(resolved.winner_mount, MountSourceId(2));
        assert_eq!(resolved.winner_priority, 400);
        assert_eq!(resolved.kind, MountEntryKind::Tombstone);
        assert_eq!(resolved.shadowed_mounts, vec![MountSourceId(1)]);
    }

    #[test]
    fn capacity_limits_and_mount_not_found_are_enforced() {
        let mut resolver = AssetMountOverrideResolver::new(MountResolverConfig {
            max_mounts: 1,
            max_entries_per_mount: 1,
        })
        .expect("有效配置");

        assert_eq!(
            resolver.set_mount_enabled(MountSourceId(42), false),
            Err(MountOverrideError::MountNotFound(MountSourceId(42)))
        );
        assert_eq!(
            resolver.register_entry(MountSourceId(42), "a.bin", asset(1, 1)),
            Err(MountOverrideError::MountNotFound(MountSourceId(42)))
        );

        resolver
            .upsert_mount(MountSourceSpec {
                mount_id: MountSourceId(1),
                priority: 100,
                enabled: true,
            })
            .expect("注册第 1 个挂载源");
        assert_eq!(
            resolver.upsert_mount(MountSourceSpec {
                mount_id: MountSourceId(2),
                priority: 200,
                enabled: true,
            }),
            Err(MountOverrideError::CapacityExceeded)
        );

        resolver
            .register_entry(MountSourceId(1), "a.bin", asset(1, 16))
            .expect("注册第 1 个条目");
        // 同路径覆盖更新不消耗新增容量。
        resolver
            .register_entry(MountSourceId(1), "a.bin", asset(2, 32))
            .expect("覆盖同路径条目");
        assert_eq!(
            resolver.register_entry(MountSourceId(1), "b.bin", asset(3, 64)),
            Err(MountOverrideError::CapacityExceeded)
        );
    }

    #[test]
    fn pie_reset_and_snapshot_roundtrip_leaves_zero_residue() {
        let mut resolver = AssetMountOverrideResolver::new(default_config()).expect("有效配置");
        let empty_hash = resolver.state_hash();

        resolver
            .upsert_mount(MountSourceSpec {
                mount_id: MountSourceId(1),
                priority: 100,
                enabled: true,
            })
            .expect("注册 Base");
        resolver
            .register_entry(MountSourceId(1), "scenes/main.ron", asset(9, 1024))
            .expect("注册条目");
        let pre_pie_hash = resolver.state_hash();

        resolver.capture_pie_snapshot();
        resolver
            .upsert_mount(MountSourceSpec {
                mount_id: MountSourceId(2),
                priority: 300,
                enabled: true,
            })
            .expect("PIE 期间挂载临时 Mod");
        resolver
            .register_entry(MountSourceId(2), "scenes/main.ron", asset(10, 2048))
            .expect("PIE 期间覆盖条目");
        assert_ne!(resolver.state_hash(), pre_pie_hash);

        resolver.reset_pie_state();
        assert_eq!(resolver.state_hash(), empty_hash);
        assert_eq!(resolver.mount_count(), 0);
        assert!(resolver.list_conflicts().is_empty());

        resolver.restore_pie_snapshot();
        assert_eq!(resolver.state_hash(), pre_pie_hash);
        assert_eq!(resolver.mount_count(), 1);
        let restored = resolver
            .resolve("scenes/main.ron")
            .expect("解析成功")
            .expect("应恢复原有资产");
        assert_eq!(restored.winner_mount, MountSourceId(1));
        assert_eq!(restored.kind, asset(9, 1024));
    }
}

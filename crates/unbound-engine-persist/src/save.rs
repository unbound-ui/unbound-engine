//! 版本化 `SaveData` DTO、顺序迁移注册表 `MigrationRegistry`、确定性迁移执行器 `SchemaMigrator` 与统一编解码入口 `SaveCodec`。
//!
//! 通过显式 `SaveData<T>` DTO 与 `PersistentId` 解耦运行时 `hecs::World` 布局；
//! 支持历史版本按 `v -> v + 1` 或显式跳版本顺序链路升级迁移、dry-run 预演与结构化 [`MigrationReport`]，
//! 同时拒绝版本回退、版本断层、循环依赖及高于当前运行版本的未来存档。

use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::envelope::{
    ChecksumKind, DEFAULT_MAX_NESTING_DEPTH, DEFAULT_MAX_PAYLOAD_BYTES, EnvelopeHeader,
    PayloadEncoding, SlotPreview, compute_content_digest, decode_envelope_with_limit,
    decode_payload, encode_envelope, encode_payload, validate_payload_structure,
};
use crate::error::{PersistError, PersistResult};
use crate::id::PersistentIdGenerator;

/// 通用版本化存档 DTO 外壳，与运行时 ECS `World` 瞬态组件布局完全解耦。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveData<T> {
    /// 存档 Schema 版本号（与信封头 `schema_version` 对应）。
    pub schema_version: u32,
    /// 下一个待分配的 `PersistentId` 序号，确保读档后新实体不会与历史 ID 冲突。
    pub next_persistent_id: u64,
    /// 业务层可序列化快照载荷（仅含持久状态，不含瞬态渲染/物理缓存）。
    pub payload: T,
}

impl<T> SaveData<T> {
    /// 使用当前 `PersistentIdGenerator` 状态构建新的版本化存档 DTO。
    #[must_use]
    pub const fn new(
        schema_version: u32,
        id_generator: &PersistentIdGenerator,
        payload: T,
    ) -> Self {
        Self {
            schema_version,
            next_persistent_id: id_generator.peek_next(),
            payload,
        }
    }

    /// 根据存档内容恢复 `PersistentIdGenerator`。
    #[must_use]
    pub const fn restore_id_generator(&self) -> PersistentIdGenerator {
        PersistentIdGenerator::from_next(self.next_persistent_id)
    }
}

/// 静态规划出的 Schema 迁移路径，不执行实际载荷转换。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationPlan {
    /// 起始 Schema 版本号。
    pub from_version: u32,
    /// 目标 Schema 版本号。
    pub target_version: u32,
    /// 按执行顺序排列的完整版本节点序列（如 `[1, 2, 3]`；无需迁移时为 `[target]`）。
    pub version_path: Vec<u32>,
    /// 与每条迁移边一一对应的可选描述标签。
    pub step_labels: Vec<Option<String>>,
}

impl MigrationPlan {
    /// 判断本次计划是否无需执行任何迁移步骤（源版本已等于目标版本）。
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.step_labels.is_empty()
    }

    /// 返回计划包含的迁移跳数。
    #[must_use]
    pub fn hop_count(&self) -> usize {
        self.step_labels.len()
    }
}

/// 单步 Schema 迁移的执行摘要（纯确定性字节统计与 `BLAKE3` 哈希）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationStepReport {
    /// 该步骤源 Schema 版本号。
    pub from_version: u32,
    /// 该步骤目标 Schema 版本号。
    pub to_version: u32,
    /// 注册该步骤时附带的可选标签说明。
    pub label: Option<String>,
    /// 步骤输入载荷字节数。
    pub input_bytes: usize,
    /// 步骤输出载荷字节数。
    pub output_bytes: usize,
    /// 步骤输入载荷的 32 字节 `BLAKE3` 摘要。
    pub input_digest: [u8; 32],
    /// 步骤输出载荷的 32 字节 `BLAKE3` 摘要。
    pub output_digest: [u8; 32],
}

/// 结构化 Schema 迁移执行或 dry-run 预演报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// 原始 Schema 版本号。
    pub from_version: u32,
    /// 目标 Schema 版本号。
    pub target_version: u32,
    /// 载荷编码模式（Dev RON 或 Ship MessagePack named）。
    pub encoding: PayloadEncoding,
    /// 是否为 dry-run 预演模式。
    pub dry_run: bool,
    /// 实际经过的有序版本路径（含首尾版本）。
    pub version_path: Vec<u32>,
    /// 按执行顺序记录的每一步迁移详情。
    pub steps: Vec<MigrationStepReport>,
    /// 迁移前原始载荷的 32 字节 `BLAKE3` 摘要。
    pub initial_digest: [u8; 32],
    /// 迁移完成后最终载荷的 32 字节 `BLAKE3` 摘要。
    pub final_digest: [u8; 32],
}

impl MigrationReport {
    /// 判断本次迁移是否未执行任何步骤（版本已为目标版本）。
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.steps.is_empty()
    }

    /// 返回实际执行的迁移步数。
    #[must_use]
    pub fn step_count(&self) -> usize {
        self.steps.len()
    }

    /// 返回迁移前载荷的小写十六进制 `BLAKE3` 摘要。
    #[must_use]
    pub fn initial_digest_hex(&self) -> String {
        digest_to_hex(&self.initial_digest)
    }

    /// 返回迁移后最终载荷的小写十六进制 `BLAKE3` 摘要。
    #[must_use]
    pub fn final_digest_hex(&self) -> String {
        digest_to_hex(&self.final_digest)
    }
}

/// 实际执行迁移后的产物，同时返回升级后的载荷字节与结构化 [`MigrationReport`]。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationOutcome {
    /// 迁移至目标版本后的最终载荷字节。
    pub bytes: Vec<u8>,
    /// 结构化迁移报告。
    pub report: MigrationReport,
}

/// Single migration step closure converting encoded bytes from `from_version` to its next version.
type MigrationFn =
    Box<dyn Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static>;

struct MigrationStep {
    to_version: u32,
    label: Option<String>,
    func: MigrationFn,
}

/// 顺序版本迁移注册表（基于 `BTreeMap`，无 `HashMap`）。
#[derive(Default)]
pub struct MigrationRegistry {
    steps: BTreeMap<u32, MigrationStep>,
    duplicate_registrations: Vec<u32>,
}

impl MigrationRegistry {
    /// 创建空迁移注册表。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_step(
        &mut self,
        from_version: u32,
        to_version: u32,
        label: Option<String>,
        func: MigrationFn,
    ) {
        if self.steps.contains_key(&from_version) {
            self.duplicate_registrations.push(from_version);
        }
        self.steps.insert(
            from_version,
            MigrationStep {
                to_version,
                label,
                func,
            },
        );
    }

    fn build_typed_step<From, To, F>(from_version: u32, to_version: u32, migrate: F) -> MigrationFn
    where
        From: DeserializeOwned,
        To: Serialize,
        F: Fn(From) -> PersistResult<To> + Send + Sync + 'static,
    {
        Box::new(move |encoding, raw_bytes| {
            let old_val: From = decode_payload(raw_bytes, encoding).map_err(|err| {
                PersistError::MigrationFailed {
                    from: from_version,
                    to: to_version,
                    message: err.to_string(),
                }
            })?;
            let new_val = migrate(old_val)?;
            encode_payload(&new_val, encoding).map_err(|err| PersistError::MigrationFailed {
                from: from_version,
                to: to_version,
                message: err.to_string(),
            })
        })
    }

    /// Registers a typed single-step migration hook (`from_version -> from_version + 1`).
    ///
    /// Automatically adapts to the envelope's `PayloadEncoding` (Dev RON or Ship MessagePack).
    pub fn register_typed<From, To, F>(&mut self, from_version: u32, migrate: F) -> &mut Self
    where
        From: DeserializeOwned,
        To: Serialize,
        F: Fn(From) -> PersistResult<To> + Send + Sync + 'static,
    {
        let to_version = from_version.saturating_add(1);
        let step = Self::build_typed_step(from_version, to_version, migrate);
        self.insert_step(from_version, to_version, None, step);
        self
    }

    /// Registers a named typed single-step migration hook (`from_version -> from_version + 1`).
    pub fn register_typed_named<From, To, F>(
        &mut self,
        from_version: u32,
        label: impl Into<String>,
        migrate: F,
    ) -> &mut Self
    where
        From: DeserializeOwned,
        To: Serialize,
        F: Fn(From) -> PersistResult<To> + Send + Sync + 'static,
    {
        let to_version = from_version.saturating_add(1);
        let step = Self::build_typed_step(from_version, to_version, migrate);
        self.insert_step(from_version, to_version, Some(label.into()), step);
        self
    }

    /// Registers a typed migration edge (`from_version -> to_version`), rejecting duplicates.
    ///
    /// # Errors
    ///
    /// Returns [`PersistError::DuplicateMigration`] if `from_version` is already registered.
    pub fn try_register_typed<From, To, F>(
        &mut self,
        from_version: u32,
        to_version: u32,
        migrate: F,
    ) -> PersistResult<&mut Self>
    where
        From: DeserializeOwned,
        To: Serialize,
        F: Fn(From) -> PersistResult<To> + Send + Sync + 'static,
    {
        if self.steps.contains_key(&from_version) {
            return Err(PersistError::DuplicateMigration { from: from_version });
        }
        let step = Self::build_typed_step(from_version, to_version, migrate);
        self.steps.insert(
            from_version,
            MigrationStep {
                to_version,
                label: None,
                func: step,
            },
        );
        Ok(self)
    }

    /// Registers a named typed migration edge (`from_version -> to_version`), rejecting
    /// duplicates, self-loops, and version downgrades up front.
    ///
    /// # Errors
    ///
    /// Returns [`PersistError::DuplicateMigration`], [`PersistError::MigrationCycle`],
    /// or [`PersistError::MigrationDowngrade`].
    pub fn try_register_typed_named<From, To, F>(
        &mut self,
        from_version: u32,
        to_version: u32,
        label: impl Into<String>,
        migrate: F,
    ) -> PersistResult<&mut Self>
    where
        From: DeserializeOwned,
        To: Serialize,
        F: Fn(From) -> PersistResult<To> + Send + Sync + 'static,
    {
        if self.steps.contains_key(&from_version) {
            return Err(PersistError::DuplicateMigration { from: from_version });
        }
        if to_version == from_version {
            return Err(PersistError::MigrationCycle {
                version: from_version,
            });
        }
        if to_version < from_version {
            return Err(PersistError::MigrationDowngrade {
                from: from_version,
                to: to_version,
            });
        }
        let step = Self::build_typed_step(from_version, to_version, migrate);
        self.steps.insert(
            from_version,
            MigrationStep {
                to_version,
                label: Some(label.into()),
                func: step,
            },
        );
        Ok(self)
    }

    /// 注册一条原始字节级迁移钩子（`from_version -> from_version + 1`）。
    pub fn register_raw<F>(&mut self, from_version: u32, migrate: F) -> &mut Self
    where
        F: Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static,
    {
        let to_version = from_version.saturating_add(1);
        self.insert_step(from_version, to_version, None, Box::new(migrate));
        self
    }

    /// 注册一条带描述标签的原始字节级迁移钩子（`from_version -> from_version + 1`）。
    pub fn register_raw_named<F>(
        &mut self,
        from_version: u32,
        label: impl Into<String>,
        migrate: F,
    ) -> &mut Self
    where
        F: Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static,
    {
        let to_version = from_version.saturating_add(1);
        self.insert_step(
            from_version,
            to_version,
            Some(label.into()),
            Box::new(migrate),
        );
        self
    }

    /// Registers a raw byte migration edge (`from_version -> to_version`) for version jumps.
    pub fn register_jump_raw<F>(
        &mut self,
        from_version: u32,
        to_version: u32,
        migrate: F,
    ) -> &mut Self
    where
        F: Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static,
    {
        self.insert_step(from_version, to_version, None, Box::new(migrate));
        self
    }

    /// Registers a raw byte migration edge (`from_version -> to_version`), rejecting duplicates.
    ///
    /// # Errors
    ///
    /// Returns [`PersistError::DuplicateMigration`] if `from_version` is already registered.
    pub fn try_register_raw<F>(
        &mut self,
        from_version: u32,
        to_version: u32,
        migrate: F,
    ) -> PersistResult<&mut Self>
    where
        F: Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static,
    {
        if self.steps.contains_key(&from_version) {
            return Err(PersistError::DuplicateMigration { from: from_version });
        }
        self.steps.insert(
            from_version,
            MigrationStep {
                to_version,
                label: None,
                func: Box::new(migrate),
            },
        );
        Ok(self)
    }

    /// Registers a named raw byte migration edge (`from_version -> to_version`), rejecting
    /// duplicates, self-loops, and version downgrades up front.
    ///
    /// # Errors
    ///
    /// Returns [`PersistError::DuplicateMigration`], [`PersistError::MigrationCycle`],
    /// or [`PersistError::MigrationDowngrade`].
    pub fn try_register_raw_named<F>(
        &mut self,
        from_version: u32,
        to_version: u32,
        label: impl Into<String>,
        migrate: F,
    ) -> PersistResult<&mut Self>
    where
        F: Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static,
    {
        if self.steps.contains_key(&from_version) {
            return Err(PersistError::DuplicateMigration { from: from_version });
        }
        if to_version == from_version {
            return Err(PersistError::MigrationCycle {
                version: from_version,
            });
        }
        if to_version < from_version {
            return Err(PersistError::MigrationDowngrade {
                from: from_version,
                to: to_version,
            });
        }
        self.steps.insert(
            from_version,
            MigrationStep {
                to_version,
                label: Some(label.into()),
                func: Box::new(migrate),
            },
        );
        Ok(self)
    }

    /// 判断是否已注册从 `from_version` 出发的步进迁移钩子。
    #[must_use]
    pub fn has_step(&self, from_version: u32) -> bool {
        self.steps.contains_key(&from_version)
    }

    /// Returns the registered target schema version for `from_version`, if any.
    #[must_use]
    pub fn target_of(&self, from_version: u32) -> Option<u32> {
        self.steps.get(&from_version).map(|step| step.to_version)
    }

    /// Returns the optional descriptive label registered for `from_version`, if any.
    #[must_use]
    pub fn step_label(&self, from_version: u32) -> Option<&str> {
        self.steps
            .get(&from_version)
            .and_then(|step| step.label.as_deref())
    }

    fn detect_any_cycle(&self) -> PersistResult<()> {
        for &start in self.steps.keys() {
            let mut visited = BTreeSet::new();
            let mut cur = start;
            while let Some(step) = self.steps.get(&cur) {
                if !visited.insert(cur) {
                    return Err(PersistError::MigrationCycle { version: cur });
                }
                cur = step.to_version;
            }
        }
        Ok(())
    }

    /// 静态规划并校验从 `from_version` 到 `target_version` 的完整无环、单调递增迁移路径。
    ///
    /// # Errors
    ///
    /// 返回 [`PersistError::DuplicateMigration`]、[`PersistError::MigrationCycle`]、
    /// [`PersistError::VersionTooNew`]、[`PersistError::MigrationDowngrade`]
    /// 或 [`PersistError::MissingMigration`]。
    pub fn plan_chain(
        &self,
        from_version: u32,
        target_version: u32,
    ) -> PersistResult<MigrationPlan> {
        if let Some(&dup) = self.duplicate_registrations.first() {
            return Err(PersistError::DuplicateMigration { from: dup });
        }
        self.detect_any_cycle()?;

        if from_version > target_version {
            return Err(PersistError::VersionTooNew {
                found: from_version,
                current: target_version,
            });
        }

        let mut version_path = vec![from_version];
        let mut step_labels = Vec::new();
        let mut visited = BTreeSet::new();
        let mut version = from_version;

        while version != target_version {
            if !visited.insert(version) {
                return Err(PersistError::MigrationCycle { version });
            }
            let step = self
                .steps
                .get(&version)
                .ok_or(PersistError::MissingMigration {
                    from: version,
                    to: version.saturating_add(1),
                })?;
            if step.to_version < version {
                return Err(PersistError::MigrationDowngrade {
                    from: version,
                    to: step.to_version,
                });
            }
            if step.to_version > target_version {
                return Err(PersistError::VersionTooNew {
                    found: step.to_version,
                    current: target_version,
                });
            }
            step_labels.push(step.label.clone());
            version = step.to_version;
            version_path.push(version);
        }

        Ok(MigrationPlan {
            from_version,
            target_version,
            version_path,
            step_labels,
        })
    }

    /// Validates that an acyclic migration path exists from `from_version` to `target_version`.
    ///
    /// Returns the ordered sequence of visited schema versions starting with `from_version`
    /// and ending with `target_version`.
    ///
    /// # Errors
    ///
    /// Returns [`PersistError::DuplicateMigration`], [`PersistError::MigrationCycle`],
    /// [`PersistError::VersionTooNew`], [`PersistError::MigrationDowngrade`],
    /// or [`PersistError::MissingMigration`].
    pub fn validate_chain(
        &self,
        from_version: u32,
        target_version: u32,
    ) -> PersistResult<Vec<u32>> {
        self.plan_chain(from_version, target_version)
            .map(|plan| plan.version_path)
    }

    /// Validates that every schema version in `min_version..target_version` has a complete,
    /// acyclic, duplicate-free migration path to `target_version`.
    ///
    /// # Errors
    ///
    /// Returns [`PersistError::DuplicateMigration`], [`PersistError::MigrationCycle`],
    /// [`PersistError::VersionTooNew`], [`PersistError::MigrationDowngrade`],
    /// or [`PersistError::MissingMigration`].
    pub fn validate_contiguous_range(
        &self,
        min_version: u32,
        target_version: u32,
    ) -> PersistResult<()> {
        if let Some(&dup) = self.duplicate_registrations.first() {
            return Err(PersistError::DuplicateMigration { from: dup });
        }
        self.detect_any_cycle()?;

        if min_version > target_version {
            return Err(PersistError::VersionTooNew {
                found: min_version,
                current: target_version,
            });
        }

        for version in min_version..target_version {
            let _ = self.validate_chain(version, target_version)?;
        }
        Ok(())
    }

    /// 将载荷字节从 `from_version` 顺序推进迁移至 `target_version`。
    ///
    /// # Errors
    ///
    /// 若 `from_version > target_version` 返回 [`PersistError::VersionTooNew`]；
    /// Returns [`PersistError::MigrationCycle`] if a cycle is detected.
    /// 若遇到版本回退边返回 [`PersistError::MigrationDowngrade`]；
    /// 若中间任一版本缺失迁移钩子返回 [`PersistError::MissingMigration`]。
    pub fn migrate_bytes(
        &self,
        from_version: u32,
        target_version: u32,
        encoding: PayloadEncoding,
        initial_bytes: Vec<u8>,
    ) -> PersistResult<Vec<u8>> {
        self.execute_migration(from_version, target_version, encoding, initial_bytes, false)
            .map(|outcome| outcome.bytes)
    }

    /// 顺序执行多跳 Schema 迁移并返回最终字节与完整结构化 [`MigrationReport`]。
    ///
    /// # Errors
    ///
    /// 当迁移链校验失败或任一步骤迁移出错时返回结构化 [`PersistError`]。
    pub fn migrate_bytes_with_report(
        &self,
        from_version: u32,
        target_version: u32,
        encoding: PayloadEncoding,
        initial_bytes: Vec<u8>,
    ) -> PersistResult<MigrationOutcome> {
        self.execute_migration(from_version, target_version, encoding, initial_bytes, false)
    }

    /// 在不修改调用方原始字节切片的前提下，完整预演从 `from_version` 到 `target_version` 的迁移链。
    ///
    /// 预演会实际执行每一步迁移钩子并校验输出结构，返回 `dry_run = true` 的 [`MigrationReport`]，
    /// 便于在正式落盘或覆写槽位前提前发现版本断层、回退边或载荷兼容问题。
    ///
    /// # Errors
    ///
    /// 当迁移链无效或任一步骤预演失败时返回结构化 [`PersistError`]。
    pub fn dry_run_bytes(
        &self,
        from_version: u32,
        target_version: u32,
        encoding: PayloadEncoding,
        initial_bytes: &[u8],
    ) -> PersistResult<MigrationReport> {
        self.execute_migration(
            from_version,
            target_version,
            encoding,
            initial_bytes.to_vec(),
            true,
        )
        .map(|outcome| outcome.report)
    }

    fn execute_migration(
        &self,
        from_version: u32,
        target_version: u32,
        encoding: PayloadEncoding,
        initial_bytes: Vec<u8>,
        dry_run: bool,
    ) -> PersistResult<MigrationOutcome> {
        let plan = self.plan_chain(from_version, target_version)?;
        let initial_digest = compute_content_digest(&initial_bytes);

        let mut version = from_version;
        let mut current_bytes = initial_bytes;
        let mut step_reports = Vec::with_capacity(plan.hop_count());

        while version != target_version {
            let step = self
                .steps
                .get(&version)
                .ok_or(PersistError::MissingMigration {
                    from: version,
                    to: version.saturating_add(1),
                })?;
            let input_bytes = current_bytes.len();
            let input_digest = compute_content_digest(&current_bytes);
            let next_bytes = (step.func)(encoding, &current_bytes)?;
            let output_bytes = next_bytes.len();
            let output_digest = compute_content_digest(&next_bytes);

            step_reports.push(MigrationStepReport {
                from_version: version,
                to_version: step.to_version,
                label: step.label.clone(),
                input_bytes,
                output_bytes,
                input_digest,
                output_digest,
            });

            current_bytes = next_bytes;
            version = step.to_version;
        }

        let final_digest = compute_content_digest(&current_bytes);
        Ok(MigrationOutcome {
            bytes: current_bytes,
            report: MigrationReport {
                from_version,
                target_version,
                encoding,
                dry_run,
                version_path: plan.version_path,
                steps: step_reports,
                initial_digest,
                final_digest,
            },
        })
    }
}

/// 面向目标 Schema 版本的确定性迁移执行器，封装路径规划、dry-run 预演与信封级升级迁移。
pub struct SchemaMigrator<'a> {
    registry: &'a MigrationRegistry,
    target_version: u32,
}

impl<'a> SchemaMigrator<'a> {
    /// 绑定迁移注册表与目标 Schema 版本构造 [`SchemaMigrator`]。
    #[must_use]
    pub const fn new(registry: &'a MigrationRegistry, target_version: u32) -> Self {
        Self {
            registry,
            target_version,
        }
    }

    /// 返回目标 Schema 版本号。
    #[must_use]
    pub const fn target_version(&self) -> u32 {
        self.target_version
    }

    /// 返回底层 [`MigrationRegistry`] 只读引用。
    #[must_use]
    pub const fn registry(&self) -> &'a MigrationRegistry {
        self.registry
    }

    /// 静态规划并校验从 `from_version` 到目标版本的迁移路径。
    ///
    /// # Errors
    ///
    /// 当存在重复注册、环路、版本回退、断层或源版本高于目标版本时返回结构化错误。
    pub fn plan(&self, from_version: u32) -> PersistResult<MigrationPlan> {
        self.registry.plan_chain(from_version, self.target_version)
    }

    /// 校验 `[min_version, target_version)` 区间内所有历史版本均具备完整迁移路径。
    ///
    /// # Errors
    ///
    /// 返回遇到的首个迁移链校验错误。
    pub fn validate_range(&self, min_version: u32) -> PersistResult<()> {
        self.registry
            .validate_contiguous_range(min_version, self.target_version)
    }

    /// 对原始载荷字节执行 dry-run 迁移预演，不修改输入切片并返回 [`MigrationReport`]。
    ///
    /// # Errors
    ///
    /// 当迁移链无效或任一步骤执行失败时返回结构化错误。
    pub fn dry_run_payload(
        &self,
        from_version: u32,
        encoding: PayloadEncoding,
        payload_bytes: &[u8],
    ) -> PersistResult<MigrationReport> {
        self.registry
            .dry_run_bytes(from_version, self.target_version, encoding, payload_bytes)
    }

    /// 对原始载荷字节执行多跳迁移，返回目标版本字节与 [`MigrationReport`]。
    ///
    /// # Errors
    ///
    /// 当迁移链无效或任一步骤执行失败时返回结构化错误。
    pub fn migrate_payload(
        &self,
        from_version: u32,
        encoding: PayloadEncoding,
        payload_bytes: Vec<u8>,
    ) -> PersistResult<MigrationOutcome> {
        self.registry.migrate_bytes_with_report(
            from_version,
            self.target_version,
            encoding,
            payload_bytes,
        )
    }

    /// 对完整二进制存档信封执行 dry-run 预演（含信封完整性校验、迁移预演与产物结构检查）。
    ///
    /// # Errors
    ///
    /// 当信封损坏、版本不兼容、迁移失败或迁移产物结构非法时返回结构化错误。
    pub fn dry_run_envelope(&self, envelope_bytes: &[u8]) -> PersistResult<MigrationReport> {
        self.dry_run_envelope_with_limit(envelope_bytes, DEFAULT_MAX_PAYLOAD_BYTES)
    }

    /// 使用自定义最大载荷字节上限对二进制信封执行 dry-run 预演。
    ///
    /// # Errors
    ///
    /// 当信封损坏、超限、版本不兼容、迁移失败或产物结构非法时返回结构化错误。
    pub fn dry_run_envelope_with_limit(
        &self,
        envelope_bytes: &[u8],
        max_payload_bytes: usize,
    ) -> PersistResult<MigrationReport> {
        let (header, payload_bytes) =
            decode_envelope_with_limit(envelope_bytes, max_payload_bytes)?;
        let outcome = self.registry.execute_migration(
            header.schema_version,
            self.target_version,
            header.encoding,
            payload_bytes,
            true,
        )?;
        validate_payload_structure(&outcome.bytes, header.encoding, DEFAULT_MAX_NESTING_DEPTH)?;
        Ok(outcome.report)
    }

    /// 对二进制信封执行 dry-run 预演，并验证迁移最终产物能够严格反序列化为目标类型 `T`。
    ///
    /// # Errors
    ///
    /// 当信封校验、迁移步骤或最终目标类型 `T` 反序列化任一环节失败时返回结构化错误。
    pub fn dry_run_envelope_as<T: DeserializeOwned>(
        &self,
        envelope_bytes: &[u8],
    ) -> PersistResult<MigrationReport> {
        let (header, payload_bytes) =
            decode_envelope_with_limit(envelope_bytes, DEFAULT_MAX_PAYLOAD_BYTES)?;
        let outcome = self.registry.execute_migration(
            header.schema_version,
            self.target_version,
            header.encoding,
            payload_bytes,
            true,
        )?;
        let _: T = decode_payload(&outcome.bytes, header.encoding)?;
        Ok(outcome.report)
    }

    /// 将旧版本二进制信封迁移并重新封装为 `target_version` 新信封，保留原预览信息与编码模式。
    ///
    /// # Errors
    ///
    /// 当输入信封无效、迁移失败或重新封装失败时返回结构化错误。
    pub fn migrate_envelope(
        &self,
        envelope_bytes: &[u8],
        checksum_kind: ChecksumKind,
    ) -> PersistResult<(Vec<u8>, MigrationReport)> {
        let (header, payload_bytes) =
            decode_envelope_with_limit(envelope_bytes, DEFAULT_MAX_PAYLOAD_BYTES)?;
        let outcome =
            self.migrate_payload(header.schema_version, header.encoding, payload_bytes)?;
        let upgraded = encode_envelope(
            self.target_version,
            header.encoding,
            checksum_kind,
            &header.preview,
            &outcome.bytes,
        )?;
        Ok((upgraded, outcome.report))
    }
}

/// 解码完成后的存档结果，携带信封头、目标 DTO 与迁移来源版本信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSave<T> {
    /// 验证通过的信封头（含槽位预览、编码与校验和信息）。
    pub header: EnvelopeHeader,
    /// 解码并迁移至当前版本的业务存档数据。
    pub data: T,
    /// 若本次加载执行了版本升级迁移，记录原始存档 Schema 版本号。
    pub migrated_from: Option<u32>,
}

/// 版本化存档编解码器，统一串联二进制信封头、双模编码、完整性校验与顺序迁移链。
pub struct SaveCodec<T> {
    current_version: u32,
    default_encoding: PayloadEncoding,
    default_checksum: ChecksumKind,
    migrations: MigrationRegistry,
    marker: PhantomData<fn() -> T>,
}

impl<T> SaveCodec<T>
where
    T: Serialize + DeserializeOwned,
{
    /// 创建新的版本化存档编解码器。
    #[must_use]
    pub fn new(
        current_version: u32,
        default_encoding: PayloadEncoding,
        default_checksum: ChecksumKind,
    ) -> Self {
        Self {
            current_version,
            default_encoding,
            default_checksum,
            migrations: MigrationRegistry::new(),
            marker: PhantomData,
        }
    }

    /// 返回当前支持的最新 Schema 版本号。
    #[must_use]
    pub const fn current_version(&self) -> u32 {
        self.current_version
    }

    /// Returns a read-only reference to the migration registry.
    #[must_use]
    pub fn migrations(&self) -> &MigrationRegistry {
        &self.migrations
    }

    /// 获取可变迁移注册表引用，用于挂接历史版本迁移钩子。
    pub fn migrations_mut(&mut self) -> &mut MigrationRegistry {
        &mut self.migrations
    }

    /// 返回绑定到当前 `SaveCodec` 版本与迁移注册表的 [`SchemaMigrator`]。
    #[must_use]
    pub fn migrator(&self) -> SchemaMigrator<'_> {
        SchemaMigrator::new(&self.migrations, self.current_version)
    }

    /// Validates that every schema version from `min_supported_version` up to `current_version`
    /// has a complete, acyclic, duplicate-free migration path.
    ///
    /// # Errors
    ///
    /// Returns the first migration chain validation error encountered.
    pub fn validate_migrations(&self, min_supported_version: u32) -> PersistResult<()> {
        self.migrations
            .validate_contiguous_range(min_supported_version, self.current_version)
    }

    /// 对输入存档字节执行完整 dry-run 预演（含信封校验、迁移链预演与最终类型 `T` 反序列化验证）。
    ///
    /// # Errors
    ///
    /// 任一校验或迁移步骤失败时返回结构化 [`PersistError`]。
    pub fn dry_run_decode(&self, bytes: &[u8]) -> PersistResult<MigrationReport> {
        self.migrator().dry_run_envelope_as::<T>(bytes)
    }

    /// 使用默认编码模式与默认校验和算法打包存档为二进制信封。
    ///
    /// # Errors
    ///
    /// 当载荷或预览序列化失败时返回错误。
    pub fn encode(&self, data: &T, preview: &SlotPreview) -> PersistResult<Vec<u8>> {
        self.encode_with(data, preview, self.default_encoding, self.default_checksum)
    }

    /// 显式指定编码模式（Dev `RON` / Ship `rmp-serde` named）与校验和算法打包存档。
    ///
    /// # Errors
    ///
    /// 当载荷或预览序列化失败时返回错误。
    pub fn encode_with(
        &self,
        data: &T,
        preview: &SlotPreview,
        encoding: PayloadEncoding,
        checksum_kind: ChecksumKind,
    ) -> PersistResult<Vec<u8>> {
        let payload_bytes = encode_payload(data, encoding)?;
        encode_envelope(
            self.current_version,
            encoding,
            checksum_kind,
            preview,
            &payload_bytes,
        )
    }

    /// 校验、解包并在需要时按顺序链升级迁移存档，最终反序列化为当前版本 `T`。
    ///
    /// # Errors
    ///
    /// 当信封损坏、校验和不匹配、版本高于当前版本、缺少迁移步骤或解码失败时返回错误。
    pub fn decode(&self, bytes: &[u8]) -> PersistResult<LoadedSave<T>> {
        self.decode_with_limit(bytes, DEFAULT_MAX_PAYLOAD_BYTES)
    }

    /// 校验、解包、迁移并解码存档，同时返回结构化 [`MigrationReport`]。
    ///
    /// # Errors
    ///
    /// 当信封完整性、大小限制、迁移链或载荷解码失败时返回结构化 [`PersistError`]。
    pub fn decode_with_report(
        &self,
        bytes: &[u8],
    ) -> PersistResult<(LoadedSave<T>, MigrationReport)> {
        self.decode_with_limit_and_report(bytes, DEFAULT_MAX_PAYLOAD_BYTES)
    }

    /// Validates, unpacks, migrates, and decodes a save envelope with an explicit payload limit.
    ///
    /// # Errors
    ///
    /// Returns a structured [`PersistError`] if envelope integrity, size limits, schema migration,
    /// or payload decoding fails.
    pub fn decode_with_limit(
        &self,
        bytes: &[u8],
        max_payload_bytes: usize,
    ) -> PersistResult<LoadedSave<T>> {
        self.decode_with_limit_and_report(bytes, max_payload_bytes)
            .map(|(loaded, _)| loaded)
    }

    fn decode_with_limit_and_report(
        &self,
        bytes: &[u8],
        max_payload_bytes: usize,
    ) -> PersistResult<(LoadedSave<T>, MigrationReport)> {
        let (header, payload_bytes) = decode_envelope_with_limit(bytes, max_payload_bytes)?;
        let original_version = header.schema_version;

        if original_version > self.current_version {
            return Err(PersistError::VersionTooNew {
                found: original_version,
                current: self.current_version,
            });
        }

        let outcome = self.migrations.migrate_bytes_with_report(
            original_version,
            self.current_version,
            header.encoding,
            payload_bytes,
        )?;
        let migrated_from = if original_version < self.current_version {
            Some(original_version)
        } else {
            None
        };

        let data: T = decode_payload(&outcome.bytes, header.encoding)?;
        Ok((
            LoadedSave {
                header,
                data,
                migrated_from,
            },
            outcome.report,
        ))
    }
}

fn digest_to_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::{MigrationRegistry, SaveCodec, SaveData, SchemaMigrator};
    use crate::envelope::{ChecksumKind, PayloadEncoding, SlotPreview};
    use crate::error::PersistError;
    use crate::id::{PersistentId, PersistentIdGenerator};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SnapshotV1 {
        entity_id: PersistentId,
        score: u32,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SnapshotV2 {
        entity_id: PersistentId,
        score: u64,
        tag: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SnapshotV3 {
        entity_id: PersistentId,
        score: u64,
        tag: String,
        revision: u32,
    }

    #[test]
    fn multi_hop_migration_works_for_both_ron_and_msgpack_named() {
        let mut id_gen = PersistentIdGenerator::new();
        let Some(pid) = id_gen.next_id() else {
            panic!("failed to allocate persistent id");
        };

        let v1_dto = SaveData::new(
            1,
            &id_gen,
            SnapshotV1 {
                entity_id: pid,
                score: 150,
            },
        );
        let preview = SlotPreview {
            label: String::from("legacy_slot"),
            playtime_ticks: 600,
            saved_epoch_secs: 0,
            tags: Default::default(),
        };

        let mut v3_codec = SaveCodec::<SaveData<SnapshotV3>>::new(
            3,
            PayloadEncoding::MsgPackNamed,
            ChecksumKind::Blake3,
        );
        v3_codec
            .migrations_mut()
            .register_typed_named::<SaveData<SnapshotV1>, SaveData<SnapshotV2>, _>(
                1,
                "v1_to_v2_widen_score",
                |old| {
                    Ok(SaveData {
                        schema_version: 2,
                        next_persistent_id: old.next_persistent_id,
                        payload: SnapshotV2 {
                            entity_id: old.payload.entity_id,
                            score: u64::from(old.payload.score),
                            tag: String::from("migrated_v2"),
                        },
                    })
                },
            )
            .register_typed_named::<SaveData<SnapshotV2>, SaveData<SnapshotV3>, _>(
                2,
                "v2_to_v3_add_revision",
                |old| {
                    Ok(SaveData {
                        schema_version: 3,
                        next_persistent_id: old.next_persistent_id,
                        payload: SnapshotV3 {
                            entity_id: old.payload.entity_id,
                            score: old.payload.score,
                            tag: old.payload.tag,
                            revision: 3,
                        },
                    })
                },
            );

        assert!(v3_codec.validate_migrations(1).is_ok());

        for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
            let v1_codec = SaveCodec::<SaveData<SnapshotV1>>::new(1, encoding, ChecksumKind::Crc32);
            let Ok(encoded) = v1_codec.encode(&v1_dto, &preview) else {
                panic!("encode v1 failed");
            };

            let Ok(dry_report) = v3_codec.dry_run_decode(&encoded) else {
                panic!("dry_run_decode failed");
            };
            assert!(dry_report.dry_run);
            assert_eq!(dry_report.version_path, vec![1, 2, 3]);
            assert_eq!(dry_report.step_count(), 2);

            let loaded = v3_codec.decode_with_report(&encoded);
            assert!(loaded.is_ok());
            if let Ok((loaded, report)) = loaded {
                assert!(!report.dry_run);
                assert_eq!(report.final_digest, dry_report.final_digest);
                assert_eq!(loaded.migrated_from, Some(1));
                assert_eq!(loaded.data.schema_version, 3);
                assert_eq!(loaded.data.next_persistent_id, 2);
                assert_eq!(loaded.data.payload.entity_id, pid);
                assert_eq!(loaded.data.payload.score, 150);
                assert_eq!(loaded.data.payload.tag, "migrated_v2");
                assert_eq!(loaded.data.payload.revision, 3);
            }
        }
    }

    #[test]
    fn newer_schema_version_and_missing_migration_are_rejected() {
        let id_gen = PersistentIdGenerator::new();
        let preview = SlotPreview::default();

        let v5_codec = SaveCodec::<SaveData<SnapshotV1>>::new(
            5,
            PayloadEncoding::MsgPackNamed,
            ChecksumKind::Blake3,
        );
        let Some(pid) = PersistentId::new(1) else {
            return;
        };
        let Ok(future_bytes) = v5_codec.encode(
            &SaveData::new(
                5,
                &id_gen,
                SnapshotV1 {
                    entity_id: pid,
                    score: 1,
                },
            ),
            &preview,
        ) else {
            panic!("encode v5 failed");
        };

        let v3_codec = SaveCodec::<SaveData<SnapshotV1>>::new(
            3,
            PayloadEncoding::MsgPackNamed,
            ChecksumKind::Blake3,
        );
        assert!(matches!(
            v3_codec.decode(&future_bytes),
            Err(PersistError::VersionTooNew {
                found: 5,
                current: 3
            })
        ));

        let v1_codec = SaveCodec::<SaveData<SnapshotV1>>::new(
            1,
            PayloadEncoding::MsgPackNamed,
            ChecksumKind::Blake3,
        );
        let Ok(v1_bytes) = v1_codec.encode(
            &SaveData::new(
                1,
                &id_gen,
                SnapshotV1 {
                    entity_id: pid,
                    score: 1,
                },
            ),
            &preview,
        ) else {
            panic!("encode v1 failed");
        };
        assert!(matches!(
            v3_codec.decode(&v1_bytes),
            Err(PersistError::MissingMigration { from: 1, to: 2 })
        ));
    }

    #[test]
    fn migration_chain_validation_detects_cycles_gaps_downgrades_and_duplicates() {
        let mut cycle_reg = MigrationRegistry::new();
        cycle_reg
            .register_jump_raw(1, 2, |_, bytes| Ok(bytes.to_vec()))
            .register_jump_raw(2, 1, |_, bytes| Ok(bytes.to_vec()));
        assert!(matches!(
            cycle_reg.validate_chain(1, 3),
            Err(PersistError::MigrationCycle { .. })
        ));
        assert!(matches!(
            cycle_reg.migrate_bytes(1, 3, PayloadEncoding::MsgPackNamed, Vec::new()),
            Err(PersistError::MigrationCycle { .. })
        ));

        let mut downgrade_reg = MigrationRegistry::new();
        downgrade_reg.register_jump_raw(2, 1, |_, bytes| Ok(bytes.to_vec()));
        let migrator = SchemaMigrator::new(&downgrade_reg, 3);
        assert!(matches!(
            migrator.plan(2),
            Err(PersistError::MigrationDowngrade { from: 2, to: 1 })
        ));
        assert!(matches!(
            downgrade_reg.try_register_raw_named(3, 2, "bad_downgrade", |_, b| Ok(b.to_vec())),
            Err(PersistError::MigrationDowngrade { from: 3, to: 2 })
        ));

        let mut dup_reg = MigrationRegistry::new();
        assert!(
            dup_reg
                .try_register_raw(1, 2, |_, bytes| Ok(bytes.to_vec()))
                .is_ok()
        );
        assert!(matches!(
            dup_reg.try_register_raw(1, 3, |_, bytes| Ok(bytes.to_vec())),
            Err(PersistError::DuplicateMigration { from: 1 })
        ));

        let mut gap_reg = MigrationRegistry::new();
        gap_reg.register_raw(1, |_, bytes| Ok(bytes.to_vec()));
        assert!(matches!(
            gap_reg.validate_contiguous_range(1, 3),
            Err(PersistError::MissingMigration { from: 2, to: 3 })
        ));
    }
}

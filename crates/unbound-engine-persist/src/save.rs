//! 版本化 `SaveData` DTO、顺序迁移注册表 `MigrationRegistry` 与统一编解码入口 `SaveCodec`。
//!
//! 通过显式 `SaveData<T>` DTO 与 `PersistentId` 解耦运行时 `hecs::World` 布局；
//! 支持历史版本按 `v -> v + 1` 顺序链路升级迁移，同时拒绝加载高于当前运行版本的未来存档。

use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::envelope::{
    ChecksumKind, DEFAULT_MAX_PAYLOAD_BYTES, EnvelopeHeader, PayloadEncoding, SlotPreview,
    decode_envelope_with_limit, decode_payload, encode_envelope, encode_payload,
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

/// Single migration step closure converting encoded bytes from `from_version` to its next version.
type MigrationFn =
    Box<dyn Fn(PayloadEncoding, &[u8]) -> PersistResult<Vec<u8>> + Send + Sync + 'static>;

struct MigrationStep {
    to_version: u32,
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

    fn insert_step(&mut self, from_version: u32, to_version: u32, func: MigrationFn) {
        if self.steps.contains_key(&from_version) {
            self.duplicate_registrations.push(from_version);
        }
        self.steps
            .insert(from_version, MigrationStep { to_version, func });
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
        self.insert_step(from_version, to_version, step);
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
        self.insert_step(from_version, to_version, Box::new(migrate));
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
        self.insert_step(from_version, to_version, Box::new(migrate));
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

    /// Validates that an acyclic migration path exists from `from_version` to `target_version`.
    ///
    /// Returns the ordered sequence of visited schema versions starting with `from_version`
    /// and ending with `target_version`.
    ///
    /// # Errors
    ///
    /// Returns [`PersistError::DuplicateMigration`], [`PersistError::MigrationCycle`],
    /// [`PersistError::VersionTooNew`], or [`PersistError::MissingMigration`].
    pub fn validate_chain(
        &self,
        from_version: u32,
        target_version: u32,
    ) -> PersistResult<Vec<u32>> {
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

        let mut path = vec![from_version];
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
            if step.to_version > target_version {
                return Err(PersistError::VersionTooNew {
                    found: step.to_version,
                    current: target_version,
                });
            }
            version = step.to_version;
            path.push(version);
        }

        Ok(path)
    }

    /// Validates that every schema version in `min_version..target_version` has a complete,
    /// acyclic, duplicate-free migration path to `target_version`.
    ///
    /// # Errors
    ///
    /// Returns [`PersistError::DuplicateMigration`], [`PersistError::MigrationCycle`],
    /// [`PersistError::VersionTooNew`], or [`PersistError::MissingMigration`].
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
    /// 若中间任一版本缺失迁移钩子返回 [`PersistError::MissingMigration`]。
    pub fn migrate_bytes(
        &self,
        from_version: u32,
        target_version: u32,
        encoding: PayloadEncoding,
        initial_bytes: Vec<u8>,
    ) -> PersistResult<Vec<u8>> {
        if from_version > target_version {
            return Err(PersistError::VersionTooNew {
                found: from_version,
                current: target_version,
            });
        }

        let mut version = from_version;
        let mut current_bytes = initial_bytes;
        let mut visited = BTreeSet::new();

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
            if step.to_version > target_version {
                return Err(PersistError::VersionTooNew {
                    found: step.to_version,
                    current: target_version,
                });
            }
            current_bytes = (step.func)(encoding, &current_bytes)?;
            version = step.to_version;
        }
        Ok(current_bytes)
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
        let (header, payload_bytes) = decode_envelope_with_limit(bytes, max_payload_bytes)?;
        let original_version = header.schema_version;

        if original_version > self.current_version {
            return Err(PersistError::VersionTooNew {
                found: original_version,
                current: self.current_version,
            });
        }

        let (final_bytes, migrated_from) = if original_version < self.current_version {
            let upgraded = self.migrations.migrate_bytes(
                original_version,
                self.current_version,
                header.encoding,
                payload_bytes,
            )?;
            (upgraded, Some(original_version))
        } else {
            (payload_bytes, None)
        };

        let data: T = decode_payload(&final_bytes, header.encoding)?;
        Ok(LoadedSave {
            header,
            data,
            migrated_from,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::{MigrationRegistry, SaveCodec, SaveData};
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
            .register_typed::<SaveData<SnapshotV1>, SaveData<SnapshotV2>, _>(1, |old| {
                Ok(SaveData {
                    schema_version: 2,
                    next_persistent_id: old.next_persistent_id,
                    payload: SnapshotV2 {
                        entity_id: old.payload.entity_id,
                        score: u64::from(old.payload.score),
                        tag: String::from("migrated_v2"),
                    },
                })
            })
            .register_typed::<SaveData<SnapshotV2>, SaveData<SnapshotV3>, _>(2, |old| {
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
            });

        assert!(v3_codec.validate_migrations(1).is_ok());

        for encoding in [PayloadEncoding::Ron, PayloadEncoding::MsgPackNamed] {
            let v1_codec = SaveCodec::<SaveData<SnapshotV1>>::new(1, encoding, ChecksumKind::Crc32);
            let Ok(encoded) = v1_codec.encode(&v1_dto, &preview) else {
                panic!("encode v1 failed");
            };

            let loaded = v3_codec.decode(&encoded);
            assert!(loaded.is_ok());
            if let Ok(loaded) = loaded {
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
    fn migration_chain_validation_detects_cycles_gaps_and_duplicates() {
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

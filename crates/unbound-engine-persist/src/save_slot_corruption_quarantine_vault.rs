//! 确定性存档槽位校验失败隔离与健康副本回退保险库。
//!
//! 在检测到存档载荷 BLAKE3 摘要不匹配、载荷为空/超限、过期世代或结构损坏时，
//! 将受损快照隔离留证（按 FIFO 容量上限淘汰）并确定性回退至该槽位最新的已验签健康世代。
//! 全程仅使用整数与字节摘要运算，以及确定性有序容器（`BTreeMap` / `VecDeque`）。

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

/// 保险库状态哈希的域分隔前缀。
pub const SAVE_SLOT_CORRUPTION_QUARANTINE_VAULT_STATE_DOMAIN: &[u8] =
    b"unbound.persist.save_slot_corruption_quarantine_vault.v1";

/// 默认每槽位保留的已验签健康副本环形历史上限。
pub const DEFAULT_VAULT_HEALTHY_RING_CAPACITY: usize = 4;

/// 默认每槽位隔离区 FIFO 容量上限。
pub const DEFAULT_VAULT_QUARANTINE_CAPACITY: usize = 8;

/// 默认单次提交载荷的最大允许字节数（16 MiB）。
pub const DEFAULT_VAULT_MAX_PAYLOAD_BYTES: u64 = 16 * 1024 * 1024;

/// 计算存档载荷的确定性 BLAKE3 摘要。
#[must_use]
pub fn compute_vault_payload_digest(payload: &[u8]) -> [u8; 32] {
    *blake3::hash(payload).as_bytes()
}

/// 保险库容量与载荷上限配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineVaultConfig {
    /// 每个槽位健康副本环形历史的最大保留份数（至少为 1）。
    pub healthy_ring_capacity: usize,
    /// 每个槽位隔离区 FIFO 队列的最大保留条数（至少为 1）。
    pub quarantine_capacity: usize,
    /// 单次提交允许的最大载荷字节数（至少为 1）。
    pub max_payload_bytes: u64,
}

impl Default for QuarantineVaultConfig {
    fn default() -> Self {
        Self {
            healthy_ring_capacity: DEFAULT_VAULT_HEALTHY_RING_CAPACITY,
            quarantine_capacity: DEFAULT_VAULT_QUARANTINE_CAPACITY,
            max_payload_bytes: DEFAULT_VAULT_MAX_PAYLOAD_BYTES,
        }
    }
}

impl QuarantineVaultConfig {
    /// 构造并校验保险库配置。
    ///
    /// # Errors
    /// 当任一容量或字节上限为 0 时返回 `QuarantineVaultError::InvalidConfig`。
    pub fn new(
        healthy_ring_capacity: usize,
        quarantine_capacity: usize,
        max_payload_bytes: u64,
    ) -> Result<Self, QuarantineVaultError> {
        let cfg = Self {
            healthy_ring_capacity,
            quarantine_capacity,
            max_payload_bytes,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// 校验配置参数是否满足不变量。
    ///
    /// # Errors
    /// 当任一容量或字节上限为 0 时返回 `QuarantineVaultError::InvalidConfig`。
    pub fn validate(&self) -> Result<(), QuarantineVaultError> {
        if self.healthy_ring_capacity == 0 {
            return Err(QuarantineVaultError::InvalidConfig {
                reason: "healthy_ring_capacity must be at least 1",
            });
        }
        if self.quarantine_capacity == 0 {
            return Err(QuarantineVaultError::InvalidConfig {
                reason: "quarantine_capacity must be at least 1",
            });
        }
        if self.max_payload_bytes == 0 {
            return Err(QuarantineVaultError::InvalidConfig {
                reason: "max_payload_bytes must be at least 1",
            });
        }
        Ok(())
    }
}

/// 存档槽位损坏或校验失败原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum VaultCorruptionKind {
    /// 计算出的 BLAKE3 摘要与期望摘要不一致。
    DigestMismatch {
        /// 期望的 BLAKE3 摘要。
        expected: [u8; 32],
        /// 实际计算出的 BLAKE3 摘要。
        actual: [u8; 32],
    },
    /// 提交的载荷为空。
    EmptyPayload,
    /// 提交的载荷超过配置的最大字节数限制。
    PayloadTooLarge {
        /// 实际字节长度。
        byte_len: u64,
        /// 允许的最大字节长度。
        max_bytes: u64,
    },
    /// 外部解码或结构校验发现格式/结构损坏。
    StructuralMalformed {
        /// 确定性结构错误码。
        code: u32,
    },
    /// 提交世代号不大于当前最新健康世代号，拒绝回写旧世代。
    StaleGeneration {
        /// 本次提交的世代号。
        submitted: u64,
        /// 当前槽位最新健康世代号。
        latest_healthy: u64,
    },
}

impl VaultCorruptionKind {
    fn feed_hash(&self, hasher: &mut blake3::Hasher) {
        match self {
            Self::DigestMismatch { expected, actual } => {
                hasher.update(&[0]);
                hasher.update(expected);
                hasher.update(actual);
            }
            Self::EmptyPayload => {
                hasher.update(&[1]);
            }
            Self::PayloadTooLarge {
                byte_len,
                max_bytes,
            } => {
                hasher.update(&[2]);
                hasher.update(&byte_len.to_le_bytes());
                hasher.update(&max_bytes.to_le_bytes());
            }
            Self::StructuralMalformed { code } => {
                hasher.update(&[3]);
                hasher.update(&code.to_le_bytes());
            }
            Self::StaleGeneration {
                submitted,
                latest_healthy,
            } => {
                hasher.update(&[4]);
                hasher.update(&submitted.to_le_bytes());
                hasher.update(&latest_healthy.to_le_bytes());
            }
        }
    }
}

/// 槽位当前健康度分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VaultSlotHealth {
    /// 尚无健康副本与隔离记录。
    Empty,
    /// 存在已验签健康副本，且隔离区清空无待处理损坏记录。
    Healthy,
    /// 存在可用健康副本（已安全回退），但隔离区仍存有未清理的损坏证据。
    Degraded,
    /// 发生过损坏隔离，但该槽位没有任何可用健康副本可回退。
    CriticalNoHealthyFallback,
}

/// 已通过 BLAKE3 验签的健康存档世代副本。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthyGenerationCopy {
    /// 单调递增的存档世代号。
    pub generation: u64,
    /// 提交时的确定性逻辑 tick。
    pub committed_tick: u64,
    /// 载荷字节大小。
    pub byte_size: u64,
    /// 已验证的 BLAKE3 摘要。
    pub digest: [u8; 32],
    /// 原始健康存档字节载荷。
    pub payload: Vec<u8>,
}

/// 被隔离留证的受损存档快照记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedSnapshot {
    /// 保险库全局单调递增的隔离序号。
    pub quarantine_seq: u64,
    /// 所属槽位标识。
    pub slot_id: String,
    /// 触发损坏时尝试提交或校验的世代号。
    pub attempted_generation: u64,
    /// 隔离时的确定性逻辑 tick。
    pub quarantined_tick: u64,
    /// 受损原始载荷的字节长度。
    pub byte_size: u64,
    /// 受损载荷的实际 BLAKE3 摘要。
    pub actual_digest: [u8; 32],
    /// 期望的 BLAKE3 摘要（若调用方提供）。
    pub expected_digest: Option<[u8; 32]>,
    /// 损坏原因分类。
    pub reason: VaultCorruptionKind,
    /// 隔离留证的受损载荷字节（若超过 `max_payload_bytes`，按上限截断留证）。
    pub evidence_payload: Vec<u8>,
    /// 若本次损坏触发了自动回退，记录回退目标健康世代号。
    pub rolled_back_to_generation: Option<u64>,
}

/// 存档提交或结构损坏隔离的确定性执行结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultCommitOutcome {
    /// 载荷校验通过，已写入健康副本环形历史。
    Committed {
        /// 新写入的健康世代号。
        generation: u64,
        /// 已验证的 BLAKE3 摘要。
        digest: [u8; 32],
        /// 载荷字节大小。
        byte_size: u64,
        /// 若健康环形历史已满，被挤出的最旧健康世代号。
        evicted_healthy_generation: Option<u64>,
    },
    /// 载荷损坏已隔离留证，并确定性回退至最新已验签健康世代。
    QuarantinedAndRolledBack {
        /// 本次分配的隔离序号。
        quarantine_seq: u64,
        /// 损坏原因。
        reason: VaultCorruptionKind,
        /// 自动回退到的最新健康世代号。
        rolled_back_generation: u64,
        /// 回退目标健康世代的 BLAKE3 摘要。
        rolled_back_digest: [u8; 32],
        /// 若隔离区已满，按 FIFO 淘汰的最旧隔离序号。
        evicted_quarantine_seq: Option<u64>,
    },
    /// 载荷损坏已隔离留证，但该槽位尚无任何可用健康副本可回退。
    QuarantinedWithoutFallback {
        /// 本次分配的隔离序号。
        quarantine_seq: u64,
        /// 损坏原因。
        reason: VaultCorruptionKind,
        /// 若隔离区已满，按 FIFO 淘汰的最旧隔离序号。
        evicted_quarantine_seq: Option<u64>,
    },
}

/// 单个存档槽位的健康、回退与隔离诊断视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSlotDiagnostics {
    /// 槽位标识。
    pub slot_id: String,
    /// 当前槽位健康度。
    pub health: VaultSlotHealth,
    /// 当前生效的最新健康世代号。
    pub active_healthy_generation: Option<u64>,
    /// 当前生效的最新健康世代摘要。
    pub active_healthy_digest: Option<[u8; 32]>,
    /// 当前保留的健康副本数量。
    pub healthy_copy_count: usize,
    /// 当前保留健康副本的总字节大小。
    pub healthy_total_bytes: u64,
    /// 当前隔离区留证记录数量。
    pub quarantine_count: usize,
    /// 当前隔离区留证证据总字节大小。
    pub quarantine_total_bytes: u64,
    /// 累计成功提交次数。
    pub commit_success_count: u64,
    /// 累计触发损坏隔离次数。
    pub corruption_quarantine_count: u64,
    /// 累计自动回退次数。
    pub rollback_count: u64,
    /// 累计隔离区 FIFO 淘汰次数。
    pub fifo_eviction_count: u64,
    /// 累计手动清理隔离记录次数。
    pub manual_purge_count: u64,
}

/// 保险库全局汇总诊断信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSummaryDiagnostics {
    /// 已纳管槽位总数。
    pub slot_count: usize,
    /// 健康槽位数。
    pub healthy_slot_count: usize,
    /// 降级（已回退但隔离区有留证）槽位数。
    pub degraded_slot_count: usize,
    /// 危急（无健康副本可回退）槽位数。
    pub critical_slot_count: usize,
    /// 全库健康副本总数。
    pub total_healthy_copies: usize,
    /// 全库当前隔离记录总数。
    pub total_quarantined_entries: usize,
    /// 全库累计自动回退次数。
    pub total_rollbacks: u64,
    /// 全库累计隔离区 FIFO 淘汰次数。
    pub total_fifo_evictions: u64,
    /// 全库累计手动清理次数。
    pub total_manual_purges: u64,
}

/// 保险库操作错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarantineVaultError {
    /// 槽位标识为空或仅包含空白字符。
    InvalidSlotId,
    /// 配置参数非法。
    InvalidConfig {
        /// 错误原因说明。
        reason: &'static str,
    },
    /// 指定槽位不存在。
    SlotNotFound {
        /// 槽位标识。
        slot_id: String,
    },
    /// 指定隔离记录不存在。
    QuarantineEntryNotFound {
        /// 槽位标识。
        slot_id: String,
        /// 隔离序号。
        quarantine_seq: u64,
    },
}

impl fmt::Display for QuarantineVaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSlotId => write!(f, "save slot id must not be empty"),
            Self::InvalidConfig { reason } => {
                write!(f, "invalid quarantine vault config: {reason}")
            }
            Self::SlotNotFound { slot_id } => write!(f, "save slot not found: {slot_id}"),
            Self::QuarantineEntryNotFound {
                slot_id,
                quarantine_seq,
            } => write!(
                f,
                "quarantine entry #{quarantine_seq} not found in slot '{slot_id}'"
            ),
        }
    }
}

impl std::error::Error for QuarantineVaultError {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct SlotVaultEntry {
    healthy_history: VecDeque<HealthyGenerationCopy>,
    quarantine_queue: VecDeque<QuarantinedSnapshot>,
    commit_success_count: u64,
    corruption_quarantine_count: u64,
    rollback_count: u64,
    fifo_eviction_count: u64,
    manual_purge_count: u64,
}

impl SlotVaultEntry {
    fn health(&self) -> VaultSlotHealth {
        match (
            self.healthy_history.is_empty(),
            self.quarantine_queue.is_empty(),
        ) {
            (true, true) => VaultSlotHealth::Empty,
            (false, true) => VaultSlotHealth::Healthy,
            (false, false) => VaultSlotHealth::Degraded,
            (true, false) => VaultSlotHealth::CriticalNoHealthyFallback,
        }
    }

    fn diagnostics(&self, slot_id: &str) -> VaultSlotDiagnostics {
        let active = self.healthy_history.back();
        let healthy_total_bytes = self
            .healthy_history
            .iter()
            .fold(0_u64, |acc, copy| acc.saturating_add(copy.byte_size));
        let quarantine_total_bytes = self
            .quarantine_queue
            .iter()
            .fold(0_u64, |acc, entry| acc.saturating_add(entry.byte_size));

        VaultSlotDiagnostics {
            slot_id: slot_id.to_owned(),
            health: self.health(),
            active_healthy_generation: active.map(|copy| copy.generation),
            active_healthy_digest: active.map(|copy| copy.digest),
            healthy_copy_count: self.healthy_history.len(),
            healthy_total_bytes,
            quarantine_count: self.quarantine_queue.len(),
            quarantine_total_bytes,
            commit_success_count: self.commit_success_count,
            corruption_quarantine_count: self.corruption_quarantine_count,
            rollback_count: self.rollback_count,
            fifo_eviction_count: self.fifo_eviction_count,
            manual_purge_count: self.manual_purge_count,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VaultState {
    config: QuarantineVaultConfig,
    next_quarantine_seq: u64,
    slots: BTreeMap<String, SlotVaultEntry>,
}

impl VaultState {
    fn new(config: QuarantineVaultConfig) -> Self {
        Self {
            config,
            next_quarantine_seq: 1,
            slots: BTreeMap::new(),
        }
    }

    fn reset_runtime_keeping_config(&mut self) {
        self.next_quarantine_seq = 1;
        self.slots.clear();
    }
}

/// 确定性存档槽位校验失败隔离与健康副本回退保险库。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveSlotCorruptionQuarantineVault {
    state: VaultState,
    pie_snapshot: Option<VaultState>,
}

impl Default for SaveSlotCorruptionQuarantineVault {
    fn default() -> Self {
        Self::new()
    }
}

impl SaveSlotCorruptionQuarantineVault {
    /// 使用默认配置创建保险库实例。
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: VaultState::new(QuarantineVaultConfig::default()),
            pie_snapshot: None,
        }
    }

    /// 使用自定义配置创建保险库实例。
    ///
    /// # Errors
    /// 当配置参数不满足最小容量不变量时返回 `QuarantineVaultError::InvalidConfig`。
    pub fn with_config(config: QuarantineVaultConfig) -> Result<Self, QuarantineVaultError> {
        config.validate()?;
        Ok(Self {
            state: VaultState::new(config),
            pie_snapshot: None,
        })
    }

    /// 获取当前生效的配置。
    #[must_use]
    pub const fn config(&self) -> QuarantineVaultConfig {
        self.state.config
    }

    /// 更新配置，并对已有槽位的健康历史与隔离区按 FIFO 裁剪到新容量上限。
    ///
    /// # Errors
    /// 当配置参数非法时返回 `QuarantineVaultError::InvalidConfig`。
    pub fn update_config(
        &mut self,
        config: QuarantineVaultConfig,
    ) -> Result<(), QuarantineVaultError> {
        config.validate()?;
        self.state.config = config;
        for slot in self.state.slots.values_mut() {
            while slot.healthy_history.len() > config.healthy_ring_capacity {
                let _ = slot.healthy_history.pop_front();
            }
            while slot.quarantine_queue.len() > config.quarantine_capacity {
                let _ = slot.quarantine_queue.pop_front();
                slot.fifo_eviction_count = slot.fifo_eviction_count.saturating_add(1);
            }
        }
        Ok(())
    }

    /// 提交待写入的存档载荷并执行确定性 BLAKE3 摘要核验。
    ///
    /// - 校验通过时：写入槽位健康副本环形历史；超出容量时自动挤出最旧健康世代。
    /// - 校验失败时（空载荷、超限、摘要不匹配或过期世代）：自动隔离留证（超限时 FIFO 淘汰），
    ///   并确定性回退至该槽位最新的已验签健康世代（若存在）。
    ///
    /// # Errors
    /// 当 `slot_id` 为空或仅包含空白字符时返回 `QuarantineVaultError::InvalidSlotId`。
    pub fn commit_verified_payload(
        &mut self,
        slot_id: &str,
        generation: u64,
        tick: u64,
        payload: Vec<u8>,
        expected_digest: [u8; 32],
    ) -> Result<VaultCommitOutcome, QuarantineVaultError> {
        validate_slot_id(slot_id)?;

        let byte_size = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        let actual_digest = compute_vault_payload_digest(&payload);

        if payload.is_empty() {
            return Ok(self.record_quarantine_and_rollback(
                slot_id,
                generation,
                tick,
                payload,
                byte_size,
                actual_digest,
                Some(expected_digest),
                VaultCorruptionKind::EmptyPayload,
            ));
        }

        if byte_size > self.state.config.max_payload_bytes {
            return Ok(self.record_quarantine_and_rollback(
                slot_id,
                generation,
                tick,
                payload,
                byte_size,
                actual_digest,
                Some(expected_digest),
                VaultCorruptionKind::PayloadTooLarge {
                    byte_len: byte_size,
                    max_bytes: self.state.config.max_payload_bytes,
                },
            ));
        }

        if actual_digest != expected_digest {
            return Ok(self.record_quarantine_and_rollback(
                slot_id,
                generation,
                tick,
                payload,
                byte_size,
                actual_digest,
                Some(expected_digest),
                VaultCorruptionKind::DigestMismatch {
                    expected: expected_digest,
                    actual: actual_digest,
                },
            ));
        }

        if let Some(latest_gen) = self
            .state
            .slots
            .get(slot_id)
            .and_then(|slot| slot.healthy_history.back())
            .map(|copy| copy.generation)
            && generation <= latest_gen
        {
            return Ok(self.record_quarantine_and_rollback(
                slot_id,
                generation,
                tick,
                payload,
                byte_size,
                actual_digest,
                Some(expected_digest),
                VaultCorruptionKind::StaleGeneration {
                    submitted: generation,
                    latest_healthy: latest_gen,
                },
            ));
        }

        let healthy_cap = self.state.config.healthy_ring_capacity;
        let slot = self.state.slots.entry(slot_id.to_owned()).or_default();
        let evicted_healthy_generation = if slot.healthy_history.len() >= healthy_cap {
            slot.healthy_history.pop_front().map(|old| old.generation)
        } else {
            None
        };

        slot.healthy_history.push_back(HealthyGenerationCopy {
            generation,
            committed_tick: tick,
            byte_size,
            digest: actual_digest,
            payload,
        });
        slot.commit_success_count = slot.commit_success_count.saturating_add(1);

        Ok(VaultCommitOutcome::Committed {
            generation,
            digest: actual_digest,
            byte_size,
            evicted_healthy_generation,
        })
    }

    /// 记录外部解码器/结构检查器上报的结构损坏快照，执行隔离留证与确定性健康副本回退。
    ///
    /// # Errors
    /// 当 `slot_id` 为空或仅包含空白字符时返回 `QuarantineVaultError::InvalidSlotId`。
    pub fn quarantine_structural_corruption(
        &mut self,
        slot_id: &str,
        attempted_generation: u64,
        tick: u64,
        payload: Vec<u8>,
        expected_digest: Option<[u8; 32]>,
        structural_error_code: u32,
    ) -> Result<VaultCommitOutcome, QuarantineVaultError> {
        validate_slot_id(slot_id)?;

        let byte_size = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        let actual_digest = compute_vault_payload_digest(&payload);

        Ok(self.record_quarantine_and_rollback(
            slot_id,
            attempted_generation,
            tick,
            payload,
            byte_size,
            actual_digest,
            expected_digest,
            VaultCorruptionKind::StructuralMalformed {
                code: structural_error_code,
            },
        ))
    }

    /// 对指定槽位当前最新健康副本重新执行 BLAKE3 验签；
    /// 若发现当前副本已损坏，则将其弹出隔离并向更早健康世代连续回溯，
    /// 直至找到最新可通过验签的健康副本或健康历史耗尽。
    ///
    /// # Errors
    /// 当 `slot_id` 为空时返回 `InvalidSlotId`，当槽位不存在时返回 `SlotNotFound`。
    pub fn verify_active_or_rollback(
        &mut self,
        slot_id: &str,
        tick: u64,
    ) -> Result<Option<&HealthyGenerationCopy>, QuarantineVaultError> {
        validate_slot_id(slot_id)?;
        if !self.state.slots.contains_key(slot_id) {
            return Err(QuarantineVaultError::SlotNotFound {
                slot_id: slot_id.to_owned(),
            });
        }

        loop {
            let corrupted = self
                .state
                .slots
                .get(slot_id)
                .and_then(|slot| slot.healthy_history.back())
                .and_then(|copy| {
                    let actual_digest = compute_vault_payload_digest(&copy.payload);
                    if actual_digest == copy.digest {
                        None
                    } else {
                        Some(actual_digest)
                    }
                });

            let Some(actual_digest) = corrupted else {
                break;
            };

            let popped = self
                .state
                .slots
                .get_mut(slot_id)
                .and_then(|slot| slot.healthy_history.pop_back());

            if let Some(bad_copy) = popped {
                let _ = self.record_quarantine_and_rollback(
                    slot_id,
                    bad_copy.generation,
                    tick,
                    bad_copy.payload,
                    bad_copy.byte_size,
                    actual_digest,
                    Some(bad_copy.digest),
                    VaultCorruptionKind::DigestMismatch {
                        expected: bad_copy.digest,
                        actual: actual_digest,
                    },
                );
            }
        }

        Ok(self
            .state
            .slots
            .get(slot_id)
            .and_then(|slot| slot.healthy_history.back()))
    }

    /// 模拟或注入存储介质位翻转（供测试与故障注入演练使用，仅限公开 API 可控修改）。
    ///
    /// # Errors
    /// 当槽位不存在时返回 `QuarantineVaultError::SlotNotFound`。
    pub fn tamper_latest_healthy_byte_for_test(
        &mut self,
        slot_id: &str,
        byte_index: usize,
        xor_mask: u8,
    ) -> Result<bool, QuarantineVaultError> {
        validate_slot_id(slot_id)?;
        let Some(slot) = self.state.slots.get_mut(slot_id) else {
            return Err(QuarantineVaultError::SlotNotFound {
                slot_id: slot_id.to_owned(),
            });
        };
        let Some(latest) = slot.healthy_history.back_mut() else {
            return Ok(false);
        };
        let Some(byte) = latest.payload.get_mut(byte_index) else {
            return Ok(false);
        };
        *byte ^= xor_mask;
        Ok(true)
    }

    /// 获取指定槽位当前最新的健康副本。
    #[must_use]
    pub fn latest_healthy(&self, slot_id: &str) -> Option<&HealthyGenerationCopy> {
        self.state
            .slots
            .get(slot_id)
            .and_then(|slot| slot.healthy_history.back())
    }

    /// 获取指定槽位的健康副本环形历史（从最旧到最新）。
    #[must_use]
    pub fn healthy_history(&self, slot_id: &str) -> Option<&VecDeque<HealthyGenerationCopy>> {
        self.state
            .slots
            .get(slot_id)
            .map(|slot| &slot.healthy_history)
    }

    /// 获取指定槽位的隔离区留证队列（按 FIFO 顺序，从最旧到最新）。
    #[must_use]
    pub fn quarantine_records(&self, slot_id: &str) -> Option<&VecDeque<QuarantinedSnapshot>> {
        self.state
            .slots
            .get(slot_id)
            .map(|slot| &slot.quarantine_queue)
    }

    /// 按隔离序号手动清理指定槽位中的单条隔离记录。
    ///
    /// # Errors
    /// 槽位为空、不存在或隔离序号未找到时返回相应错误。
    pub fn purge_quarantine_entry(
        &mut self,
        slot_id: &str,
        quarantine_seq: u64,
    ) -> Result<QuarantinedSnapshot, QuarantineVaultError> {
        validate_slot_id(slot_id)?;
        let Some(slot) = self.state.slots.get_mut(slot_id) else {
            return Err(QuarantineVaultError::SlotNotFound {
                slot_id: slot_id.to_owned(),
            });
        };
        let Some(pos) = slot
            .quarantine_queue
            .iter()
            .position(|entry| entry.quarantine_seq == quarantine_seq)
        else {
            return Err(QuarantineVaultError::QuarantineEntryNotFound {
                slot_id: slot_id.to_owned(),
                quarantine_seq,
            });
        };
        let Some(removed) = slot.quarantine_queue.remove(pos) else {
            return Err(QuarantineVaultError::QuarantineEntryNotFound {
                slot_id: slot_id.to_owned(),
                quarantine_seq,
            });
        };
        slot.manual_purge_count = slot.manual_purge_count.saturating_add(1);
        Ok(removed)
    }

    /// 手动清空指定槽位的全部隔离留证记录，返回清理条数。
    ///
    /// # Errors
    /// 当槽位为空或不存在时返回相应错误。
    pub fn purge_slot_quarantine(&mut self, slot_id: &str) -> Result<usize, QuarantineVaultError> {
        validate_slot_id(slot_id)?;
        let Some(slot) = self.state.slots.get_mut(slot_id) else {
            return Err(QuarantineVaultError::SlotNotFound {
                slot_id: slot_id.to_owned(),
            });
        };
        let removed_count = slot.quarantine_queue.len();
        slot.quarantine_queue.clear();
        let added = u64::try_from(removed_count).unwrap_or(u64::MAX);
        slot.manual_purge_count = slot.manual_purge_count.saturating_add(added);
        Ok(removed_count)
    }

    /// 手动清空所有槽位的隔离留证记录，返回总清理条数。
    pub fn purge_all_quarantine(&mut self) -> usize {
        let mut total_removed = 0_usize;
        for slot in self.state.slots.values_mut() {
            let count = slot.quarantine_queue.len();
            if count > 0 {
                slot.quarantine_queue.clear();
                let added = u64::try_from(count).unwrap_or(u64::MAX);
                slot.manual_purge_count = slot.manual_purge_count.saturating_add(added);
                total_removed = total_removed.saturating_add(count);
            }
        }
        total_removed
    }

    /// 查询单个槽位的健康度、回退计数与隔离诊断信息。
    #[must_use]
    pub fn slot_diagnostics(&self, slot_id: &str) -> Option<VaultSlotDiagnostics> {
        self.state
            .slots
            .get(slot_id)
            .map(|slot| slot.diagnostics(slot_id))
    }

    /// 按确定性字典序返回所有已纳管槽位的诊断列表。
    #[must_use]
    pub fn all_slot_diagnostics(&self) -> Vec<VaultSlotDiagnostics> {
        self.state
            .slots
            .iter()
            .map(|(slot_id, slot)| slot.diagnostics(slot_id))
            .collect()
    }

    /// 查询保险库全局汇总诊断信息。
    #[must_use]
    pub fn summary_diagnostics(&self) -> VaultSummaryDiagnostics {
        let mut summary = VaultSummaryDiagnostics {
            slot_count: self.state.slots.len(),
            healthy_slot_count: 0,
            degraded_slot_count: 0,
            critical_slot_count: 0,
            total_healthy_copies: 0,
            total_quarantined_entries: 0,
            total_rollbacks: 0,
            total_fifo_evictions: 0,
            total_manual_purges: 0,
        };

        for slot in self.state.slots.values() {
            match slot.health() {
                VaultSlotHealth::Empty => {}
                VaultSlotHealth::Healthy => {
                    summary.healthy_slot_count = summary.healthy_slot_count.saturating_add(1);
                }
                VaultSlotHealth::Degraded => {
                    summary.degraded_slot_count = summary.degraded_slot_count.saturating_add(1);
                }
                VaultSlotHealth::CriticalNoHealthyFallback => {
                    summary.critical_slot_count = summary.critical_slot_count.saturating_add(1);
                }
            }
            summary.total_healthy_copies = summary
                .total_healthy_copies
                .saturating_add(slot.healthy_history.len());
            summary.total_quarantined_entries = summary
                .total_quarantined_entries
                .saturating_add(slot.quarantine_queue.len());
            summary.total_rollbacks = summary.total_rollbacks.saturating_add(slot.rollback_count);
            summary.total_fifo_evictions = summary
                .total_fifo_evictions
                .saturating_add(slot.fifo_eviction_count);
            summary.total_manual_purges = summary
                .total_manual_purges
                .saturating_add(slot.manual_purge_count);
        }

        summary
    }

    /// 清空运行时槽位与序号状态（保留当前配置），供 PIE 重置使用。
    pub fn reset_for_pie(&mut self) {
        self.state.reset_runtime_keeping_config();
    }

    /// 计算当前保险库完整状态的确定性 BLAKE3 哈希。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAVE_SLOT_CORRUPTION_QUARANTINE_VAULT_STATE_DOMAIN);
        hasher.update(
            &u64::try_from(self.state.config.healthy_ring_capacity)
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        hasher.update(
            &u64::try_from(self.state.config.quarantine_capacity)
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        hasher.update(&self.state.config.max_payload_bytes.to_le_bytes());
        hasher.update(&self.state.next_quarantine_seq.to_le_bytes());
        hasher.update(
            &u64::try_from(self.state.slots.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );

        for (slot_id, slot) in &self.state.slots {
            feed_str(&mut hasher, slot_id);
            hasher.update(&slot.commit_success_count.to_le_bytes());
            hasher.update(&slot.corruption_quarantine_count.to_le_bytes());
            hasher.update(&slot.rollback_count.to_le_bytes());
            hasher.update(&slot.fifo_eviction_count.to_le_bytes());
            hasher.update(&slot.manual_purge_count.to_le_bytes());

            hasher.update(
                &u64::try_from(slot.healthy_history.len())
                    .unwrap_or(u64::MAX)
                    .to_le_bytes(),
            );
            for copy in &slot.healthy_history {
                hasher.update(&copy.generation.to_le_bytes());
                hasher.update(&copy.committed_tick.to_le_bytes());
                hasher.update(&copy.byte_size.to_le_bytes());
                hasher.update(&copy.digest);
                feed_bytes(&mut hasher, &copy.payload);
            }

            hasher.update(
                &u64::try_from(slot.quarantine_queue.len())
                    .unwrap_or(u64::MAX)
                    .to_le_bytes(),
            );
            for entry in &slot.quarantine_queue {
                hasher.update(&entry.quarantine_seq.to_le_bytes());
                feed_str(&mut hasher, &entry.slot_id);
                hasher.update(&entry.attempted_generation.to_le_bytes());
                hasher.update(&entry.quarantined_tick.to_le_bytes());
                hasher.update(&entry.byte_size.to_le_bytes());
                hasher.update(&entry.actual_digest);
                match entry.expected_digest {
                    Some(digest) => {
                        hasher.update(&[1]);
                        hasher.update(&digest);
                    }
                    None => {
                        hasher.update(&[0]);
                    }
                }
                entry.reason.feed_hash(&mut hasher);
                feed_bytes(&mut hasher, &entry.evidence_payload);
                match entry.rolled_back_to_generation {
                    Some(gen_id) => {
                        hasher.update(&[1]);
                        hasher.update(&gen_id.to_le_bytes());
                    }
                    None => {
                        hasher.update(&[0]);
                    }
                }
            }
        }

        *hasher.finalize().as_bytes()
    }

    #[allow(clippy::too_many_arguments)]
    fn record_quarantine_and_rollback(
        &mut self,
        slot_id: &str,
        attempted_generation: u64,
        tick: u64,
        mut payload: Vec<u8>,
        byte_size: u64,
        actual_digest: [u8; 32],
        expected_digest: Option<[u8; 32]>,
        reason: VaultCorruptionKind,
    ) -> VaultCommitOutcome {
        let max_evidence_len =
            usize::try_from(self.state.config.max_payload_bytes).unwrap_or(usize::MAX);
        if payload.len() > max_evidence_len {
            payload.truncate(max_evidence_len);
        }

        let quarantine_seq = self.state.next_quarantine_seq;
        self.state.next_quarantine_seq = self.state.next_quarantine_seq.saturating_add(1);

        let quarantine_cap = self.state.config.quarantine_capacity;
        let slot = self.state.slots.entry(slot_id.to_owned()).or_default();

        let evicted_quarantine_seq = if slot.quarantine_queue.len() >= quarantine_cap {
            slot.fifo_eviction_count = slot.fifo_eviction_count.saturating_add(1);
            slot.quarantine_queue
                .pop_front()
                .map(|old| old.quarantine_seq)
        } else {
            None
        };

        let fallback = slot
            .healthy_history
            .back()
            .map(|copy| (copy.generation, copy.digest));

        slot.quarantine_queue.push_back(QuarantinedSnapshot {
            quarantine_seq,
            slot_id: slot_id.to_owned(),
            attempted_generation,
            quarantined_tick: tick,
            byte_size,
            actual_digest,
            expected_digest,
            reason,
            evidence_payload: payload,
            rolled_back_to_generation: fallback.map(|(gen_id, _)| gen_id),
        });
        slot.corruption_quarantine_count = slot.corruption_quarantine_count.saturating_add(1);

        if let Some((rolled_back_generation, rolled_back_digest)) = fallback {
            slot.rollback_count = slot.rollback_count.saturating_add(1);
            VaultCommitOutcome::QuarantinedAndRolledBack {
                quarantine_seq,
                reason,
                rolled_back_generation,
                rolled_back_digest,
                evicted_quarantine_seq,
            }
        } else {
            VaultCommitOutcome::QuarantinedWithoutFallback {
                quarantine_seq,
                reason,
                evicted_quarantine_seq,
            }
        }
    }
}

impl PieParticipant for SaveSlotCorruptionQuarantineVault {
    fn participant_name(&self) -> &'static str {
        "SaveSlotCorruptionQuarantineVault"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.state.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.state = saved;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_slot_id(slot_id: &str) -> Result<(), QuarantineVaultError> {
    if slot_id.trim().is_empty() {
        return Err(QuarantineVaultError::InvalidSlotId);
    }
    Ok(())
}

fn feed_str(hasher: &mut blake3::Hasher, value: &str) {
    feed_bytes(hasher, value.as_bytes());
}

fn feed_bytes(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::{
        QuarantineVaultConfig, QuarantineVaultError, SaveSlotCorruptionQuarantineVault,
        VaultCommitOutcome, VaultCorruptionKind, VaultSlotHealth, compute_vault_payload_digest,
    };
    use unbound_engine_core::pie::PieParticipant;

    #[test]
    fn rejects_zero_config_and_empty_slot_id() {
        assert_eq!(
            QuarantineVaultConfig::new(0, 4, 1024),
            Err(QuarantineVaultError::InvalidConfig {
                reason: "healthy_ring_capacity must be at least 1"
            })
        );
        assert_eq!(
            QuarantineVaultConfig::new(2, 0, 1024),
            Err(QuarantineVaultError::InvalidConfig {
                reason: "quarantine_capacity must be at least 1"
            })
        );
        assert_eq!(
            QuarantineVaultConfig::new(2, 4, 0),
            Err(QuarantineVaultError::InvalidConfig {
                reason: "max_payload_bytes must be at least 1"
            })
        );

        let mut vault = SaveSlotCorruptionQuarantineVault::new();
        let digest = compute_vault_payload_digest(b"abc");
        assert_eq!(
            vault.commit_verified_payload("   ", 1, 10, b"abc".to_vec(), digest),
            Err(QuarantineVaultError::InvalidSlotId)
        );
    }

    #[test]
    fn healthy_ring_history_evicts_oldest_generation_deterministically() {
        let Ok(cfg) = QuarantineVaultConfig::new(2, 4, 1024) else {
            panic!("valid config expected");
        };
        let Ok(mut vault) = SaveSlotCorruptionQuarantineVault::with_config(cfg) else {
            panic!("vault creation failed");
        };

        for gen_id in 1_u64..=3 {
            let payload = format!("save-gen-{gen_id}").into_bytes();
            let digest = compute_vault_payload_digest(&payload);
            let Ok(outcome) =
                vault.commit_verified_payload("slot_a", gen_id, gen_id * 10, payload, digest)
            else {
                panic!("commit should succeed");
            };
            let expected_evicted = if gen_id == 3 { Some(1) } else { None };
            assert_eq!(
                outcome,
                VaultCommitOutcome::Committed {
                    generation: gen_id,
                    digest,
                    byte_size: 10,
                    evicted_healthy_generation: expected_evicted,
                }
            );
        }

        let Some(history) = vault.healthy_history("slot_a") else {
            panic!("slot_a history expected");
        };
        let gens: Vec<u64> = history.iter().map(|c| c.generation).collect();
        assert_eq!(gens, vec![2, 3]);
        assert_eq!(
            vault.slot_diagnostics("slot_a").map(|d| d.health),
            Some(VaultSlotHealth::Healthy)
        );
    }

    #[test]
    fn digest_mismatch_quarantines_and_rolls_back_to_latest_healthy() {
        let mut vault = SaveSlotCorruptionQuarantineVault::new();
        let good_payload = b"healthy-gen-1".to_vec();
        let good_digest = compute_vault_payload_digest(&good_payload);
        assert!(matches!(
            vault.commit_verified_payload("main", 1, 100, good_payload, good_digest),
            Ok(VaultCommitOutcome::Committed { generation: 1, .. })
        ));

        let corrupted_payload = b"corrupted-gen-2".to_vec();
        let actual_digest = compute_vault_payload_digest(&corrupted_payload);
        let wrong_expected = [0xAA_u8; 32];
        let Ok(outcome) = vault.commit_verified_payload(
            "main",
            2,
            200,
            corrupted_payload.clone(),
            wrong_expected,
        ) else {
            panic!("quarantine outcome expected");
        };
        assert_eq!(
            outcome,
            VaultCommitOutcome::QuarantinedAndRolledBack {
                quarantine_seq: 1,
                reason: VaultCorruptionKind::DigestMismatch {
                    expected: wrong_expected,
                    actual: actual_digest,
                },
                rolled_back_generation: 1,
                rolled_back_digest: good_digest,
                evicted_quarantine_seq: None,
            }
        );

        let Some(diag) = vault.slot_diagnostics("main") else {
            panic!("diagnostics expected");
        };
        assert_eq!(diag.health, VaultSlotHealth::Degraded);
        assert_eq!(diag.active_healthy_generation, Some(1));
        assert_eq!(diag.rollback_count, 1);
        assert_eq!(diag.quarantine_count, 1);
    }

    #[test]
    fn quarantine_fifo_eviction_and_manual_purge_restore_healthy_state() {
        let Ok(cfg) = QuarantineVaultConfig::new(2, 2, 16) else {
            panic!("valid config expected");
        };
        let Ok(mut vault) = SaveSlotCorruptionQuarantineVault::with_config(cfg) else {
            panic!("vault creation failed");
        };

        let good = b"ok-v1".to_vec();
        let good_digest = compute_vault_payload_digest(&good);
        assert!(
            vault
                .commit_verified_payload("slot_q", 1, 1, good, good_digest)
                .is_ok()
        );

        for attempt in 2_u64..=4 {
            let bad = vec![0x55_u8; 24];
            let bad_digest = compute_vault_payload_digest(&bad);
            let Ok(outcome) =
                vault.commit_verified_payload("slot_q", attempt, attempt * 10, bad, bad_digest)
            else {
                panic!("quarantine expected");
            };
            let expected_evicted = if attempt == 4 { Some(1) } else { None };
            assert_eq!(
                outcome,
                VaultCommitOutcome::QuarantinedAndRolledBack {
                    quarantine_seq: attempt - 1,
                    reason: VaultCorruptionKind::PayloadTooLarge {
                        byte_len: 24,
                        max_bytes: 16,
                    },
                    rolled_back_generation: 1,
                    rolled_back_digest: good_digest,
                    evicted_quarantine_seq: expected_evicted,
                }
            );
        }

        let Some(records) = vault.quarantine_records("slot_q") else {
            panic!("records expected");
        };
        let seqs: Vec<u64> = records.iter().map(|r| r.quarantine_seq).collect();
        assert_eq!(seqs, vec![2, 3]);
        assert_eq!(records[0].evidence_payload.len(), 16);

        assert!(vault.purge_quarantine_entry("slot_q", 2).is_ok());
        assert_eq!(vault.purge_slot_quarantine("slot_q"), Ok(1));

        let Some(diag) = vault.slot_diagnostics("slot_q") else {
            panic!("diagnostics expected");
        };
        assert_eq!(diag.health, VaultSlotHealth::Healthy);
        assert_eq!(diag.fifo_eviction_count, 1);
        assert_eq!(diag.manual_purge_count, 2);
    }

    #[test]
    fn critical_slot_without_healthy_copy_and_stale_generation_rejection() {
        let mut vault = SaveSlotCorruptionQuarantineVault::new();
        let Ok(empty_outcome) =
            vault.commit_verified_payload("fresh", 1, 10, Vec::new(), [0_u8; 32])
        else {
            panic!("empty payload quarantine expected");
        };
        assert_eq!(
            empty_outcome,
            VaultCommitOutcome::QuarantinedWithoutFallback {
                quarantine_seq: 1,
                reason: VaultCorruptionKind::EmptyPayload,
                evicted_quarantine_seq: None,
            }
        );
        assert_eq!(
            vault.slot_diagnostics("fresh").map(|d| d.health),
            Some(VaultSlotHealth::CriticalNoHealthyFallback)
        );

        let payload = b"gen-5-data".to_vec();
        let digest = compute_vault_payload_digest(&payload);
        assert!(matches!(
            vault.commit_verified_payload("fresh", 5, 20, payload.clone(), digest),
            Ok(VaultCommitOutcome::Committed { generation: 5, .. })
        ));

        let Ok(stale_outcome) = vault.commit_verified_payload("fresh", 5, 30, payload, digest)
        else {
            panic!("stale generation quarantine expected");
        };
        assert_eq!(
            stale_outcome,
            VaultCommitOutcome::QuarantinedAndRolledBack {
                quarantine_seq: 2,
                reason: VaultCorruptionKind::StaleGeneration {
                    submitted: 5,
                    latest_healthy: 5,
                },
                rolled_back_generation: 5,
                rolled_back_digest: digest,
                evicted_quarantine_seq: None,
            }
        );
    }

    #[test]
    fn pie_participant_roundtrip_and_state_hash_determinism() {
        let mut vault = SaveSlotCorruptionQuarantineVault::new();
        assert_eq!(
            vault.participant_name(),
            "SaveSlotCorruptionQuarantineVault"
        );

        let p1 = b"baseline-save".to_vec();
        let d1 = compute_vault_payload_digest(&p1);
        assert!(vault.commit_verified_payload("hero", 1, 10, p1, d1).is_ok());

        let hash_before = PieParticipant::state_hash(&vault);
        vault.capture_pie_snapshot();

        assert!(
            vault
                .quarantine_structural_corruption("hero", 2, 20, b"broken".to_vec(), None, 404)
                .is_ok()
        );
        assert_ne!(PieParticipant::state_hash(&vault), hash_before);

        vault.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&vault), hash_before);
        assert_eq!(
            vault.slot_diagnostics("hero").map(|d| d.health),
            Some(VaultSlotHealth::Healthy)
        );

        vault.reset_pie_state();
        assert_eq!(vault.summary_diagnostics().slot_count, 0);
    }
}

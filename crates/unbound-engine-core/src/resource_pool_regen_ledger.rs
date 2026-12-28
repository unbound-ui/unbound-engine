use std::collections::BTreeMap;
use std::fmt;

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const RESOURCE_POOL_REGEN_LEDGER_HASH_DOMAIN: &[u8] =
    b"unbound.core.resource_pool_regen_ledger.v1";

pub const MILLI_PER_UNIT: u64 = 1_000;

const MS_PER_SECOND: u128 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourcePoolKey {
    pub entity_id: u64,
    pub pool_kind: u16,
}

impl ResourcePoolKey {
    pub const fn new(entity_id: u64, pool_kind: u16) -> Self {
        Self {
            entity_id,
            pool_kind,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourcePoolConfig {
    pub max_milli: u64,
    pub regen_per_sec_milli: u64,
    pub regen_delay_ms: u32,
    pub max_shield_milli: u64,
    pub shield_decay_per_sec_milli: u64,
    pub allow_debt: bool,
}

impl ResourcePoolConfig {
    pub const fn new(
        max_milli: u64,
        regen_per_sec_milli: u64,
        regen_delay_ms: u32,
        max_shield_milli: u64,
        shield_decay_per_sec_milli: u64,
        allow_debt: bool,
    ) -> Self {
        Self {
            max_milli,
            regen_per_sec_milli,
            regen_delay_ms,
            max_shield_milli,
            shield_decay_per_sec_milli,
            allow_debt,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReservationId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolMutationFailure {
    PoolNotFound,
    InsufficientResource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolMutationOutcome {
    pub succeeded: bool,
    pub shield_spent_milli: u64,
    pub pool_spent_milli: u64,
    pub remaining_available_milli: i64,
    pub remaining_shield_milli: u64,
    pub failure: Option<PoolMutationFailure>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourcePoolError {
    PoolAlreadyRegistered(ResourcePoolKey),
    PoolNotFound(ResourcePoolKey),
    InsufficientAvailable {
        key: ResourcePoolKey,
        requested_milli: u64,
        available_milli: u64,
    },
    ReservationNotFound(ReservationId),
    ReservationExpired(ReservationId),
    ZeroReservationAmount,
    ReservationIdExhausted,
}

impl fmt::Display for ResourcePoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PoolAlreadyRegistered(key) => write!(
                f,
                "resource pool already registered: entity={} kind={}",
                key.entity_id, key.pool_kind
            ),
            Self::PoolNotFound(key) => write!(
                f,
                "resource pool not found: entity={} kind={}",
                key.entity_id, key.pool_kind
            ),
            Self::InsufficientAvailable {
                key,
                requested_milli,
                available_milli,
            } => write!(
                f,
                "insufficient available resource for entity={} kind={}: requested={} available={}",
                key.entity_id, key.pool_kind, requested_milli, available_milli
            ),
            Self::ReservationNotFound(id) => write!(f, "reservation not found: {}", id.0),
            Self::ReservationExpired(id) => write!(f, "reservation expired: {}", id.0),
            Self::ZeroReservationAmount => write!(f, "reservation amount must be greater than 0"),
            Self::ReservationIdExhausted => write!(f, "reservation id space exhausted"),
        }
    }
}

impl std::error::Error for ResourcePoolError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationRecord {
    pub id: ReservationId,
    pub key: ResourcePoolKey,
    pub amount_milli: u64,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourcePoolSnapshot {
    pub key: ResourcePoolKey,
    pub config: ResourcePoolConfig,
    pub current_milli: i64,
    pub shield_milli: u64,
    pub reserved_milli: u64,
    pub available_milli: i64,
    pub regen_delay_remaining_ms: u32,
    pub regen_remainder_milli_ms: u64,
    pub shield_decay_remainder_milli_ms: u64,
    pub last_spend_ms: Option<u64>,
    pub active_reservation_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResourcePoolLedgerStats {
    pub now_ms: u64,
    pub pool_count: usize,
    pub active_reservation_count: usize,
    pub total_reserved_milli: u64,
    pub total_spends: u64,
    pub total_failed_spends: u64,
    pub total_commits: u64,
    pub total_refunds: u64,
    pub total_expired_reservations: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AdvanceReport {
    pub now_ms: u64,
    pub delta_ms: u32,
    pub expired_reservations: usize,
    pub pools_regenerated: usize,
    pub pools_shield_decayed: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PoolState {
    config: ResourcePoolConfig,
    current_milli: i64,
    shield_milli: u64,
    reserved_milli: u64,
    regen_delay_remaining_ms: u32,
    regen_remainder_milli_ms: u64,
    shield_decay_remainder_milli_ms: u64,
    last_spend_ms: Option<u64>,
}

impl PoolState {
    fn non_negative_available_u64(&self) -> u64 {
        if self.current_milli <= 0 {
            0
        } else {
            self.current_milli
                .unsigned_abs()
                .saturating_sub(self.reserved_milli)
        }
    }

    fn available_milli(&self) -> i64 {
        subtract_u64_saturating_i64(self.current_milli, self.reserved_milli)
    }
}

#[derive(Debug, Clone)]
struct ResourcePoolPieSnapshot {
    now_ms: u64,
    next_reservation_id: u64,
    pools: BTreeMap<ResourcePoolKey, PoolState>,
    reservations: BTreeMap<ReservationId, ReservationRecord>,
    total_spends: u64,
    total_failed_spends: u64,
    total_commits: u64,
    total_refunds: u64,
    total_expired_reservations: u64,
}

#[derive(Debug, Clone)]
pub struct ResourcePoolRegenLedger {
    now_ms: u64,
    next_reservation_id: u64,
    pools: BTreeMap<ResourcePoolKey, PoolState>,
    reservations: BTreeMap<ReservationId, ReservationRecord>,
    total_spends: u64,
    total_failed_spends: u64,
    total_commits: u64,
    total_refunds: u64,
    total_expired_reservations: u64,
    pie_snapshot: Option<ResourcePoolPieSnapshot>,
}

impl Default for ResourcePoolRegenLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl ResourcePoolRegenLedger {
    pub fn new() -> Self {
        Self {
            now_ms: 0,
            next_reservation_id: 1,
            pools: BTreeMap::new(),
            reservations: BTreeMap::new(),
            total_spends: 0,
            total_failed_spends: 0,
            total_commits: 0,
            total_refunds: 0,
            total_expired_reservations: 0,
            pie_snapshot: None,
        }
    }

    pub const fn now_ms(&self) -> u64 {
        self.now_ms
    }

    pub fn register_pool(
        &mut self,
        key: ResourcePoolKey,
        config: ResourcePoolConfig,
    ) -> Result<(), ResourcePoolError> {
        self.register_pool_with_initial(key, config, config.max_milli, 0)
    }

    pub fn register_pool_with_initial(
        &mut self,
        key: ResourcePoolKey,
        config: ResourcePoolConfig,
        initial_milli: u64,
        initial_shield_milli: u64,
    ) -> Result<(), ResourcePoolError> {
        if self.pools.contains_key(&key) {
            return Err(ResourcePoolError::PoolAlreadyRegistered(key));
        }

        let max_i64 = effective_max_i64(config.max_milli);
        let clamped_initial = effective_max_i64(initial_milli).min(max_i64);
        let clamped_shield = initial_shield_milli.min(config.max_shield_milli);

        self.pools.insert(
            key,
            PoolState {
                config,
                current_milli: clamped_initial,
                shield_milli: clamped_shield,
                reserved_milli: 0,
                regen_delay_remaining_ms: 0,
                regen_remainder_milli_ms: 0,
                shield_decay_remainder_milli_ms: 0,
                last_spend_ms: None,
            },
        );
        Ok(())
    }

    pub fn update_config(
        &mut self,
        key: ResourcePoolKey,
        config: ResourcePoolConfig,
    ) -> Result<usize, ResourcePoolError> {
        let max_i64 = effective_max_i64(config.max_milli);
        let max_reservable = {
            let Some(pool) = self.pools.get_mut(&key) else {
                return Err(ResourcePoolError::PoolNotFound(key));
            };
            pool.config = config;
            if pool.shield_milli > config.max_shield_milli {
                pool.shield_milli = config.max_shield_milli;
            }
            if pool.shield_milli == 0 {
                pool.shield_decay_remainder_milli_ms = 0;
            }
            if pool.regen_delay_remaining_ms > config.regen_delay_ms {
                pool.regen_delay_remaining_ms = config.regen_delay_ms;
            }
            if pool.current_milli > max_i64 {
                pool.current_milli = max_i64;
                pool.regen_remainder_milli_ms = 0;
            }
            if !config.allow_debt && pool.current_milli < 0 {
                pool.current_milli = 0;
            }
            if pool.current_milli > 0 {
                pool.current_milli.unsigned_abs()
            } else {
                0
            }
        };

        let mut cancelled = 0_usize;
        let current_reserved = self.pools.get(&key).map_or(0, |pool| pool.reserved_milli);

        if current_reserved > max_reservable {
            let candidate_ids: Vec<ReservationId> = self
                .reservations
                .iter()
                .rev()
                .filter_map(|(&id, rec)| (rec.key == key).then_some(id))
                .collect();

            let mut remaining_reserved = current_reserved;
            for id in candidate_ids {
                if remaining_reserved <= max_reservable {
                    break;
                }
                if let Some(rec) = self.reservations.remove(&id) {
                    remaining_reserved = remaining_reserved.saturating_sub(rec.amount_milli);
                    cancelled = cancelled.saturating_add(1);
                    self.total_refunds = self.total_refunds.saturating_add(1);
                }
            }

            if let Some(pool) = self.pools.get_mut(&key) {
                pool.reserved_milli = remaining_reserved.min(max_reservable);
            }
        }

        Ok(cancelled)
    }

    pub fn remove_entity(&mut self, entity_id: u64) -> usize {
        let pool_keys: Vec<ResourcePoolKey> = self
            .pools
            .keys()
            .copied()
            .filter(|key| key.entity_id == entity_id)
            .collect();

        for key in &pool_keys {
            self.pools.remove(key);
        }

        let res_ids: Vec<ReservationId> = self
            .reservations
            .iter()
            .filter_map(|(&id, rec)| (rec.key.entity_id == entity_id).then_some(id))
            .collect();

        for id in res_ids {
            self.reservations.remove(&id);
        }

        pool_keys.len()
    }

    pub fn spend(
        &mut self,
        key: ResourcePoolKey,
        amount_milli: u64,
        now_ms: u64,
    ) -> PoolMutationOutcome {
        let Some(pool) = self.pools.get_mut(&key) else {
            self.total_failed_spends = self.total_failed_spends.saturating_add(1);
            return PoolMutationOutcome {
                succeeded: false,
                shield_spent_milli: 0,
                pool_spent_milli: 0,
                remaining_available_milli: 0,
                remaining_shield_milli: 0,
                failure: Some(PoolMutationFailure::PoolNotFound),
            };
        };

        if amount_milli == 0 {
            self.total_spends = self.total_spends.saturating_add(1);
            return PoolMutationOutcome {
                succeeded: true,
                shield_spent_milli: 0,
                pool_spent_milli: 0,
                remaining_available_milli: pool.available_milli(),
                remaining_shield_milli: pool.shield_milli,
                failure: None,
            };
        }

        let shield_absorb = pool.shield_milli.min(amount_milli);
        let need_from_pool = amount_milli.saturating_sub(shield_absorb);
        let available_u64 = pool.non_negative_available_u64();

        if need_from_pool > available_u64 {
            let can_overdraft = pool.config.allow_debt && pool.reserved_milli == 0;
            if !can_overdraft {
                self.total_failed_spends = self.total_failed_spends.saturating_add(1);
                return PoolMutationOutcome {
                    succeeded: false,
                    shield_spent_milli: 0,
                    pool_spent_milli: 0,
                    remaining_available_milli: pool.available_milli(),
                    remaining_shield_milli: pool.shield_milli,
                    failure: Some(PoolMutationFailure::InsufficientResource),
                };
            }
        }

        pool.shield_milli = pool.shield_milli.saturating_sub(shield_absorb);
        if pool.shield_milli == 0 {
            pool.shield_decay_remainder_milli_ms = 0;
        }
        pool.current_milli = subtract_u64_saturating_i64(pool.current_milli, need_from_pool);
        pool.regen_delay_remaining_ms = pool.config.regen_delay_ms;
        pool.regen_remainder_milli_ms = 0;
        pool.last_spend_ms = Some(now_ms);
        self.total_spends = self.total_spends.saturating_add(1);

        PoolMutationOutcome {
            succeeded: true,
            shield_spent_milli: shield_absorb,
            pool_spent_milli: need_from_pool,
            remaining_available_milli: pool.available_milli(),
            remaining_shield_milli: pool.shield_milli,
            failure: None,
        }
    }

    pub fn restore(
        &mut self,
        key: ResourcePoolKey,
        amount_milli: u64,
    ) -> Result<u64, ResourcePoolError> {
        let Some(pool) = self.pools.get_mut(&key) else {
            return Err(ResourcePoolError::PoolNotFound(key));
        };

        let max_i64 = effective_max_i64(pool.config.max_milli);
        if amount_milli == 0 || pool.current_milli >= max_i64 {
            return Ok(0);
        }

        let before = i128::from(pool.current_milli);
        let max_i128 = i128::from(max_i64);
        let next = before
            .saturating_add(i128::from(amount_milli))
            .min(max_i128);
        let restored = (next - before).max(0);
        pool.current_milli = next as i64;
        if pool.current_milli >= max_i64 {
            pool.regen_remainder_milli_ms = 0;
        }

        Ok(u64::try_from(restored).unwrap_or(u64::MAX))
    }

    pub fn grant_shield(
        &mut self,
        key: ResourcePoolKey,
        amount_milli: u64,
    ) -> Result<u64, ResourcePoolError> {
        let Some(pool) = self.pools.get_mut(&key) else {
            return Err(ResourcePoolError::PoolNotFound(key));
        };

        let next = pool
            .shield_milli
            .saturating_add(amount_milli)
            .min(pool.config.max_shield_milli);
        let granted = next.saturating_sub(pool.shield_milli);
        pool.shield_milli = next;
        if pool.shield_milli == 0 {
            pool.shield_decay_remainder_milli_ms = 0;
        }
        Ok(granted)
    }

    pub fn reserve(
        &mut self,
        key: ResourcePoolKey,
        amount_milli: u64,
        ttl_ms: u32,
        now_ms: u64,
    ) -> Result<ReservationId, ResourcePoolError> {
        if amount_milli == 0 {
            return Err(ResourcePoolError::ZeroReservationAmount);
        }

        let Some(pool) = self.pools.get_mut(&key) else {
            return Err(ResourcePoolError::PoolNotFound(key));
        };

        let available_u64 = pool.non_negative_available_u64();
        if amount_milli > available_u64 {
            return Err(ResourcePoolError::InsufficientAvailable {
                key,
                requested_milli: amount_milli,
                available_milli: available_u64,
            });
        }

        let Some(next_id) = self.next_reservation_id.checked_add(1) else {
            return Err(ResourcePoolError::ReservationIdExhausted);
        };
        let id = ReservationId(self.next_reservation_id);
        self.next_reservation_id = next_id;

        pool.reserved_milli = pool.reserved_milli.saturating_add(amount_milli);
        let expires_at_ms = now_ms.saturating_add(u64::from(ttl_ms));
        self.reservations.insert(
            id,
            ReservationRecord {
                id,
                key,
                amount_milli,
                created_at_ms: now_ms,
                expires_at_ms,
            },
        );
        Ok(id)
    }

    pub fn commit_reservation(
        &mut self,
        id: ReservationId,
    ) -> Result<PoolMutationOutcome, ResourcePoolError> {
        let Some(record) = self.reservations.remove(&id) else {
            return Err(ResourcePoolError::ReservationNotFound(id));
        };

        let is_expired =
            record.expires_at_ms > record.created_at_ms && self.now_ms >= record.expires_at_ms;
        if is_expired {
            if let Some(pool) = self.pools.get_mut(&record.key) {
                pool.reserved_milli = pool.reserved_milli.saturating_sub(record.amount_milli);
            }
            self.total_expired_reservations = self.total_expired_reservations.saturating_add(1);
            return Err(ResourcePoolError::ReservationExpired(id));
        }

        let Some(pool) = self.pools.get_mut(&record.key) else {
            return Err(ResourcePoolError::PoolNotFound(record.key));
        };

        pool.reserved_milli = pool.reserved_milli.saturating_sub(record.amount_milli);
        pool.current_milli = subtract_u64_saturating_i64(pool.current_milli, record.amount_milli);
        pool.regen_delay_remaining_ms = pool.config.regen_delay_ms;
        pool.regen_remainder_milli_ms = 0;
        pool.last_spend_ms = Some(self.now_ms);
        self.total_commits = self.total_commits.saturating_add(1);

        Ok(PoolMutationOutcome {
            succeeded: true,
            shield_spent_milli: 0,
            pool_spent_milli: record.amount_milli,
            remaining_available_milli: pool.available_milli(),
            remaining_shield_milli: pool.shield_milli,
            failure: None,
        })
    }

    pub fn refund_reservation(&mut self, id: ReservationId) -> Result<u64, ResourcePoolError> {
        let Some(record) = self.reservations.remove(&id) else {
            return Err(ResourcePoolError::ReservationNotFound(id));
        };

        if let Some(pool) = self.pools.get_mut(&record.key) {
            pool.reserved_milli = pool.reserved_milli.saturating_sub(record.amount_milli);
        }
        self.total_refunds = self.total_refunds.saturating_add(1);
        Ok(record.amount_milli)
    }

    pub fn advance_ms(&mut self, delta_ms: u32) -> AdvanceReport {
        if delta_ms == 0 {
            return AdvanceReport {
                now_ms: self.now_ms,
                delta_ms: 0,
                expired_reservations: 0,
                pools_regenerated: 0,
                pools_shield_decayed: 0,
            };
        }

        self.now_ms = self.now_ms.saturating_add(u64::from(delta_ms));

        let expired_ids: Vec<ReservationId> = self
            .reservations
            .iter()
            .filter_map(|(&id, rec)| (rec.expires_at_ms <= self.now_ms).then_some(id))
            .collect();

        let expired_count = expired_ids.len();
        for id in expired_ids {
            if let Some(rec) = self.reservations.remove(&id)
                && let Some(pool) = self.pools.get_mut(&rec.key)
            {
                pool.reserved_milli = pool.reserved_milli.saturating_sub(rec.amount_milli);
            }
        }
        self.total_expired_reservations = self
            .total_expired_reservations
            .saturating_add(expired_count as u64);

        let mut pools_regenerated = 0_usize;
        let mut pools_shield_decayed = 0_usize;

        for pool in self.pools.values_mut() {
            let regen_ms = if pool.regen_delay_remaining_ms >= delta_ms {
                pool.regen_delay_remaining_ms -= delta_ms;
                0
            } else {
                let effective = delta_ms - pool.regen_delay_remaining_ms;
                pool.regen_delay_remaining_ms = 0;
                effective
            };

            let max_i64 = effective_max_i64(pool.config.max_milli);
            if regen_ms > 0 && pool.config.regen_per_sec_milli > 0 && pool.current_milli < max_i64 {
                let total = u128::from(pool.regen_remainder_milli_ms)
                    + u128::from(pool.config.regen_per_sec_milli) * u128::from(regen_ms);
                let gained_u128 = total / MS_PER_SECOND;
                let rem = (total % MS_PER_SECOND) as u64;
                let missing = (i128::from(max_i64) - i128::from(pool.current_milli)) as u128;

                if gained_u128 >= missing {
                    pool.current_milli = max_i64;
                    pool.regen_remainder_milli_ms = 0;
                    if missing > 0 {
                        pools_regenerated = pools_regenerated.saturating_add(1);
                    }
                } else {
                    pool.current_milli = (i128::from(pool.current_milli) + (gained_u128 as i128))
                        .min(i128::from(max_i64)) as i64;
                    pool.regen_remainder_milli_ms = rem;
                    if gained_u128 > 0 {
                        pools_regenerated = pools_regenerated.saturating_add(1);
                    }
                }
            } else if pool.current_milli >= max_i64 {
                pool.regen_remainder_milli_ms = 0;
            }

            if pool.shield_milli > 0 && pool.config.shield_decay_per_sec_milli > 0 {
                let total = u128::from(pool.shield_decay_remainder_milli_ms)
                    + u128::from(pool.config.shield_decay_per_sec_milli) * u128::from(delta_ms);
                let decayed_u128 = total / MS_PER_SECOND;
                let rem = (total % MS_PER_SECOND) as u64;

                if decayed_u128 >= u128::from(pool.shield_milli) {
                    pool.shield_milli = 0;
                    pool.shield_decay_remainder_milli_ms = 0;
                    pools_shield_decayed = pools_shield_decayed.saturating_add(1);
                } else {
                    pool.shield_milli = pool.shield_milli.saturating_sub(decayed_u128 as u64);
                    pool.shield_decay_remainder_milli_ms = rem;
                    if decayed_u128 > 0 {
                        pools_shield_decayed = pools_shield_decayed.saturating_add(1);
                    }
                }
            } else if pool.shield_milli == 0 {
                pool.shield_decay_remainder_milli_ms = 0;
            }
        }

        AdvanceReport {
            now_ms: self.now_ms,
            delta_ms,
            expired_reservations: expired_count,
            pools_regenerated,
            pools_shield_decayed,
        }
    }

    pub fn available_milli(&self, key: ResourcePoolKey) -> Option<i64> {
        self.pools.get(&key).map(PoolState::available_milli)
    }

    pub fn reservation(&self, id: ReservationId) -> Option<ReservationRecord> {
        self.reservations.get(&id).copied()
    }

    pub fn snapshot(&self, key: ResourcePoolKey) -> Option<ResourcePoolSnapshot> {
        let pool = self.pools.get(&key)?;
        let active_reservation_count = self
            .reservations
            .values()
            .filter(|rec| rec.key == key)
            .count();
        Some(ResourcePoolSnapshot {
            key,
            config: pool.config,
            current_milli: pool.current_milli,
            shield_milli: pool.shield_milli,
            reserved_milli: pool.reserved_milli,
            available_milli: pool.available_milli(),
            regen_delay_remaining_ms: pool.regen_delay_remaining_ms,
            regen_remainder_milli_ms: pool.regen_remainder_milli_ms,
            shield_decay_remainder_milli_ms: pool.shield_decay_remainder_milli_ms,
            last_spend_ms: pool.last_spend_ms,
            active_reservation_count,
        })
    }

    pub fn stats(&self) -> ResourcePoolLedgerStats {
        let total_reserved_milli = self
            .pools
            .values()
            .fold(0_u64, |acc, pool| acc.saturating_add(pool.reserved_milli));
        ResourcePoolLedgerStats {
            now_ms: self.now_ms,
            pool_count: self.pools.len(),
            active_reservation_count: self.reservations.len(),
            total_reserved_milli,
            total_spends: self.total_spends,
            total_failed_spends: self.total_failed_spends,
            total_commits: self.total_commits,
            total_refunds: self.total_refunds,
            total_expired_reservations: self.total_expired_reservations,
        }
    }

    pub fn reset_for_pie(&mut self) {
        self.now_ms = 0;
        self.next_reservation_id = 1;
        self.pools.clear();
        self.reservations.clear();
        self.total_spends = 0;
        self.total_failed_spends = 0;
        self.total_commits = 0;
        self.total_refunds = 0;
        self.total_expired_reservations = 0;
    }

    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(RESOURCE_POOL_REGEN_LEDGER_HASH_DOMAIN.len() as u64);
        hasher.write_bytes(RESOURCE_POOL_REGEN_LEDGER_HASH_DOMAIN);

        hasher.write_u64(self.now_ms);
        hasher.write_u64(self.next_reservation_id);
        hasher.write_u64(self.total_spends);
        hasher.write_u64(self.total_failed_spends);
        hasher.write_u64(self.total_commits);
        hasher.write_u64(self.total_refunds);
        hasher.write_u64(self.total_expired_reservations);

        hasher.write_u64(self.pools.len() as u64);
        for (&key, pool) in &self.pools {
            hasher.write_u64(key.entity_id);
            hasher.write_u32(u32::from(key.pool_kind));
            hasher.write_u64(pool.config.max_milli);
            hasher.write_u64(pool.config.regen_per_sec_milli);
            hasher.write_u32(pool.config.regen_delay_ms);
            hasher.write_u64(pool.config.max_shield_milli);
            hasher.write_u64(pool.config.shield_decay_per_sec_milli);
            hasher.write_bool(pool.config.allow_debt);
            hasher.write_i64(pool.current_milli);
            hasher.write_u64(pool.shield_milli);
            hasher.write_u64(pool.reserved_milli);
            hasher.write_u32(pool.regen_delay_remaining_ms);
            hasher.write_u64(pool.regen_remainder_milli_ms);
            hasher.write_u64(pool.shield_decay_remainder_milli_ms);
            match pool.last_spend_ms {
                Some(ts) => {
                    hasher.write_bool(true);
                    hasher.write_u64(ts);
                }
                None => {
                    hasher.write_bool(false);
                }
            }
        }

        hasher.write_u64(self.reservations.len() as u64);
        for (&id, rec) in &self.reservations {
            hasher.write_u64(id.0);
            hasher.write_u64(rec.key.entity_id);
            hasher.write_u32(u32::from(rec.key.pool_kind));
            hasher.write_u64(rec.amount_milli);
            hasher.write_u64(rec.created_at_ms);
            hasher.write_u64(rec.expires_at_ms);
        }

        hasher.finalize()
    }

    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

impl PieParticipant for ResourcePoolRegenLedger {
    fn participant_name(&self) -> &'static str {
        "resource_pool_regen_ledger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ResourcePoolPieSnapshot {
            now_ms: self.now_ms,
            next_reservation_id: self.next_reservation_id,
            pools: self.pools.clone(),
            reservations: self.reservations.clone(),
            total_spends: self.total_spends,
            total_failed_spends: self.total_failed_spends,
            total_commits: self.total_commits,
            total_refunds: self.total_refunds,
            total_expired_reservations: self.total_expired_reservations,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.now_ms = saved.now_ms;
            self.next_reservation_id = saved.next_reservation_id;
            self.pools = saved.pools;
            self.reservations = saved.reservations;
            self.total_spends = saved.total_spends;
            self.total_failed_spends = saved.total_failed_spends;
            self.total_commits = saved.total_commits;
            self.total_refunds = saved.total_refunds;
            self.total_expired_reservations = saved.total_expired_reservations;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn effective_max_i64(max_milli: u64) -> i64 {
    i64::try_from(max_milli).unwrap_or(i64::MAX)
}

fn subtract_u64_saturating_i64(base: i64, sub: u64) -> i64 {
    let result = i128::from(base).saturating_sub(i128::from(sub));
    if result < i128::from(i64::MIN) {
        i64::MIN
    } else if result > i128::from(i64::MAX) {
        i64::MAX
    } else {
        result as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturating_subtract_handles_extreme_bounds_without_panic() {
        assert_eq!(subtract_u64_saturating_i64(0, 0), 0);
        assert_eq!(subtract_u64_saturating_i64(i64::MIN, u64::MAX), i64::MIN);
        assert_eq!(subtract_u64_saturating_i64(i64::MAX, u64::MAX), i64::MIN);
        assert_eq!(subtract_u64_saturating_i64(100, 250), -150);
        assert_eq!(effective_max_i64(u64::MAX), i64::MAX);
    }

    #[test]
    fn advance_ms_zero_is_strictly_idempotent_and_u32_max_does_not_overflow() {
        let mut ledger = ResourcePoolRegenLedger::new();
        let key = ResourcePoolKey::new(7, 1);
        let cfg = ResourcePoolConfig::new(u64::MAX, u64::MAX, 500, u64::MAX, u64::MAX, false);
        assert_eq!(
            ledger.register_pool_with_initial(key, cfg, 1_000, 1_000),
            Ok(())
        );

        let before = ledger.state_hash();
        let zero_report = ledger.advance_ms(0);
        assert_eq!(zero_report.delta_ms, 0);
        assert_eq!(zero_report.now_ms, 0);
        assert_eq!(ledger.state_hash(), before);

        let report = ledger.advance_ms(u32::MAX);
        assert_eq!(report.now_ms, u64::from(u32::MAX));
        let snap = ledger.snapshot(key);
        assert!(snap.is_some());
        if let Some(snap) = snap {
            assert_eq!(snap.current_milli, i64::MAX);
            assert_eq!(snap.shield_milli, 0);
            assert_eq!(snap.regen_remainder_milli_ms, 0);
            assert_eq!(snap.shield_decay_remainder_milli_ms, 0);
        }
    }

    #[test]
    fn error_display_formats_all_variants() {
        let key = ResourcePoolKey::new(1, 2);
        let variants = [
            ResourcePoolError::PoolAlreadyRegistered(key),
            ResourcePoolError::PoolNotFound(key),
            ResourcePoolError::InsufficientAvailable {
                key,
                requested_milli: 500,
                available_milli: 100,
            },
            ResourcePoolError::ReservationNotFound(ReservationId(9)),
            ResourcePoolError::ReservationExpired(ReservationId(10)),
            ResourcePoolError::ZeroReservationAmount,
            ResourcePoolError::ReservationIdExhausted,
        ];
        for err in variants {
            assert!(!err.to_string().is_empty());
        }
    }
}

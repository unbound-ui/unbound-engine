use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};

pub const ASSET_REFCOUNT_PIN_LEDGER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.assets.asset_refcount_pin_ledger.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PinLeaseId(pub u64);

impl PinLeaseId {
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for PinLeaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PinScopeId(pub u64);

impl PinScopeId {
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for PinScopeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefCountKind {
    Strong,
    Weak,
    ActivePin,
}

impl fmt::Display for RefCountKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Strong => f.write_str("strong"),
            Self::Weak => f.write_str("weak"),
            Self::ActivePin => f.write_str("active_pin"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefLedgerError {
    Underflow { asset_id: u64, kind: RefCountKind },
    Overflow { asset_id: u64, kind: RefCountKind },
    LeaseNotFound(PinLeaseId),
}

impl fmt::Display for RefLedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Underflow { asset_id, kind } => {
                write!(f, "asset {asset_id} {kind} refcount underflow")
            }
            Self::Overflow { asset_id, kind } => {
                write!(f, "asset {asset_id} {kind} refcount overflow")
            }
            Self::LeaseNotFound(lease_id) => {
                write!(f, "pin lease {lease_id} not found")
            }
        }
    }
}

impl Error for RefLedgerError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRefSummary {
    pub asset_id: u64,
    pub strong_count: u32,
    pub weak_count: u32,
    pub active_pin_count: u32,
    pub evictable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinLeaseRecord {
    pub lease_id: PinLeaseId,
    pub asset_id: u64,
    pub scope_id: PinScopeId,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AssetRefRecord {
    strong_count: u32,
    weak_count: u32,
    active_pin_count: u32,
}

impl AssetRefRecord {
    #[must_use]
    const fn is_evictable(self) -> bool {
        self.strong_count == 0 && self.active_pin_count == 0
    }

    #[must_use]
    const fn is_unreferenced(self) -> bool {
        self.strong_count == 0 && self.weak_count == 0 && self.active_pin_count == 0
    }

    #[must_use]
    const fn to_summary(self, asset_id: u64) -> AssetRefSummary {
        AssetRefSummary {
            asset_id,
            strong_count: self.strong_count,
            weak_count: self.weak_count,
            active_pin_count: self.active_pin_count,
            evictable: self.is_evictable(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRefcountPinLedger {
    clock_ms: u64,
    next_lease_id: u64,
    expired_lease_total: u64,
    assets: BTreeMap<u64, AssetRefRecord>,
    leases: BTreeMap<PinLeaseId, PinLeaseRecord>,
    scope_leases: BTreeMap<PinScopeId, BTreeSet<PinLeaseId>>,
}

impl Default for AssetRefcountPinLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl AssetRefcountPinLedger {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            clock_ms: 0,
            next_lease_id: 1,
            expired_lease_total: 0,
            assets: BTreeMap::new(),
            leases: BTreeMap::new(),
            scope_leases: BTreeMap::new(),
        }
    }

    pub fn acquire_strong(&mut self, asset_id: u64) -> Result<u32, RefLedgerError> {
        let current = self
            .assets
            .get(&asset_id)
            .map_or(0, |record| record.strong_count);
        let next = current.checked_add(1).ok_or(RefLedgerError::Overflow {
            asset_id,
            kind: RefCountKind::Strong,
        })?;
        self.assets.entry(asset_id).or_default().strong_count = next;
        Ok(next)
    }

    pub fn release_strong(&mut self, asset_id: u64) -> Result<u32, RefLedgerError> {
        let Some(record) = self.assets.get_mut(&asset_id) else {
            return Err(RefLedgerError::Underflow {
                asset_id,
                kind: RefCountKind::Strong,
            });
        };
        let next = record
            .strong_count
            .checked_sub(1)
            .ok_or(RefLedgerError::Underflow {
                asset_id,
                kind: RefCountKind::Strong,
            })?;
        record.strong_count = next;
        Ok(next)
    }

    pub fn acquire_weak(&mut self, asset_id: u64) -> Result<u32, RefLedgerError> {
        let current = self
            .assets
            .get(&asset_id)
            .map_or(0, |record| record.weak_count);
        let next = current.checked_add(1).ok_or(RefLedgerError::Overflow {
            asset_id,
            kind: RefCountKind::Weak,
        })?;
        self.assets.entry(asset_id).or_default().weak_count = next;
        Ok(next)
    }

    pub fn release_weak(&mut self, asset_id: u64) -> Result<u32, RefLedgerError> {
        let Some(record) = self.assets.get_mut(&asset_id) else {
            return Err(RefLedgerError::Underflow {
                asset_id,
                kind: RefCountKind::Weak,
            });
        };
        let next = record
            .weak_count
            .checked_sub(1)
            .ok_or(RefLedgerError::Underflow {
                asset_id,
                kind: RefCountKind::Weak,
            })?;
        record.weak_count = next;
        Ok(next)
    }

    pub fn pin_asset(
        &mut self,
        asset_id: u64,
        scope_id: PinScopeId,
        ttl_ms: Option<u32>,
    ) -> PinLeaseId {
        let lease_id = PinLeaseId(self.next_lease_id);
        self.next_lease_id = self.next_lease_id.saturating_add(1);
        let expires_at_ms = ttl_ms.map(|ttl| self.clock_ms.saturating_add(u64::from(ttl)));
        let lease = PinLeaseRecord {
            lease_id,
            asset_id,
            scope_id,
            created_at_ms: self.clock_ms,
            expires_at_ms,
        };
        self.leases.insert(lease_id, lease);
        self.scope_leases
            .entry(scope_id)
            .or_default()
            .insert(lease_id);
        let record = self.assets.entry(asset_id).or_default();
        record.active_pin_count = record.active_pin_count.saturating_add(1);
        lease_id
    }

    pub fn unpin_lease(&mut self, lease_id: PinLeaseId) -> Result<(), RefLedgerError> {
        let Some(lease) = self.leases.remove(&lease_id) else {
            return Err(RefLedgerError::LeaseNotFound(lease_id));
        };
        self.remove_scope_index_entry(lease.scope_id, lease_id);
        self.decrement_active_pin(lease.asset_id);
        Ok(())
    }

    pub fn release_scope(&mut self, scope_id: PinScopeId) -> u32 {
        let Some(lease_ids) = self.scope_leases.remove(&scope_id) else {
            return 0;
        };
        let mut released: u32 = 0;
        for lease_id in lease_ids {
            if let Some(lease) = self.leases.remove(&lease_id) {
                self.decrement_active_pin(lease.asset_id);
                released = released.saturating_add(1);
            }
        }
        released
    }

    pub fn advance_ms(&mut self, delta_ms: u32) -> Vec<PinLeaseId> {
        self.clock_ms = self.clock_ms.saturating_add(u64::from(delta_ms));
        let expired: Vec<PinLeaseId> = self
            .leases
            .iter()
            .filter_map(|(&lease_id, lease)| {
                lease
                    .expires_at_ms
                    .filter(|&expires_at| expires_at <= self.clock_ms)
                    .map(|_| lease_id)
            })
            .collect();

        for &lease_id in &expired {
            if let Some(lease) = self.leases.remove(&lease_id) {
                self.remove_scope_index_entry(lease.scope_id, lease_id);
                self.decrement_active_pin(lease.asset_id);
            }
        }

        let expired_count = u64::try_from(expired.len()).unwrap_or(u64::MAX);
        self.expired_lease_total = self.expired_lease_total.saturating_add(expired_count);
        expired
    }

    #[must_use]
    pub fn is_evictable(&self, asset_id: u64) -> bool {
        self.assets
            .get(&asset_id)
            .is_none_or(|record| record.is_evictable())
    }

    #[must_use]
    pub fn evictable_assets(&self) -> Vec<u64> {
        self.assets
            .iter()
            .filter_map(|(&asset_id, record)| record.is_evictable().then_some(asset_id))
            .collect()
    }

    pub fn purge_unreferenced_records(&mut self) -> u32 {
        let mut purged: u32 = 0;
        self.assets.retain(|_, record| {
            if record.is_unreferenced() {
                purged = purged.saturating_add(1);
                false
            } else {
                true
            }
        });
        purged
    }

    #[must_use]
    pub fn summary(&self, asset_id: u64) -> Option<AssetRefSummary> {
        self.assets
            .get(&asset_id)
            .map(|record| record.to_summary(asset_id))
    }

    #[must_use]
    pub fn all_summaries(&self) -> Vec<AssetRefSummary> {
        self.assets
            .iter()
            .map(|(&asset_id, record)| record.to_summary(asset_id))
            .collect()
    }

    #[must_use]
    pub fn lease(&self, lease_id: PinLeaseId) -> Option<PinLeaseRecord> {
        self.leases.get(&lease_id).copied()
    }

    #[must_use]
    pub fn active_leases(&self) -> Vec<PinLeaseRecord> {
        self.leases.values().copied().collect()
    }

    #[must_use]
    pub fn active_leases_in_scope(&self, scope_id: PinScopeId) -> Vec<PinLeaseRecord> {
        let Some(lease_ids) = self.scope_leases.get(&scope_id) else {
            return Vec::new();
        };
        lease_ids
            .iter()
            .filter_map(|lease_id| self.leases.get(lease_id).copied())
            .collect()
    }

    #[must_use]
    pub fn orphan_leases(&self) -> Vec<PinLeaseRecord> {
        self.leases
            .values()
            .copied()
            .filter(|lease| {
                self.assets
                    .get(&lease.asset_id)
                    .is_none_or(|record| record.strong_count == 0 && record.weak_count == 0)
            })
            .collect()
    }

    #[must_use]
    pub const fn clock_ms(&self) -> u64 {
        self.clock_ms
    }

    #[must_use]
    pub const fn expired_lease_total(&self) -> u64 {
        self.expired_lease_total
    }

    #[must_use]
    pub fn tracked_asset_count(&self) -> usize {
        self.assets.len()
    }

    #[must_use]
    pub fn active_lease_count(&self) -> usize {
        self.leases.len()
    }

    #[must_use]
    pub fn active_scope_count(&self) -> usize {
        self.scope_leases.len()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_REFCOUNT_PIN_LEDGER_STATE_HASH_DOMAIN);
        hasher.update(&self.clock_ms.to_le_bytes());
        hasher.update(&self.next_lease_id.to_le_bytes());
        hasher.update(&self.expired_lease_total.to_le_bytes());

        let asset_count = u64::try_from(self.assets.len()).unwrap_or(u64::MAX);
        hasher.update(&asset_count.to_le_bytes());
        for (&asset_id, record) in &self.assets {
            hasher.update(&asset_id.to_le_bytes());
            hasher.update(&record.strong_count.to_le_bytes());
            hasher.update(&record.weak_count.to_le_bytes());
            hasher.update(&record.active_pin_count.to_le_bytes());
        }

        let lease_count = u64::try_from(self.leases.len()).unwrap_or(u64::MAX);
        hasher.update(&lease_count.to_le_bytes());
        for (&lease_id, lease) in &self.leases {
            hasher.update(&lease_id.0.to_le_bytes());
            hasher.update(&lease.asset_id.to_le_bytes());
            hasher.update(&lease.scope_id.0.to_le_bytes());
            hasher.update(&lease.created_at_ms.to_le_bytes());
            match lease.expires_at_ms {
                None => {
                    hasher.update(&[0u8]);
                }
                Some(expires_at) => {
                    hasher.update(&[1u8]);
                    hasher.update(&expires_at.to_le_bytes());
                }
            }
        }

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.clock_ms = 0;
        self.next_lease_id = 1;
        self.expired_lease_total = 0;
        self.assets.clear();
        self.leases.clear();
        self.scope_leases.clear();
    }

    fn remove_scope_index_entry(&mut self, scope_id: PinScopeId, lease_id: PinLeaseId) {
        let should_remove_scope = if let Some(lease_set) = self.scope_leases.get_mut(&scope_id) {
            lease_set.remove(&lease_id);
            lease_set.is_empty()
        } else {
            false
        };
        if should_remove_scope {
            self.scope_leases.remove(&scope_id);
        }
    }

    fn decrement_active_pin(&mut self, asset_id: u64) {
        if let Some(record) = self.assets.get_mut(&asset_id)
            && let Some(next) = record.active_pin_count.checked_sub(1)
        {
            record.active_pin_count = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strong_and_weak_refcounts_enforce_checked_underflow() {
        let mut ledger = AssetRefcountPinLedger::new();
        assert_eq!(
            ledger.release_strong(42),
            Err(RefLedgerError::Underflow {
                asset_id: 42,
                kind: RefCountKind::Strong,
            })
        );
        assert_eq!(
            ledger.release_weak(42),
            Err(RefLedgerError::Underflow {
                asset_id: 42,
                kind: RefCountKind::Weak,
            })
        );

        assert_eq!(ledger.acquire_strong(42), Ok(1));
        assert_eq!(ledger.acquire_strong(42), Ok(2));
        assert_eq!(ledger.acquire_weak(42), Ok(1));
        assert!(!ledger.is_evictable(42));

        assert_eq!(ledger.release_strong(42), Ok(1));
        assert!(!ledger.is_evictable(42));
        assert_eq!(ledger.release_strong(42), Ok(0));
        assert!(ledger.is_evictable(42));

        assert_eq!(
            ledger.release_strong(42),
            Err(RefLedgerError::Underflow {
                asset_id: 42,
                kind: RefCountKind::Strong,
            })
        );
        assert_eq!(ledger.release_weak(42), Ok(0));
        assert_eq!(
            ledger.release_weak(42),
            Err(RefLedgerError::Underflow {
                asset_id: 42,
                kind: RefCountKind::Weak,
            })
        );
    }

    #[test]
    fn overflow_returns_error_without_panic() {
        let mut ledger = AssetRefcountPinLedger::new();
        ledger.assets.insert(
            7,
            AssetRefRecord {
                strong_count: u32::MAX,
                weak_count: u32::MAX,
                active_pin_count: 0,
            },
        );
        assert_eq!(
            ledger.acquire_strong(7),
            Err(RefLedgerError::Overflow {
                asset_id: 7,
                kind: RefCountKind::Strong,
            })
        );
        assert_eq!(
            ledger.acquire_weak(7),
            Err(RefLedgerError::Overflow {
                asset_id: 7,
                kind: RefCountKind::Weak,
            })
        );
    }

    #[test]
    fn pie_reset_restores_exact_initial_state_hash() {
        let fresh = AssetRefcountPinLedger::new();
        let mut ledger = AssetRefcountPinLedger::new();
        assert_eq!(ledger.state_hash(), fresh.state_hash());

        let _ = ledger.acquire_strong(10);
        let _ = ledger.acquire_weak(20);
        let _ = ledger.pin_asset(30, PinScopeId(1), Some(500));
        let _ = ledger.advance_ms(600);
        assert_ne!(ledger.state_hash(), fresh.state_hash());

        ledger.reset_for_pie();
        assert_eq!(ledger.state_hash(), fresh.state_hash());
        assert_eq!(ledger.clock_ms(), 0);
        assert_eq!(ledger.expired_lease_total(), 0);
        assert_eq!(ledger.tracked_asset_count(), 0);
        assert_eq!(ledger.active_lease_count(), 0);
        assert_eq!(ledger.active_scope_count(), 0);
    }
}

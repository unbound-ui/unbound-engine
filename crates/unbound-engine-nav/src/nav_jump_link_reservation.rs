use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use unbound_engine_core::PieParticipant;

pub const MAX_MANAGED_LINKS: usize = 512;
pub const MAX_LINK_QUEUE_LEN: u16 = 64;

const STATE_HASH_DOMAIN: &[u8] = b"unbound.nav.nav_jump_link_reservation.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinkTraversalDirection {
    Forward,
    Backward,
}

impl LinkTraversalDirection {
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Forward => Self::Backward,
            Self::Backward => Self::Forward,
        }
    }

    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Forward => 1,
            Self::Backward => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkReservationPolicy {
    pub link_id: u64,
    pub max_concurrent: u16,
    pub allow_bidirectional_concurrent: bool,
    pub max_queue_len: u16,
    pub lease_timeout_ms: u64,
    pub max_consecutive_same_dir: u16,
}

impl LinkReservationPolicy {
    pub fn validate(&self) -> Result<(), LinkReservationPolicyError> {
        if self.max_concurrent == 0 {
            return Err(LinkReservationPolicyError::ZeroConcurrency);
        }
        if self.lease_timeout_ms == 0 {
            return Err(LinkReservationPolicyError::ZeroLeaseTimeout);
        }
        if self.max_consecutive_same_dir == 0 {
            return Err(LinkReservationPolicyError::ZeroMaxConsecutiveSameDir);
        }
        if self.max_queue_len > MAX_LINK_QUEUE_LEN {
            return Err(LinkReservationPolicyError::QueueLimitExceeded {
                requested: self.max_queue_len,
                max: MAX_LINK_QUEUE_LEN,
            });
        }
        Ok(())
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.link_id.to_le_bytes());
        hasher.update(&self.max_concurrent.to_le_bytes());
        hasher.update(&[u8::from(self.allow_bidirectional_concurrent)]);
        hasher.update(&self.max_queue_len.to_le_bytes());
        hasher.update(&self.lease_timeout_ms.to_le_bytes());
        hasher.update(&self.max_consecutive_same_dir.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkReservationPolicyError {
    ZeroConcurrency,
    ZeroLeaseTimeout,
    ZeroMaxConsecutiveSameDir,
    QueueLimitExceeded { requested: u16, max: u16 },
    ManagedLinkCapacityExceeded { max: usize },
}

impl fmt::Display for LinkReservationPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroConcurrency => write!(f, "max_concurrent must be greater than zero"),
            Self::ZeroLeaseTimeout => write!(f, "lease_timeout_ms must be greater than zero"),
            Self::ZeroMaxConsecutiveSameDir => {
                write!(f, "max_consecutive_same_dir must be greater than zero")
            }
            Self::QueueLimitExceeded { requested, max } => {
                write!(f, "max_queue_len {requested} exceeds limit {max}")
            }
            Self::ManagedLinkCapacityExceeded { max } => {
                write!(f, "managed link count reached capacity limit {max}")
            }
        }
    }
}

impl std::error::Error for LinkReservationPolicyError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationRequest {
    pub agent_id: u64,
    pub link_id: u64,
    pub direction: LinkTraversalDirection,
    pub priority: u8,
    pub requested_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReservationGrant {
    pub link_id: u64,
    pub agent_id: u64,
    pub direction: LinkTraversalDirection,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReservationRejectReason {
    UnknownLink,
    QueueFull,
    AlreadyQueued,
    InvalidPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationDecision {
    Granted(ReservationGrant),
    Queued { position: usize },
    AlreadyHeld,
    Rejected(ReservationRejectReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveLease {
    agent_id: u64,
    direction: LinkTraversalDirection,
    granted_at_ms: u64,
    expires_at_ms: u64,
}

impl ActiveLease {
    fn to_grant(self, link_id: u64) -> ReservationGrant {
        ReservationGrant {
            link_id,
            agent_id: self.agent_id,
            direction: self.direction,
            expires_at_ms: self.expires_at_ms,
        }
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.agent_id.to_le_bytes());
        hasher.update(&[self.direction.tag()]);
        hasher.update(&self.granted_at_ms.to_le_bytes());
        hasher.update(&self.expires_at_ms.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueuedEntry {
    agent_id: u64,
    direction: LinkTraversalDirection,
    priority: u8,
    requested_at_ms: u64,
}

impl QueuedEntry {
    fn sort_key(&self) -> (Reverse<u8>, u64, u64) {
        (Reverse(self.priority), self.requested_at_ms, self.agent_id)
    }

    fn cmp_order(&self, other: &Self) -> Ordering {
        self.sort_key().cmp(&other.sort_key())
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.agent_id.to_le_bytes());
        hasher.update(&[self.direction.tag()]);
        hasher.update(&[self.priority]);
        hasher.update(&self.requested_at_ms.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LinkSlotState {
    policy: LinkReservationPolicy,
    active_grants: BTreeMap<u64, ActiveLease>,
    wait_queue: VecDeque<QueuedEntry>,
    active_direction: Option<LinkTraversalDirection>,
    consecutive_same_dir: u16,
    draining_for_switch: Option<LinkTraversalDirection>,
}

impl LinkSlotState {
    fn new(policy: LinkReservationPolicy) -> Self {
        Self {
            policy,
            active_grants: BTreeMap::new(),
            wait_queue: VecDeque::new(),
            active_direction: None,
            consecutive_same_dir: 0,
            draining_for_switch: None,
        }
    }

    fn clear_runtime(&mut self) {
        self.active_grants.clear();
        self.wait_queue.clear();
        self.active_direction = None;
        self.consecutive_same_dir = 0;
        self.draining_for_switch = None;
    }

    fn has_waiting_in_direction(&self, direction: LinkTraversalDirection) -> bool {
        self.wait_queue
            .iter()
            .any(|entry| entry.direction == direction)
    }

    fn insert_waiter(&mut self, entry: QueuedEntry) -> usize {
        let mut insert_idx = self.wait_queue.len();
        for (idx, existing) in self.wait_queue.iter().enumerate() {
            if entry.cmp_order(existing) == Ordering::Less {
                insert_idx = idx;
                break;
            }
        }
        self.wait_queue.insert(insert_idx, entry);
        insert_idx
    }

    fn grant_agent(
        &mut self,
        agent_id: u64,
        direction: LinkTraversalDirection,
        now_ms: u64,
    ) -> ReservationGrant {
        let expires_at_ms = now_ms.saturating_add(self.policy.lease_timeout_ms);
        let lease = ActiveLease {
            agent_id,
            direction,
            granted_at_ms: now_ms,
            expires_at_ms,
        };
        self.active_grants.insert(agent_id, lease);
        if !self.policy.allow_bidirectional_concurrent {
            if self.active_direction == Some(direction) {
                self.consecutive_same_dir = self.consecutive_same_dir.saturating_add(1);
            } else {
                self.active_direction = Some(direction);
                self.consecutive_same_dir = 1;
            }
        }
        lease.to_grant(self.policy.link_id)
    }

    fn can_grant_immediately(&mut self, request: ReservationRequest) -> bool {
        if self.active_grants.len() >= usize::from(self.policy.max_concurrent) {
            return false;
        }
        if self.policy.allow_bidirectional_concurrent {
            return self.wait_queue.is_empty();
        }
        if self.active_grants.is_empty() {
            if !self.wait_queue.is_empty() {
                return false;
            }
            self.draining_for_switch = None;
            return true;
        }
        if self.draining_for_switch.is_some() {
            return false;
        }
        let Some(cur_dir) = self.active_direction else {
            return false;
        };
        if request.direction != cur_dir {
            return false;
        }
        if self.has_waiting_in_direction(cur_dir) {
            return false;
        }
        if self.consecutive_same_dir >= self.policy.max_consecutive_same_dir
            && self.has_waiting_in_direction(cur_dir.opposite())
        {
            self.draining_for_switch = Some(cur_dir.opposite());
            return false;
        }
        true
    }

    fn request(&mut self, request: ReservationRequest) -> ReservationDecision {
        if self.policy.validate().is_err() {
            return ReservationDecision::Rejected(ReservationRejectReason::InvalidPolicy);
        }
        if self.active_grants.contains_key(&request.agent_id) {
            return ReservationDecision::AlreadyHeld;
        }
        if self
            .wait_queue
            .iter()
            .any(|entry| entry.agent_id == request.agent_id)
        {
            return ReservationDecision::Rejected(ReservationRejectReason::AlreadyQueued);
        }

        if self.can_grant_immediately(request) {
            let grant =
                self.grant_agent(request.agent_id, request.direction, request.requested_at_ms);
            return ReservationDecision::Granted(grant);
        }

        if self.wait_queue.len() >= usize::from(self.policy.max_queue_len) {
            return ReservationDecision::Rejected(ReservationRejectReason::QueueFull);
        }

        let entry = QueuedEntry {
            agent_id: request.agent_id,
            direction: request.direction,
            priority: request.priority,
            requested_at_ms: request.requested_at_ms,
        };
        let position = self.insert_waiter(entry);

        if !self.policy.allow_bidirectional_concurrent
            && let Some(cur_dir) = self.active_direction
            && !self.active_grants.is_empty()
            && request.direction == cur_dir.opposite()
            && self.consecutive_same_dir >= self.policy.max_consecutive_same_dir
        {
            self.draining_for_switch = Some(cur_dir.opposite());
        }

        ReservationDecision::Queued { position }
    }

    fn evict_expired(&mut self, now_ms: u64) -> usize {
        let expired_ids: Vec<u64> = self
            .active_grants
            .iter()
            .filter_map(|(&agent_id, lease)| {
                if now_ms >= lease.expires_at_ms {
                    Some(agent_id)
                } else {
                    None
                }
            })
            .collect();
        let count = expired_ids.len();
        for agent_id in expired_ids {
            self.active_grants.remove(&agent_id);
        }
        count
    }

    fn promote_waiters(&mut self, now_ms: u64) -> Vec<ReservationGrant> {
        let mut promoted = Vec::new();
        let max_concurrent = usize::from(self.policy.max_concurrent);

        if self.policy.allow_bidirectional_concurrent {
            while self.active_grants.len() < max_concurrent {
                let Some(entry) = self.wait_queue.pop_front() else {
                    break;
                };
                promoted.push(self.grant_agent(entry.agent_id, entry.direction, now_ms));
            }
            return promoted;
        }

        loop {
            if self.active_grants.len() >= max_concurrent {
                break;
            }
            if self.wait_queue.is_empty() {
                if self.active_grants.is_empty() {
                    self.active_direction = None;
                    self.consecutive_same_dir = 0;
                    self.draining_for_switch = None;
                }
                break;
            }

            if self.active_grants.is_empty() {
                let target_dir = self.choose_direction_when_empty();
                if self.active_direction != Some(target_dir) {
                    self.active_direction = Some(target_dir);
                    self.consecutive_same_dir = 0;
                }
                self.draining_for_switch = None;
            }

            let Some(cur_dir) = self.active_direction else {
                break;
            };

            if self.draining_for_switch.is_some() {
                if !self.active_grants.is_empty() {
                    break;
                }
                self.draining_for_switch = None;
            }

            if self.consecutive_same_dir >= self.policy.max_consecutive_same_dir
                && self.has_waiting_in_direction(cur_dir.opposite())
            {
                if self.active_grants.is_empty() {
                    self.active_direction = Some(cur_dir.opposite());
                    self.consecutive_same_dir = 0;
                    self.draining_for_switch = None;
                    continue;
                }
                self.draining_for_switch = Some(cur_dir.opposite());
                break;
            }

            let Some(next_idx) = self
                .wait_queue
                .iter()
                .position(|entry| entry.direction == cur_dir)
            else {
                break;
            };

            let Some(entry) = self.wait_queue.remove(next_idx) else {
                break;
            };
            promoted.push(self.grant_agent(entry.agent_id, entry.direction, now_ms));
        }

        promoted
    }

    fn choose_direction_when_empty(&self) -> LinkTraversalDirection {
        if let Some(switch_dir) = self.draining_for_switch
            && self.has_waiting_in_direction(switch_dir)
        {
            return switch_dir;
        }
        if let Some(prev_dir) = self.active_direction
            && self.consecutive_same_dir >= self.policy.max_consecutive_same_dir
            && self.has_waiting_in_direction(prev_dir.opposite())
        {
            return prev_dir.opposite();
        }
        if let Some(front) = self.wait_queue.front() {
            return front.direction;
        }
        LinkTraversalDirection::Forward
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        self.policy.update_hash(hasher);
        hasher.update(&[self.active_direction.map_or(0, LinkTraversalDirection::tag)]);
        hasher.update(&self.consecutive_same_dir.to_le_bytes());
        hasher.update(&[self
            .draining_for_switch
            .map_or(0, LinkTraversalDirection::tag)]);

        hasher.update(&(self.active_grants.len() as u64).to_le_bytes());
        for lease in self.active_grants.values() {
            lease.update_hash(hasher);
        }

        hasher.update(&(self.wait_queue.len() as u64).to_le_bytes());
        for waiter in &self.wait_queue {
            waiter.update_hash(hasher);
        }
    }
}

#[derive(Debug, Clone)]
struct NavJumpLinkReservationPieSnapshot {
    links: BTreeMap<u64, LinkSlotState>,
}

#[derive(Debug, Clone, Default)]
pub struct NavJumpLinkReservation {
    links: BTreeMap<u64, LinkSlotState>,
    pie_snapshot: Option<Box<NavJumpLinkReservationPieSnapshot>>,
}

impl NavJumpLinkReservation {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_link(
        &mut self,
        policy: LinkReservationPolicy,
    ) -> Result<(), LinkReservationPolicyError> {
        policy.validate()?;
        if let Some(existing) = self.links.get_mut(&policy.link_id) {
            existing.policy = policy;
            return Ok(());
        }
        if self.links.len() >= MAX_MANAGED_LINKS {
            return Err(LinkReservationPolicyError::ManagedLinkCapacityExceeded {
                max: MAX_MANAGED_LINKS,
            });
        }
        self.links
            .insert(policy.link_id, LinkSlotState::new(policy));
        Ok(())
    }

    pub fn unregister_link(&mut self, link_id: u64) -> bool {
        self.links.remove(&link_id).is_some()
    }

    pub fn request_reservation(&mut self, request: ReservationRequest) -> ReservationDecision {
        let Some(slot) = self.links.get_mut(&request.link_id) else {
            return ReservationDecision::Rejected(ReservationRejectReason::UnknownLink);
        };
        slot.request(request)
    }

    pub fn release(&mut self, link_id: u64, agent_id: u64, now_ms: u64) -> Vec<ReservationGrant> {
        let Some(slot) = self.links.get_mut(&link_id) else {
            return Vec::new();
        };
        if slot.active_grants.remove(&agent_id).is_none() {
            return Vec::new();
        }
        slot.promote_waiters(now_ms)
    }

    pub fn cancel_wait(
        &mut self,
        link_id: u64,
        agent_id: u64,
        now_ms: u64,
    ) -> Vec<ReservationGrant> {
        let Some(slot) = self.links.get_mut(&link_id) else {
            return Vec::new();
        };
        let Some(idx) = slot
            .wait_queue
            .iter()
            .position(|entry| entry.agent_id == agent_id)
        else {
            return Vec::new();
        };
        slot.wait_queue.remove(idx);
        if let Some(switch_dir) = slot.draining_for_switch
            && !slot.has_waiting_in_direction(switch_dir)
        {
            slot.draining_for_switch = None;
        }
        slot.promote_waiters(now_ms)
    }

    pub fn renew_lease(
        &mut self,
        link_id: u64,
        agent_id: u64,
        now_ms: u64,
    ) -> Option<ReservationGrant> {
        let slot = self.links.get_mut(&link_id)?;
        let timeout = slot.policy.lease_timeout_ms;
        let lease = slot.active_grants.get_mut(&agent_id)?;
        if now_ms >= lease.expires_at_ms {
            return None;
        }
        lease.expires_at_ms = now_ms.saturating_add(timeout);
        Some(lease.to_grant(link_id))
    }

    pub fn tick(&mut self, now_ms: u64) -> Vec<ReservationGrant> {
        let mut newly_granted = Vec::new();
        for slot in self.links.values_mut() {
            let _ = slot.evict_expired(now_ms);
            let promoted = slot.promote_waiters(now_ms);
            newly_granted.extend(promoted);
        }
        newly_granted
    }

    pub fn clear_runtime_reservations(&mut self) {
        for slot in self.links.values_mut() {
            slot.clear_runtime();
        }
    }

    pub fn reset_for_pie(&mut self) {
        self.links.clear();
    }

    #[must_use]
    pub fn managed_link_count(&self) -> usize {
        self.links.len()
    }

    #[must_use]
    pub fn policy(&self, link_id: u64) -> Option<LinkReservationPolicy> {
        self.links.get(&link_id).map(|slot| slot.policy)
    }

    #[must_use]
    pub fn active_count(&self, link_id: u64) -> usize {
        self.links
            .get(&link_id)
            .map_or(0, |slot| slot.active_grants.len())
    }

    #[must_use]
    pub fn queue_len(&self, link_id: u64) -> usize {
        self.links
            .get(&link_id)
            .map_or(0, |slot| slot.wait_queue.len())
    }

    #[must_use]
    pub fn active_direction(&self, link_id: u64) -> Option<LinkTraversalDirection> {
        self.links
            .get(&link_id)
            .and_then(|slot| slot.active_direction)
    }

    #[must_use]
    pub fn consecutive_same_dir(&self, link_id: u64) -> u16 {
        self.links
            .get(&link_id)
            .map_or(0, |slot| slot.consecutive_same_dir)
    }

    #[must_use]
    pub fn is_draining_for_switch(&self, link_id: u64) -> bool {
        self.links
            .get(&link_id)
            .is_some_and(|slot| slot.draining_for_switch.is_some())
    }

    #[must_use]
    pub fn active_grant(&self, link_id: u64, agent_id: u64) -> Option<ReservationGrant> {
        self.links
            .get(&link_id)
            .and_then(|slot| slot.active_grants.get(&agent_id))
            .map(|lease| lease.to_grant(link_id))
    }

    #[must_use]
    pub fn queue_position(&self, link_id: u64, agent_id: u64) -> Option<usize> {
        self.links.get(&link_id).and_then(|slot| {
            slot.wait_queue
                .iter()
                .position(|entry| entry.agent_id == agent_id)
        })
    }

    #[must_use]
    pub fn active_grants(&self, link_id: u64) -> Vec<ReservationGrant> {
        self.links.get(&link_id).map_or_else(Vec::new, |slot| {
            slot.active_grants
                .values()
                .map(|lease| lease.to_grant(link_id))
                .collect()
        })
    }

    #[must_use]
    pub fn queued_agents(&self, link_id: u64) -> Vec<u64> {
        self.links.get(&link_id).map_or_else(Vec::new, |slot| {
            slot.wait_queue.iter().map(|entry| entry.agent_id).collect()
        })
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        hasher.update(&(self.links.len() as u64).to_le_bytes());
        for slot in self.links.values() {
            slot.update_hash(&mut hasher);
        }
        *hasher.finalize().as_bytes()
    }
}

impl PieParticipant for NavJumpLinkReservation {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::nav_jump_link_reservation"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(NavJumpLinkReservationPieSnapshot {
            links: self.links.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.links = snapshot.links;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy(link_id: u64) -> LinkReservationPolicy {
        LinkReservationPolicy {
            link_id,
            max_concurrent: 2,
            allow_bidirectional_concurrent: false,
            max_queue_len: 8,
            lease_timeout_ms: 1000,
            max_consecutive_same_dir: 2,
        }
    }

    #[test]
    fn direction_opposite_and_tag_are_distinct() {
        assert_eq!(
            LinkTraversalDirection::Forward.opposite(),
            LinkTraversalDirection::Backward
        );
        assert_eq!(
            LinkTraversalDirection::Backward.opposite(),
            LinkTraversalDirection::Forward
        );
        assert_ne!(
            LinkTraversalDirection::Forward.tag(),
            LinkTraversalDirection::Backward.tag()
        );
    }

    #[test]
    fn policy_validation_rejects_zero_and_oversized_bounds() {
        let mut policy = sample_policy(1);
        policy.max_concurrent = 0;
        assert_eq!(
            policy.validate(),
            Err(LinkReservationPolicyError::ZeroConcurrency)
        );

        let mut policy = sample_policy(1);
        policy.lease_timeout_ms = 0;
        assert_eq!(
            policy.validate(),
            Err(LinkReservationPolicyError::ZeroLeaseTimeout)
        );

        let mut policy = sample_policy(1);
        policy.max_consecutive_same_dir = 0;
        assert_eq!(
            policy.validate(),
            Err(LinkReservationPolicyError::ZeroMaxConsecutiveSameDir)
        );

        let mut policy = sample_policy(1);
        policy.max_queue_len = MAX_LINK_QUEUE_LEN + 1;
        assert_eq!(
            policy.validate(),
            Err(LinkReservationPolicyError::QueueLimitExceeded {
                requested: MAX_LINK_QUEUE_LEN + 1,
                max: MAX_LINK_QUEUE_LEN,
            })
        );
    }

    #[test]
    fn queue_ordering_respects_priority_timestamp_and_agent_id() {
        let mut arb = NavJumpLinkReservation::new();
        let mut policy = sample_policy(7);
        policy.max_concurrent = 1;
        policy.allow_bidirectional_concurrent = true;
        assert_eq!(arb.register_link(policy), Ok(()));

        let first = arb.request_reservation(ReservationRequest {
            agent_id: 1,
            link_id: 7,
            direction: LinkTraversalDirection::Forward,
            priority: 1,
            requested_at_ms: 10,
        });
        assert!(matches!(first, ReservationDecision::Granted(_)));

        let _ = arb.request_reservation(ReservationRequest {
            agent_id: 30,
            link_id: 7,
            direction: LinkTraversalDirection::Forward,
            priority: 5,
            requested_at_ms: 20,
        });
        let _ = arb.request_reservation(ReservationRequest {
            agent_id: 20,
            link_id: 7,
            direction: LinkTraversalDirection::Forward,
            priority: 5,
            requested_at_ms: 20,
        });
        let _ = arb.request_reservation(ReservationRequest {
            agent_id: 10,
            link_id: 7,
            direction: LinkTraversalDirection::Backward,
            priority: 9,
            requested_at_ms: 25,
        });
        let _ = arb.request_reservation(ReservationRequest {
            agent_id: 40,
            link_id: 7,
            direction: LinkTraversalDirection::Forward,
            priority: 5,
            requested_at_ms: 15,
        });

        assert_eq!(arb.queued_agents(7), vec![10, 40, 20, 30]);
    }
}

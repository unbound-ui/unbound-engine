use std::collections::BTreeMap;

use unbound_engine_core::PieParticipant;

pub const FULL_CIRCLE_MDEG: u32 = 360_000;
pub const TRIG_SCALE: i64 = 10_000;

const SECTOR_COUNT: usize = 64;
const SECTOR_STEP_MDEG: u32 = FULL_CIRCLE_MDEG / (SECTOR_COUNT as u32);
const STATE_HASH_DOMAIN: &[u8] = b"unbound.nav.nav_flank_slot_allocator.v1";

const UNIT_VECTORS_64: [(i64, i64); SECTOR_COUNT] = [
    (10_000, 0),
    (9_952, 980),
    (9_808, 1_951),
    (9_569, 2_903),
    (9_239, 3_827),
    (8_819, 4_714),
    (8_315, 5_556),
    (7_730, 6_344),
    (7_071, 7_071),
    (6_344, 7_730),
    (5_556, 8_315),
    (4_714, 8_819),
    (3_827, 9_239),
    (2_903, 9_569),
    (1_951, 9_808),
    (980, 9_952),
    (0, 10_000),
    (-980, 9_952),
    (-1_951, 9_808),
    (-2_903, 9_569),
    (-3_827, 9_239),
    (-4_714, 8_819),
    (-5_556, 8_315),
    (-6_344, 7_730),
    (-7_071, 7_071),
    (-7_730, 6_344),
    (-8_315, 5_556),
    (-8_819, 4_714),
    (-9_239, 3_827),
    (-9_569, 2_903),
    (-9_808, 1_951),
    (-9_952, 980),
    (-10_000, 0),
    (-9_952, -980),
    (-9_808, -1_951),
    (-9_569, -2_903),
    (-9_239, -3_827),
    (-8_819, -4_714),
    (-8_315, -5_556),
    (-7_730, -6_344),
    (-7_071, -7_071),
    (-6_344, -7_730),
    (-5_556, -8_315),
    (-4_714, -8_819),
    (-3_827, -9_239),
    (-2_903, -9_569),
    (-1_951, -9_808),
    (-980, -9_952),
    (0, -10_000),
    (980, -9_952),
    (1_951, -9_808),
    (2_903, -9_569),
    (3_827, -9_239),
    (4_714, -8_819),
    (5_556, -8_315),
    (6_344, -7_730),
    (7_071, -7_071),
    (7_730, -6_344),
    (8_315, -5_556),
    (8_819, -4_714),
    (9_239, -3_827),
    (9_569, -2_903),
    (9_808, -1_951),
    (9_952, -980),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlankRingConfig {
    pub inner_slot_count: u16,
    pub inner_radius_mm: u64,
    pub outer_slot_count: u16,
    pub outer_radius_mm: u64,
    pub rebalance_hysteresis_mm: u64,
    pub lease_ttl_ms: u32,
}

impl FlankRingConfig {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.inner_slot_count.to_le_bytes());
        hasher.update(&self.inner_radius_mm.to_le_bytes());
        hasher.update(&self.outer_slot_count.to_le_bytes());
        hasher.update(&self.outer_radius_mm.to_le_bytes());
        hasher.update(&self.rebalance_hysteresis_mm.to_le_bytes());
        hasher.update(&self.lease_ttl_ms.to_le_bytes());
    }

    const fn tier_slot_count(&self, tier: SlotRingTier) -> u16 {
        match tier {
            SlotRingTier::InnerMelee => self.inner_slot_count,
            SlotRingTier::OuterWait => self.outer_slot_count,
        }
    }

    const fn tier_radius_mm(&self, tier: SlotRingTier) -> u64 {
        match tier {
            SlotRingTier::InnerMelee => self.inner_radius_mm,
            SlotRingTier::OuterWait => self.outer_radius_mm,
        }
    }

    const fn is_tier_allocatable(&self, tier: SlotRingTier) -> bool {
        self.tier_slot_count(tier) > 0 && self.tier_radius_mm(tier) > 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SlotRingTier {
    InnerMelee,
    OuterWait,
}

impl SlotRingTier {
    const fn hash_tag(self) -> u8 {
        match self {
            Self::InnerMelee => 0,
            Self::OuterWait => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlankSlotAssignment {
    pub target_id: u64,
    pub agent_id: u64,
    pub tier: SlotRingTier,
    pub slot_index: u16,
    pub world_pos_mm: [i64; 2],
    pub angle_mdeg: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SlotOccupancy {
    agent_id: u64,
    expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AgentSlotLocation {
    target_id: u64,
    tier: SlotRingTier,
    slot_index: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TargetRingState {
    pos_mm: [i64; 2],
    config: FlankRingConfig,
    inner_blocked_mask: u64,
    outer_blocked_mask: u64,
    inner_slots: BTreeMap<u16, SlotOccupancy>,
    outer_slots: BTreeMap<u16, SlotOccupancy>,
}

impl TargetRingState {
    fn new(pos_mm: [i64; 2], config: FlankRingConfig) -> Self {
        Self {
            pos_mm,
            config,
            inner_blocked_mask: 0,
            outer_blocked_mask: 0,
            inner_slots: BTreeMap::new(),
            outer_slots: BTreeMap::new(),
        }
    }

    const fn blocked_mask(&self, tier: SlotRingTier) -> u64 {
        match tier {
            SlotRingTier::InnerMelee => self.inner_blocked_mask,
            SlotRingTier::OuterWait => self.outer_blocked_mask,
        }
    }

    fn set_blocked_mask(&mut self, tier: SlotRingTier, mask: u64) {
        match tier {
            SlotRingTier::InnerMelee => self.inner_blocked_mask = mask,
            SlotRingTier::OuterWait => self.outer_blocked_mask = mask,
        }
    }

    fn slots(&self, tier: SlotRingTier) -> &BTreeMap<u16, SlotOccupancy> {
        match tier {
            SlotRingTier::InnerMelee => &self.inner_slots,
            SlotRingTier::OuterWait => &self.outer_slots,
        }
    }

    fn slots_mut(&mut self, tier: SlotRingTier) -> &mut BTreeMap<u16, SlotOccupancy> {
        match tier {
            SlotRingTier::InnerMelee => &mut self.inner_slots,
            SlotRingTier::OuterWait => &mut self.outer_slots,
        }
    }

    fn is_slot_blocked(&self, tier: SlotRingTier, slot_index: u16) -> bool {
        if slot_index >= 64 {
            return false;
        }
        ((self.blocked_mask(tier) >> u32::from(slot_index)) & 1) != 0
    }

    fn is_slot_valid_and_unblocked(&self, tier: SlotRingTier, slot_index: u16) -> bool {
        self.config.is_tier_allocatable(tier)
            && slot_index < self.config.tier_slot_count(tier)
            && !self.is_slot_blocked(tier, slot_index)
    }

    fn slot_geometry(&self, tier: SlotRingTier, slot_index: u16) -> Option<(u32, [i64; 2])> {
        let count = self.config.tier_slot_count(tier);
        let radius = self.config.tier_radius_mm(tier);
        if count == 0 || radius == 0 || slot_index >= count {
            return None;
        }
        let angle_mdeg = slot_angle_mdeg(slot_index, count);
        let world_pos_mm = project_slot_world_pos(self.pos_mm, radius, angle_mdeg);
        Some((angle_mdeg, world_pos_mm))
    }

    fn make_assignment(
        &self,
        target_id: u64,
        agent_id: u64,
        tier: SlotRingTier,
        slot_index: u16,
    ) -> Option<FlankSlotAssignment> {
        let (angle_mdeg, world_pos_mm) = self.slot_geometry(tier, slot_index)?;
        Some(FlankSlotAssignment {
            target_id,
            agent_id,
            tier,
            slot_index,
            world_pos_mm,
            angle_mdeg,
        })
    }

    fn best_free_slot(&self, tier: SlotRingTier, agent_pos_mm: [i64; 2]) -> Option<(u16, u64)> {
        if !self.config.is_tier_allocatable(tier) {
            return None;
        }
        let count = self.config.tier_slot_count(tier);
        let occupied = self.slots(tier);
        let mut best: Option<(u16, u64)> = None;
        for slot_index in 0..count {
            if self.is_slot_blocked(tier, slot_index) || occupied.contains_key(&slot_index) {
                continue;
            }
            if let Some((_, world_pos)) = self.slot_geometry(tier, slot_index) {
                let dist = distance_mm(agent_pos_mm, world_pos);
                let is_better = match best {
                    None => true,
                    Some((best_idx, best_dist)) => {
                        dist < best_dist || (dist == best_dist && slot_index < best_idx)
                    }
                };
                if is_better {
                    best = Some((slot_index, dist));
                }
            }
        }
        best
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.pos_mm[0].to_le_bytes());
        hasher.update(&self.pos_mm[1].to_le_bytes());
        self.config.update_hash(hasher);
        hasher.update(&self.inner_blocked_mask.to_le_bytes());
        hasher.update(&self.outer_blocked_mask.to_le_bytes());

        hasher.update(&(self.inner_slots.len() as u64).to_le_bytes());
        for (&slot_index, occ) in &self.inner_slots {
            hasher.update(&slot_index.to_le_bytes());
            hasher.update(&occ.agent_id.to_le_bytes());
            hasher.update(&occ.expires_at_ms.to_le_bytes());
        }

        hasher.update(&(self.outer_slots.len() as u64).to_le_bytes());
        for (&slot_index, occ) in &self.outer_slots {
            hasher.update(&slot_index.to_le_bytes());
            hasher.update(&occ.agent_id.to_le_bytes());
            hasher.update(&occ.expires_at_ms.to_le_bytes());
        }
    }
}

#[derive(Debug, Clone)]
struct NavFlankSlotAllocatorPieSnapshot {
    targets: BTreeMap<u64, TargetRingState>,
    agent_index: BTreeMap<u64, AgentSlotLocation>,
    current_time_ms: u64,
}

#[derive(Debug, Clone)]
pub struct NavFlankSlotAllocator {
    targets: BTreeMap<u64, TargetRingState>,
    agent_index: BTreeMap<u64, AgentSlotLocation>,
    current_time_ms: u64,
    pie_snapshot: Option<Box<NavFlankSlotAllocatorPieSnapshot>>,
}

impl Default for NavFlankSlotAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl NavFlankSlotAllocator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            targets: BTreeMap::new(),
            agent_index: BTreeMap::new(),
            current_time_ms: 0,
            pie_snapshot: None,
        }
    }

    pub fn register_target(&mut self, target_id: u64, pos_mm: [i64; 2], config: FlankRingConfig) {
        if let Some(existing) = self.targets.get_mut(&target_id) {
            existing.pos_mm = pos_mm;
            existing.config = config;

            let inner_limit = if config.inner_radius_mm == 0 {
                0
            } else {
                config.inner_slot_count
            };
            let outer_limit = if config.outer_radius_mm == 0 {
                0
            } else {
                config.outer_slot_count
            };

            let mut evicted_agents = Vec::new();
            existing.inner_slots.retain(|&slot_idx, occ| {
                let keep = slot_idx < inner_limit;
                if !keep {
                    evicted_agents.push(occ.agent_id);
                }
                keep
            });
            existing.outer_slots.retain(|&slot_idx, occ| {
                let keep = slot_idx < outer_limit;
                if !keep {
                    evicted_agents.push(occ.agent_id);
                }
                keep
            });
            for agent_id in evicted_agents {
                self.agent_index.remove(&agent_id);
            }
        } else {
            self.targets
                .insert(target_id, TargetRingState::new(pos_mm, config));
        }
    }

    pub fn update_target_pos(&mut self, target_id: u64, pos_mm: [i64; 2]) -> bool {
        let Some(target) = self.targets.get_mut(&target_id) else {
            return false;
        };
        target.pos_mm = pos_mm;
        true
    }

    pub fn set_blocked_slots(
        &mut self,
        target_id: u64,
        tier: SlotRingTier,
        blocked_mask: u64,
    ) -> bool {
        let Some(target) = self.targets.get_mut(&target_id) else {
            return false;
        };
        target.set_blocked_mask(tier, blocked_mask);
        true
    }

    pub fn remove_target(&mut self, target_id: u64) -> bool {
        let Some(removed) = self.targets.remove(&target_id) else {
            return false;
        };
        for occ in removed.inner_slots.values() {
            self.agent_index.remove(&occ.agent_id);
        }
        for occ in removed.outer_slots.values() {
            self.agent_index.remove(&occ.agent_id);
        }
        true
    }

    #[must_use]
    pub fn request_slot(
        &mut self,
        target_id: u64,
        agent_id: u64,
        agent_pos_mm: [i64; 2],
        prefer_inner: bool,
        now_ms: u64,
    ) -> Option<FlankSlotAssignment> {
        self.sync_time_and_expire(now_ms);

        if !self.targets.contains_key(&target_id) {
            return None;
        }

        let effective_now = self.current_time_ms;

        if let Some(prev_loc) = self.agent_index.get(&agent_id).copied() {
            if prev_loc.target_id != target_id {
                self.release_agent(agent_id);
            } else {
                let retain_result = self.try_retain_or_upgrade_existing(
                    target_id,
                    agent_id,
                    prev_loc,
                    agent_pos_mm,
                    prefer_inner,
                    effective_now,
                );
                if let Some(assignment) = retain_result {
                    return Some(assignment);
                }
                self.release_agent(agent_id);
            }
        }

        self.allocate_fresh_slot(
            target_id,
            agent_id,
            agent_pos_mm,
            prefer_inner,
            effective_now,
        )
    }

    pub fn release_agent(&mut self, agent_id: u64) -> bool {
        let Some(loc) = self.agent_index.remove(&agent_id) else {
            return false;
        };
        if let Some(target) = self.targets.get_mut(&loc.target_id) {
            let slots = target.slots_mut(loc.tier);
            if slots
                .get(&loc.slot_index)
                .is_some_and(|occ| occ.agent_id == agent_id)
            {
                slots.remove(&loc.slot_index);
            }
        }
        true
    }

    pub fn advance_ms(&mut self, delta_ms: u64) -> usize {
        if delta_ms == 0 {
            return 0;
        }
        self.current_time_ms = self.current_time_ms.saturating_add(delta_ms);
        self.expire_leases_at(self.current_time_ms)
    }

    pub fn rebalance_target(
        &mut self,
        target_id: u64,
        agent_positions: &[(u64, [i64; 2])],
        now_ms: u64,
    ) -> Vec<FlankSlotAssignment> {
        self.sync_time_and_expire(now_ms);

        if !self.targets.contains_key(&target_id) {
            return Vec::new();
        }

        let effective_now = self.current_time_ms;
        let canonical_positions = canonicalize_agent_positions(agent_positions);

        self.relocate_blocked_occupants(target_id, &canonical_positions, effective_now);
        self.promote_outer_agents_to_inner(target_id, &canonical_positions, effective_now);
        self.rebalance_tier_with_hysteresis(
            target_id,
            SlotRingTier::InnerMelee,
            &canonical_positions,
            effective_now,
        );
        self.rebalance_tier_with_hysteresis(
            target_id,
            SlotRingTier::OuterWait,
            &canonical_positions,
            effective_now,
        );

        self.target_assignments(target_id)
    }

    #[must_use]
    pub fn agent_assignment(&self, agent_id: u64) -> Option<FlankSlotAssignment> {
        let loc = self.agent_index.get(&agent_id).copied()?;
        let target = self.targets.get(&loc.target_id)?;
        target.make_assignment(loc.target_id, agent_id, loc.tier, loc.slot_index)
    }

    #[must_use]
    pub fn target_assignments(&self, target_id: u64) -> Vec<FlankSlotAssignment> {
        let Some(target) = self.targets.get(&target_id) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(target.inner_slots.len() + target.outer_slots.len());
        for (&slot_index, occ) in &target.inner_slots {
            if let Some(assignment) = target.make_assignment(
                target_id,
                occ.agent_id,
                SlotRingTier::InnerMelee,
                slot_index,
            ) {
                out.push(assignment);
            }
        }
        for (&slot_index, occ) in &target.outer_slots {
            if let Some(assignment) =
                target.make_assignment(target_id, occ.agent_id, SlotRingTier::OuterWait, slot_index)
            {
                out.push(assignment);
            }
        }
        out
    }

    #[must_use]
    pub const fn current_time_ms(&self) -> u64 {
        self.current_time_ms
    }

    #[must_use]
    pub fn target_count(&self) -> usize {
        self.targets.len()
    }

    #[must_use]
    pub fn active_assignment_count(&self) -> usize {
        self.agent_index.len()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        hasher.update(&self.current_time_ms.to_le_bytes());

        hasher.update(&(self.targets.len() as u64).to_le_bytes());
        for (&target_id, target) in &self.targets {
            hasher.update(&target_id.to_le_bytes());
            target.update_hash(&mut hasher);
        }

        hasher.update(&(self.agent_index.len() as u64).to_le_bytes());
        for (&agent_id, loc) in &self.agent_index {
            hasher.update(&agent_id.to_le_bytes());
            hasher.update(&loc.target_id.to_le_bytes());
            hasher.update(&[loc.tier.hash_tag()]);
            hasher.update(&loc.slot_index.to_le_bytes());
        }

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.targets.clear();
        self.agent_index.clear();
        self.current_time_ms = 0;
    }

    fn sync_time_and_expire(&mut self, now_ms: u64) {
        if now_ms > self.current_time_ms {
            self.current_time_ms = now_ms;
            self.expire_leases_at(self.current_time_ms);
        }
    }

    fn expire_leases_at(&mut self, now_ms: u64) -> usize {
        let mut expired_agents = Vec::new();
        for target in self.targets.values_mut() {
            target.inner_slots.retain(|_, occ| {
                let alive = occ.expires_at_ms > now_ms;
                if !alive {
                    expired_agents.push(occ.agent_id);
                }
                alive
            });
            target.outer_slots.retain(|_, occ| {
                let alive = occ.expires_at_ms > now_ms;
                if !alive {
                    expired_agents.push(occ.agent_id);
                }
                alive
            });
        }
        for agent_id in &expired_agents {
            self.agent_index.remove(agent_id);
        }
        expired_agents.len()
    }

    fn try_retain_or_upgrade_existing(
        &mut self,
        target_id: u64,
        agent_id: u64,
        prev_loc: AgentSlotLocation,
        agent_pos_mm: [i64; 2],
        prefer_inner: bool,
        effective_now: u64,
    ) -> Option<FlankSlotAssignment> {
        let target = self.targets.get(&target_id)?;
        let current_valid = target.is_slot_valid_and_unblocked(prev_loc.tier, prev_loc.slot_index);

        if prefer_inner
            && prev_loc.tier == SlotRingTier::OuterWait
            && let Some((inner_idx, _)) =
                target.best_free_slot(SlotRingTier::InnerMelee, agent_pos_mm)
        {
            self.release_agent(agent_id);
            return self.occupy_slot(
                target_id,
                agent_id,
                SlotRingTier::InnerMelee,
                inner_idx,
                effective_now,
            );
        }

        if !prefer_inner && prev_loc.tier == SlotRingTier::InnerMelee {
            return None;
        }

        if !current_valid {
            return None;
        }

        let (_, cur_pos) = target.slot_geometry(prev_loc.tier, prev_loc.slot_index)?;
        let cur_dist = distance_mm(agent_pos_mm, cur_pos);
        let hysteresis = target.config.rebalance_hysteresis_mm;

        if let Some((best_idx, best_dist)) = target.best_free_slot(prev_loc.tier, agent_pos_mm)
            && best_dist.saturating_add(hysteresis) < cur_dist
        {
            self.release_agent(agent_id);
            return self.occupy_slot(target_id, agent_id, prev_loc.tier, best_idx, effective_now);
        }

        let target_mut = self.targets.get_mut(&target_id)?;
        let expires_at_ms = compute_lease_expiry(effective_now, target_mut.config.lease_ttl_ms);
        if let Some(occ) = target_mut
            .slots_mut(prev_loc.tier)
            .get_mut(&prev_loc.slot_index)
        {
            occ.expires_at_ms = expires_at_ms;
        }
        target_mut.make_assignment(target_id, agent_id, prev_loc.tier, prev_loc.slot_index)
    }

    fn allocate_fresh_slot(
        &mut self,
        target_id: u64,
        agent_id: u64,
        agent_pos_mm: [i64; 2],
        prefer_inner: bool,
        effective_now: u64,
    ) -> Option<FlankSlotAssignment> {
        let target = self.targets.get(&target_id)?;
        let chosen = if prefer_inner {
            target
                .best_free_slot(SlotRingTier::InnerMelee, agent_pos_mm)
                .map(|(idx, _)| (SlotRingTier::InnerMelee, idx))
                .or_else(|| {
                    target
                        .best_free_slot(SlotRingTier::OuterWait, agent_pos_mm)
                        .map(|(idx, _)| (SlotRingTier::OuterWait, idx))
                })
        } else {
            target
                .best_free_slot(SlotRingTier::OuterWait, agent_pos_mm)
                .map(|(idx, _)| (SlotRingTier::OuterWait, idx))
        };

        let (tier, slot_index) = chosen?;
        self.occupy_slot(target_id, agent_id, tier, slot_index, effective_now)
    }

    fn occupy_slot(
        &mut self,
        target_id: u64,
        agent_id: u64,
        tier: SlotRingTier,
        slot_index: u16,
        effective_now: u64,
    ) -> Option<FlankSlotAssignment> {
        let target = self.targets.get_mut(&target_id)?;
        let expires_at_ms = compute_lease_expiry(effective_now, target.config.lease_ttl_ms);
        target.slots_mut(tier).insert(
            slot_index,
            SlotOccupancy {
                agent_id,
                expires_at_ms,
            },
        );
        self.agent_index.insert(
            agent_id,
            AgentSlotLocation {
                target_id,
                tier,
                slot_index,
            },
        );
        target.make_assignment(target_id, agent_id, tier, slot_index)
    }

    fn relocate_blocked_occupants(
        &mut self,
        target_id: u64,
        positions: &BTreeMap<u64, [i64; 2]>,
        effective_now: u64,
    ) {
        let mut blocked_agents: Vec<(u64, SlotRingTier)> = Vec::new();
        if let Some(target) = self.targets.get(&target_id) {
            for (&slot_idx, occ) in &target.inner_slots {
                if !target.is_slot_valid_and_unblocked(SlotRingTier::InnerMelee, slot_idx) {
                    blocked_agents.push((occ.agent_id, SlotRingTier::InnerMelee));
                }
            }
            for (&slot_idx, occ) in &target.outer_slots {
                if !target.is_slot_valid_and_unblocked(SlotRingTier::OuterWait, slot_idx) {
                    blocked_agents.push((occ.agent_id, SlotRingTier::OuterWait));
                }
            }
        }
        blocked_agents.sort_by_key(|&(agent_id, _)| agent_id);

        for (agent_id, prev_tier) in blocked_agents {
            self.release_agent(agent_id);
            if let Some(&agent_pos) = positions.get(&agent_id) {
                let prefer_inner = prev_tier == SlotRingTier::InnerMelee;
                let _ = self.allocate_fresh_slot(
                    target_id,
                    agent_id,
                    agent_pos,
                    prefer_inner,
                    effective_now,
                );
            }
        }
    }

    fn promote_outer_agents_to_inner(
        &mut self,
        target_id: u64,
        positions: &BTreeMap<u64, [i64; 2]>,
        effective_now: u64,
    ) {
        loop {
            let best_promotion = {
                let Some(target) = self.targets.get(&target_id) else {
                    break;
                };
                if !target.config.is_tier_allocatable(SlotRingTier::InnerMelee) {
                    break;
                }
                let mut best: Option<(u64, u16, u64)> = None;
                for occ in target.outer_slots.values() {
                    let Some(&agent_pos) = positions.get(&occ.agent_id) else {
                        continue;
                    };
                    if let Some((slot_idx, dist)) =
                        target.best_free_slot(SlotRingTier::InnerMelee, agent_pos)
                    {
                        let candidate = (dist, slot_idx, occ.agent_id);
                        let is_better = match best {
                            None => true,
                            Some(cur) => candidate < cur,
                        };
                        if is_better {
                            best = Some(candidate);
                        }
                    }
                }
                best
            };

            let Some((_, slot_idx, agent_id)) = best_promotion else {
                break;
            };
            self.release_agent(agent_id);
            let _ = self.occupy_slot(
                target_id,
                agent_id,
                SlotRingTier::InnerMelee,
                slot_idx,
                effective_now,
            );
        }
    }

    fn rebalance_tier_with_hysteresis(
        &mut self,
        target_id: u64,
        tier: SlotRingTier,
        positions: &BTreeMap<u64, [i64; 2]>,
        effective_now: u64,
    ) {
        let mut tier_agents: Vec<(u64, u16)> = {
            let Some(target) = self.targets.get(&target_id) else {
                return;
            };
            target
                .slots(tier)
                .iter()
                .map(|(&slot_idx, occ)| (occ.agent_id, slot_idx))
                .collect()
        };
        tier_agents.sort_by_key(|&(agent_id, _)| agent_id);

        for (agent_id, cur_slot_idx) in tier_agents {
            let Some(&agent_pos) = positions.get(&agent_id) else {
                continue;
            };
            let switch_slot = {
                let Some(target) = self.targets.get(&target_id) else {
                    return;
                };
                let Some((_, cur_pos)) = target.slot_geometry(tier, cur_slot_idx) else {
                    continue;
                };
                let cur_dist = distance_mm(agent_pos, cur_pos);
                let hysteresis = target.config.rebalance_hysteresis_mm;
                target
                    .best_free_slot(tier, agent_pos)
                    .and_then(|(best_idx, best_dist)| {
                        if best_dist.saturating_add(hysteresis) < cur_dist {
                            Some(best_idx)
                        } else {
                            None
                        }
                    })
            };

            if let Some(new_slot_idx) = switch_slot {
                self.release_agent(agent_id);
                let _ = self.occupy_slot(target_id, agent_id, tier, new_slot_idx, effective_now);
            } else if let Some(target) = self.targets.get_mut(&target_id) {
                let expires_at_ms = compute_lease_expiry(effective_now, target.config.lease_ttl_ms);
                if let Some(occ) = target.slots_mut(tier).get_mut(&cur_slot_idx) {
                    occ.expires_at_ms = expires_at_ms;
                }
            }
        }
    }
}

impl PieParticipant for NavFlankSlotAllocator {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::nav_flank_slot_allocator"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(NavFlankSlotAllocatorPieSnapshot {
            targets: self.targets.clone(),
            agent_index: self.agent_index.clone(),
            current_time_ms: self.current_time_ms,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.targets = snapshot.targets;
            self.agent_index = snapshot.agent_index;
            self.current_time_ms = snapshot.current_time_ms;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn canonicalize_agent_positions(agent_positions: &[(u64, [i64; 2])]) -> BTreeMap<u64, [i64; 2]> {
    let mut sorted = agent_positions.to_vec();
    sorted.sort_by_key(|&(agent_id, pos)| (agent_id, pos[0], pos[1]));
    let mut map = BTreeMap::new();
    for (agent_id, pos) in sorted {
        map.entry(agent_id).or_insert(pos);
    }
    map
}

const fn compute_lease_expiry(now_ms: u64, lease_ttl_ms: u32) -> u64 {
    let ttl = if lease_ttl_ms == 0 {
        1
    } else {
        lease_ttl_ms as u64
    };
    now_ms.saturating_add(ttl)
}

#[must_use]
pub const fn slot_angle_mdeg(slot_index: u16, slot_count: u16) -> u32 {
    if slot_count == 0 {
        return 0;
    }
    let raw = ((slot_index as u64) * (FULL_CIRCLE_MDEG as u64)) / (slot_count as u64);
    (raw % (FULL_CIRCLE_MDEG as u64)) as u32
}

#[must_use]
pub const fn unit_vector_scaled(angle_mdeg: u32) -> (i64, i64) {
    let norm = angle_mdeg % FULL_CIRCLE_MDEG;
    let sector = (norm / SECTOR_STEP_MDEG) as usize;
    let rem = (norm % SECTOR_STEP_MDEG) as i64;
    let (c0, s0) = UNIT_VECTORS_64[sector];
    if rem == 0 {
        return (c0, s0);
    }
    let next_sector = (sector + 1) % SECTOR_COUNT;
    let (c1, s1) = UNIT_VECTORS_64[next_sector];
    let step = SECTOR_STEP_MDEG as i64;
    let cos = c0 + ((c1 - c0) * rem) / step;
    let sin = s0 + ((s1 - s0) * rem) / step;
    (cos, sin)
}

#[must_use]
pub const fn project_slot_world_pos(
    target_pos_mm: [i64; 2],
    radius_mm: u64,
    angle_mdeg: u32,
) -> [i64; 2] {
    let (cos_scaled, sin_scaled) = unit_vector_scaled(angle_mdeg);
    let dx = ((radius_mm as i128) * (cos_scaled as i128)) / (TRIG_SCALE as i128);
    let dy = ((radius_mm as i128) * (sin_scaled as i128)) / (TRIG_SCALE as i128);
    let dx_i64 = clamp_i128_to_i64(dx);
    let dy_i64 = clamp_i128_to_i64(dy);
    [
        target_pos_mm[0].saturating_add(dx_i64),
        target_pos_mm[1].saturating_add(dy_i64),
    ]
}

const fn clamp_i128_to_i64(value: i128) -> i64 {
    if value > i64::MAX as i128 {
        i64::MAX
    } else if value < i64::MIN as i128 {
        i64::MIN
    } else {
        value as i64
    }
}

#[must_use]
pub fn distance_mm(a: [i64; 2], b: [i64; 2]) -> u64 {
    let dx = (i128::from(a[0]) - i128::from(b[0])).unsigned_abs();
    let dy = (i128::from(a[1]) - i128::from(b[1])).unsigned_abs();
    let dist_sq = dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy));
    isqrt_u128(dist_sq).min(u128::from(u64::MAX)) as u64
}

const fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FULL_CIRCLE_MDEG, FlankRingConfig, NavFlankSlotAllocator, SECTOR_COUNT, SlotRingTier,
        TRIG_SCALE, UNIT_VECTORS_64, distance_mm, isqrt_u128, project_slot_world_pos,
        slot_angle_mdeg, unit_vector_scaled,
    };

    #[test]
    fn unit_vector_table_has_consistent_unit_length_and_cardinals() {
        assert_eq!(unit_vector_scaled(0), (TRIG_SCALE, 0));
        assert_eq!(unit_vector_scaled(90_000), (0, TRIG_SCALE));
        assert_eq!(unit_vector_scaled(180_000), (-TRIG_SCALE, 0));
        assert_eq!(unit_vector_scaled(270_000), (0, -TRIG_SCALE));
        assert_eq!(unit_vector_scaled(FULL_CIRCLE_MDEG), (TRIG_SCALE, 0));

        let expected_sq = TRIG_SCALE * TRIG_SCALE;
        for (idx, &(c, s)) in UNIT_VECTORS_64.iter().enumerate() {
            let norm_sq = c * c + s * s;
            let diff = (norm_sq - expected_sq).abs();
            assert!(
                diff <= 25_000,
                "sector {idx} norm_sq={norm_sq} deviated by {diff}"
            );
        }
        assert_eq!(UNIT_VECTORS_64.len(), SECTOR_COUNT);
    }

    #[test]
    fn integer_sqrt_and_distance_match_pythagorean_triples() {
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(25), 5);
        assert_eq!(isqrt_u128(26), 5);
        assert_eq!(distance_mm([0, 0], [3_000, 4_000]), 5_000);
        assert_eq!(distance_mm([-3_000, -4_000], [0, 0]), 5_000);
    }

    #[test]
    fn slot_angle_and_projection_are_zero_safe_and_exact_on_axes() {
        assert_eq!(slot_angle_mdeg(0, 0), 0);
        assert_eq!(slot_angle_mdeg(0, 4), 0);
        assert_eq!(slot_angle_mdeg(1, 4), 90_000);
        assert_eq!(slot_angle_mdeg(2, 4), 180_000);
        assert_eq!(slot_angle_mdeg(3, 4), 270_000);

        assert_eq!(
            project_slot_world_pos([1_000, 2_000], 500, 0),
            [1_500, 2_000]
        );
        assert_eq!(
            project_slot_world_pos([1_000, 2_000], 500, 90_000),
            [1_000, 2_500]
        );
        assert_eq!(
            project_slot_world_pos([1_000, 2_000], 500, 180_000),
            [500, 2_000]
        );
        assert_eq!(
            project_slot_world_pos([1_000, 2_000], 500, 270_000),
            [1_000, 1_500]
        );
    }

    #[test]
    fn zero_slots_zero_radius_and_zero_delta_are_safe() {
        let mut alloc = NavFlankSlotAllocator::new();
        alloc.register_target(
            1,
            [0, 0],
            FlankRingConfig {
                inner_slot_count: 0,
                inner_radius_mm: 0,
                outer_slot_count: 0,
                outer_radius_mm: 0,
                rebalance_hysteresis_mm: 100,
                lease_ttl_ms: 1_000,
            },
        );
        assert!(alloc.request_slot(1, 10, [1_000, 0], true, 0).is_none());
        assert!(alloc.request_slot(999, 10, [1_000, 0], true, 0).is_none());
        assert_eq!(alloc.advance_ms(0), 0);
        assert!(alloc.rebalance_target(1, &[(10, [1_000, 0])], 0).is_empty());
        assert!(
            alloc
                .rebalance_target(999, &[(10, [1_000, 0])], 0)
                .is_empty()
        );
    }

    #[test]
    fn tie_breaking_prefers_ascending_slot_index() {
        let mut alloc = NavFlankSlotAllocator::new();
        alloc.register_target(
            1,
            [0, 0],
            FlankRingConfig {
                inner_slot_count: 4,
                inner_radius_mm: 2_000,
                outer_slot_count: 4,
                outer_radius_mm: 4_000,
                rebalance_hysteresis_mm: 200,
                lease_ttl_ms: 5_000,
            },
        );
        let a = alloc.request_slot(1, 100, [0, 0], true, 0);
        let b = alloc.request_slot(1, 101, [0, 0], true, 0);
        assert_eq!(
            a.map(|x| (x.tier, x.slot_index)),
            Some((SlotRingTier::InnerMelee, 0))
        );
        assert_eq!(
            b.map(|x| (x.tier, x.slot_index)),
            Some((SlotRingTier::InnerMelee, 1))
        );
    }
}

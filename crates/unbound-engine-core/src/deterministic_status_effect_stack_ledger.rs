use std::collections::BTreeMap;
use std::fmt;

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const DETERMINISTIC_STATUS_EFFECT_STACK_LEDGER_HASH_DOMAIN: &[u8] =
    b"unbound.core.deterministic_status_effect_stack_ledger.v1";
pub const DEFAULT_MAX_STATUS_DEFINITIONS: usize = 512;
pub const DEFAULT_MAX_STATUS_ENTITIES: usize = 4096;
pub const DEFAULT_MAX_STATUS_INSTANCES_PER_ENTITY: usize = 64;
pub const DEFAULT_MAX_STATUS_IMMUNITIES_PER_ENTITY: usize = 32;
pub const DEFAULT_MAX_STATUS_AUDIT_RECORDS: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusEntityId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusEffectId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusInstanceId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusImmunityId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StatusStatChannel(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StatusStackPolicy {
    RefreshDuration,
    ExtendDuration { max_total_duration_ticks: u64 },
    IndependentInstances,
}

impl StatusStackPolicy {
    #[must_use]
    pub const fn discriminant(self) -> u8 {
        match self {
            Self::RefreshDuration => 0,
            Self::ExtendDuration { .. } => 1,
            Self::IndependentInstances => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StatusDispelOrder {
    HighestPriorityFirst,
    LowestPriorityFirst,
}

impl StatusDispelOrder {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::HighestPriorityFirst => 0,
            Self::LowestPriorityFirst => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusEffectLedgerConfig {
    pub max_definitions: usize,
    pub max_entities: usize,
    pub max_instances_per_entity: usize,
    pub max_immunities_per_entity: usize,
    pub max_audit_records: usize,
}

impl Default for StatusEffectLedgerConfig {
    fn default() -> Self {
        Self {
            max_definitions: DEFAULT_MAX_STATUS_DEFINITIONS,
            max_entities: DEFAULT_MAX_STATUS_ENTITIES,
            max_instances_per_entity: DEFAULT_MAX_STATUS_INSTANCES_PER_ENTITY,
            max_immunities_per_entity: DEFAULT_MAX_STATUS_IMMUNITIES_PER_ENTITY,
            max_audit_records: DEFAULT_MAX_STATUS_AUDIT_RECORDS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusEffectDefinition {
    pub effect_id: StatusEffectId,
    pub max_stacks: u32,
    pub base_duration_ticks: u64,
    pub stack_policy: StatusStackPolicy,
    pub tags_mask: u64,
    pub dispellable_mask: u64,
    pub priority: u16,
    pub stat_channel: StatusStatChannel,
    pub potency_bps_per_stack: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusEffectApplyRequest {
    pub target: StatusEntityId,
    pub source: StatusEntityId,
    pub effect_id: StatusEffectId,
    pub stacks: u32,
    pub duration_override_ticks: Option<u64>,
    pub potency_bps_override: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusApplyOutcome {
    Created {
        instance_id: StatusInstanceId,
        stacks: u32,
        expires_at_tick: u64,
    },
    Refreshed {
        instance_id: StatusInstanceId,
        previous_stacks: u32,
        new_stacks: u32,
        expires_at_tick: u64,
    },
    Extended {
        instance_id: StatusInstanceId,
        previous_stacks: u32,
        new_stacks: u32,
        expires_at_tick: u64,
    },
    CreatedWithEviction {
        instance_id: StatusInstanceId,
        evicted_instance_id: StatusInstanceId,
        stacks: u32,
        expires_at_tick: u64,
    },
    BlockedByImmunity {
        blocked_mask: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusApplyReport {
    pub tick: u64,
    pub target: StatusEntityId,
    pub effect_id: StatusEffectId,
    pub outcome: StatusApplyOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusActiveInstance {
    pub instance_id: StatusInstanceId,
    pub effect_id: StatusEffectId,
    pub source: StatusEntityId,
    pub stacks: u32,
    pub applied_tick: u64,
    pub expires_at_tick: u64,
    pub potency_bps_per_stack: i64,
    pub tags_mask: u64,
    pub dispellable_mask: u64,
    pub priority: u16,
    pub stat_channel: StatusStatChannel,
}

impl StatusActiveInstance {
    #[must_use]
    pub const fn remaining_ticks(&self, current_tick: u64) -> u64 {
        self.expires_at_tick.saturating_sub(current_tick)
    }

    #[must_use]
    pub const fn total_potency_bps(&self) -> i64 {
        self.potency_bps_per_stack
            .saturating_mul(self.stacks as i64)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusImmunityEntry {
    pub immunity_id: StatusImmunityId,
    pub tag_mask: u64,
    pub granted_tick: u64,
    pub expires_at_tick: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusDispelRequest {
    pub target: StatusEntityId,
    pub source: StatusEntityId,
    pub dispel_mask: u64,
    pub required_tags_mask: u64,
    pub max_dispels: u32,
    pub order: StatusDispelOrder,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusDispelReport {
    pub tick: u64,
    pub target: StatusEntityId,
    pub removed_instances: Vec<StatusInstanceId>,
    pub removed_stacks: u32,
    pub remaining_instances: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatusTickReport {
    pub current_tick: u64,
    pub expired_effects: u32,
    pub expired_immunities: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatusModifierSummary {
    pub channel_potency_bps: BTreeMap<StatusStatChannel, i64>,
    pub effect_stacks: BTreeMap<StatusEffectId, u32>,
    pub active_instance_count: usize,
    pub total_stacks: u32,
    pub effective_immunity_mask: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusEntitySnapshot {
    pub target: StatusEntityId,
    pub current_tick: u64,
    pub instances: Vec<StatusActiveInstance>,
    pub immunities: Vec<StatusImmunityEntry>,
    pub modifiers: StatusModifierSummary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusAuditEvent {
    EffectApplied {
        target: StatusEntityId,
        source: StatusEntityId,
        effect_id: StatusEffectId,
        instance_id: StatusInstanceId,
        stacks: u32,
        expires_at_tick: u64,
    },
    EffectRefreshed {
        target: StatusEntityId,
        source: StatusEntityId,
        effect_id: StatusEffectId,
        instance_id: StatusInstanceId,
        stacks: u32,
        expires_at_tick: u64,
    },
    EffectExtended {
        target: StatusEntityId,
        source: StatusEntityId,
        effect_id: StatusEffectId,
        instance_id: StatusInstanceId,
        stacks: u32,
        expires_at_tick: u64,
    },
    EvictedForStackCap {
        target: StatusEntityId,
        effect_id: StatusEffectId,
        evicted_instance_id: StatusInstanceId,
        replaced_by_instance_id: StatusInstanceId,
    },
    BlockedByImmunity {
        target: StatusEntityId,
        source: StatusEntityId,
        effect_id: StatusEffectId,
        blocked_mask: u64,
    },
    EffectExpired {
        target: StatusEntityId,
        effect_id: StatusEffectId,
        instance_id: StatusInstanceId,
        stacks: u32,
    },
    EffectDispelled {
        target: StatusEntityId,
        source: StatusEntityId,
        effect_id: StatusEffectId,
        instance_id: StatusInstanceId,
        stacks: u32,
        dispel_mask: u64,
    },
    ImmunityGranted {
        target: StatusEntityId,
        immunity_id: StatusImmunityId,
        tag_mask: u64,
        expires_at_tick: Option<u64>,
    },
    ImmunityRevoked {
        target: StatusEntityId,
        immunity_id: StatusImmunityId,
    },
    ImmunityExpired {
        target: StatusEntityId,
        immunity_id: StatusImmunityId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StatusAuditRecord {
    pub sequence: u64,
    pub tick: u64,
    pub event: StatusAuditEvent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatusLedgerStats {
    pub total_applied_created: u64,
    pub total_refreshed: u64,
    pub total_extended: u64,
    pub total_evicted_for_cap: u64,
    pub total_blocked_by_immunity: u64,
    pub total_expired_effects: u64,
    pub total_dispelled_effects: u64,
    pub total_immunities_granted: u64,
    pub total_immunities_expired: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusEffectLedgerError {
    InvalidMaxStacks,
    InvalidDuration,
    InvalidExtendCap,
    InvalidStacks,
    EmptyImmunityMask,
    DefinitionNotFound(StatusEffectId),
    DefinitionLimitReached {
        max_definitions: usize,
    },
    EntityLimitReached {
        max_entities: usize,
    },
    InstanceLimitReached {
        target: StatusEntityId,
        max_instances_per_entity: usize,
    },
    ImmunityLimitReached {
        target: StatusEntityId,
        max_immunities_per_entity: usize,
    },
}

impl fmt::Display for StatusEffectLedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMaxStacks => write!(f, "max_stacks must be at least 1"),
            Self::InvalidDuration => write!(f, "duration_ticks must be at least 1"),
            Self::InvalidExtendCap => {
                write!(f, "max_total_duration_ticks must be at least 1")
            }
            Self::InvalidStacks => write!(f, "applied stacks must be at least 1"),
            Self::EmptyImmunityMask => write!(f, "immunity tag_mask must be non-zero"),
            Self::DefinitionNotFound(id) => {
                write!(f, "status effect definition {} not found", id.0)
            }
            Self::DefinitionLimitReached { max_definitions } => {
                write!(f, "status definition limit reached ({max_definitions})")
            }
            Self::EntityLimitReached { max_entities } => {
                write!(f, "tracked entity limit reached ({max_entities})")
            }
            Self::InstanceLimitReached {
                target,
                max_instances_per_entity,
            } => write!(
                f,
                "entity {} instance limit reached ({max_instances_per_entity})",
                target.0
            ),
            Self::ImmunityLimitReached {
                target,
                max_immunities_per_entity,
            } => write!(
                f,
                "entity {} immunity limit reached ({max_immunities_per_entity})",
                target.0
            ),
        }
    }
}

impl std::error::Error for StatusEffectLedgerError {}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct EntityStatusBucket {
    instances: BTreeMap<StatusInstanceId, StatusActiveInstance>,
    immunities: BTreeMap<StatusImmunityId, StatusImmunityEntry>,
}

impl EntityStatusBucket {
    fn is_empty(&self) -> bool {
        self.instances.is_empty() && self.immunities.is_empty()
    }

    fn effective_immunity_mask(&self) -> u64 {
        let mut mask = 0_u64;
        for entry in self.immunities.values() {
            mask |= entry.tag_mask;
        }
        mask
    }
}

#[derive(Debug, Clone)]
struct StatusEffectLedgerPieSnapshot {
    current_tick: u64,
    next_instance_id: u64,
    next_immunity_id: u64,
    next_audit_sequence: u64,
    definitions: BTreeMap<StatusEffectId, StatusEffectDefinition>,
    entities: BTreeMap<StatusEntityId, EntityStatusBucket>,
    audit_log: Vec<StatusAuditRecord>,
    stats: StatusLedgerStats,
}

#[derive(Debug, Clone)]
pub struct DeterministicStatusEffectStackLedger {
    config: StatusEffectLedgerConfig,
    current_tick: u64,
    next_instance_id: u64,
    next_immunity_id: u64,
    next_audit_sequence: u64,
    definitions: BTreeMap<StatusEffectId, StatusEffectDefinition>,
    entities: BTreeMap<StatusEntityId, EntityStatusBucket>,
    audit_log: Vec<StatusAuditRecord>,
    stats: StatusLedgerStats,
    pie_snapshot: Option<StatusEffectLedgerPieSnapshot>,
}

impl Default for DeterministicStatusEffectStackLedger {
    fn default() -> Self {
        Self::new(StatusEffectLedgerConfig::default())
    }
}

impl DeterministicStatusEffectStackLedger {
    #[must_use]
    pub fn new(config: StatusEffectLedgerConfig) -> Self {
        Self {
            config,
            current_tick: 0,
            next_instance_id: 1,
            next_immunity_id: 1,
            next_audit_sequence: 1,
            definitions: BTreeMap::new(),
            entities: BTreeMap::new(),
            audit_log: Vec::new(),
            stats: StatusLedgerStats::default(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> StatusEffectLedgerConfig {
        self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn stats(&self) -> StatusLedgerStats {
        self.stats
    }

    #[must_use]
    pub fn audit_log(&self) -> &[StatusAuditRecord] {
        &self.audit_log
    }

    pub fn clear_audit_log(&mut self) {
        self.audit_log.clear();
    }

    #[must_use]
    pub fn definition(&self, effect_id: StatusEffectId) -> Option<&StatusEffectDefinition> {
        self.definitions.get(&effect_id)
    }

    #[must_use]
    pub fn definition_count(&self) -> usize {
        self.definitions.len()
    }

    #[must_use]
    pub fn tracked_entity_count(&self) -> usize {
        self.entities.len()
    }

    pub fn register_definition(
        &mut self,
        definition: StatusEffectDefinition,
    ) -> Result<(), StatusEffectLedgerError> {
        if definition.max_stacks == 0 {
            return Err(StatusEffectLedgerError::InvalidMaxStacks);
        }
        if definition.base_duration_ticks == 0 {
            return Err(StatusEffectLedgerError::InvalidDuration);
        }
        if let StatusStackPolicy::ExtendDuration {
            max_total_duration_ticks,
        } = definition.stack_policy
            && max_total_duration_ticks == 0
        {
            return Err(StatusEffectLedgerError::InvalidExtendCap);
        }
        if !self.definitions.contains_key(&definition.effect_id)
            && self.definitions.len() >= self.config.max_definitions
        {
            return Err(StatusEffectLedgerError::DefinitionLimitReached {
                max_definitions: self.config.max_definitions,
            });
        }
        self.definitions.insert(definition.effect_id, definition);
        Ok(())
    }

    pub fn grant_immunity(
        &mut self,
        target: StatusEntityId,
        tag_mask: u64,
        duration_ticks: Option<u64>,
    ) -> Result<StatusImmunityId, StatusEffectLedgerError> {
        if tag_mask == 0 {
            return Err(StatusEffectLedgerError::EmptyImmunityMask);
        }
        if let Some(0) = duration_ticks {
            return Err(StatusEffectLedgerError::InvalidDuration);
        }
        self.ensure_entity_capacity(target)?;

        let bucket = self.entities.entry(target).or_default();
        if bucket.immunities.len() >= self.config.max_immunities_per_entity {
            return Err(StatusEffectLedgerError::ImmunityLimitReached {
                target,
                max_immunities_per_entity: self.config.max_immunities_per_entity,
            });
        }

        let immunity_id = StatusImmunityId(self.next_immunity_id);
        self.next_immunity_id = self.next_immunity_id.saturating_add(1);
        let expires_at_tick = duration_ticks.map(|d| self.current_tick.saturating_add(d));

        bucket.immunities.insert(
            immunity_id,
            StatusImmunityEntry {
                immunity_id,
                tag_mask,
                granted_tick: self.current_tick,
                expires_at_tick,
            },
        );
        self.stats.total_immunities_granted = self.stats.total_immunities_granted.saturating_add(1);
        self.push_audit(StatusAuditEvent::ImmunityGranted {
            target,
            immunity_id,
            tag_mask,
            expires_at_tick,
        });
        Ok(immunity_id)
    }

    pub fn revoke_immunity(
        &mut self,
        target: StatusEntityId,
        immunity_id: StatusImmunityId,
    ) -> bool {
        let removed = if let Some(bucket) = self.entities.get_mut(&target) {
            let removed = bucket.immunities.remove(&immunity_id).is_some();
            if bucket.is_empty() {
                self.entities.remove(&target);
            }
            removed
        } else {
            false
        };

        if removed {
            self.push_audit(StatusAuditEvent::ImmunityRevoked {
                target,
                immunity_id,
            });
        }
        removed
    }

    #[must_use]
    pub fn effective_immunity_mask(&self, target: StatusEntityId) -> u64 {
        self.entities
            .get(&target)
            .map_or(0, EntityStatusBucket::effective_immunity_mask)
    }

    pub fn apply_effect(
        &mut self,
        request: StatusEffectApplyRequest,
    ) -> Result<StatusApplyReport, StatusEffectLedgerError> {
        if request.stacks == 0 {
            return Err(StatusEffectLedgerError::InvalidStacks);
        }
        let definition = *self.definitions.get(&request.effect_id).ok_or(
            StatusEffectLedgerError::DefinitionNotFound(request.effect_id),
        )?;

        let duration_ticks = request
            .duration_override_ticks
            .unwrap_or(definition.base_duration_ticks);
        if duration_ticks == 0 {
            return Err(StatusEffectLedgerError::InvalidDuration);
        }
        let potency_bps_per_stack = request
            .potency_bps_override
            .unwrap_or(definition.potency_bps_per_stack);

        let immunity_mask = self.effective_immunity_mask(request.target);
        let blocked_mask = definition.tags_mask & immunity_mask;
        if blocked_mask != 0 {
            self.stats.total_blocked_by_immunity =
                self.stats.total_blocked_by_immunity.saturating_add(1);
            self.push_audit(StatusAuditEvent::BlockedByImmunity {
                target: request.target,
                source: request.source,
                effect_id: request.effect_id,
                blocked_mask,
            });
            return Ok(StatusApplyReport {
                tick: self.current_tick,
                target: request.target,
                effect_id: request.effect_id,
                outcome: StatusApplyOutcome::BlockedByImmunity { blocked_mask },
            });
        }

        self.ensure_entity_capacity(request.target)?;

        match definition.stack_policy {
            StatusStackPolicy::RefreshDuration => self.apply_refresh_duration(
                request,
                definition,
                duration_ticks,
                potency_bps_per_stack,
            ),
            StatusStackPolicy::ExtendDuration {
                max_total_duration_ticks,
            } => self.apply_extend_duration(
                request,
                definition,
                duration_ticks,
                max_total_duration_ticks,
                potency_bps_per_stack,
            ),
            StatusStackPolicy::IndependentInstances => self.apply_independent_instance(
                request,
                definition,
                duration_ticks,
                potency_bps_per_stack,
            ),
        }
    }

    pub fn advance_ticks(&mut self, delta_ticks: u64) -> StatusTickReport {
        self.current_tick = self.current_tick.saturating_add(delta_ticks);
        let now = self.current_tick;

        let mut expired_effect_events = Vec::new();
        let mut expired_immunity_events = Vec::new();
        let mut empty_entities = Vec::new();

        for (&target, bucket) in &mut self.entities {
            let expired_instance_ids: Vec<StatusInstanceId> = bucket
                .instances
                .iter()
                .filter_map(|(&id, inst)| (inst.expires_at_tick <= now).then_some(id))
                .collect();
            for id in expired_instance_ids {
                if let Some(inst) = bucket.instances.remove(&id) {
                    expired_effect_events.push((target, inst.effect_id, id, inst.stacks));
                }
            }

            let expired_immunity_ids: Vec<StatusImmunityId> = bucket
                .immunities
                .iter()
                .filter_map(|(&id, entry)| {
                    entry
                        .expires_at_tick
                        .is_some_and(|expires| expires <= now)
                        .then_some(id)
                })
                .collect();
            for id in expired_immunity_ids {
                if bucket.immunities.remove(&id).is_some() {
                    expired_immunity_events.push((target, id));
                }
            }

            if bucket.is_empty() {
                empty_entities.push(target);
            }
        }

        for target in empty_entities {
            self.entities.remove(&target);
        }

        let expired_effects = u32::try_from(expired_effect_events.len()).unwrap_or(u32::MAX);
        let expired_immunities = u32::try_from(expired_immunity_events.len()).unwrap_or(u32::MAX);

        self.stats.total_expired_effects = self
            .stats
            .total_expired_effects
            .saturating_add(u64::from(expired_effects));
        self.stats.total_immunities_expired = self
            .stats
            .total_immunities_expired
            .saturating_add(u64::from(expired_immunities));

        for (target, effect_id, instance_id, stacks) in expired_effect_events {
            self.push_audit(StatusAuditEvent::EffectExpired {
                target,
                effect_id,
                instance_id,
                stacks,
            });
        }
        for (target, immunity_id) in expired_immunity_events {
            self.push_audit(StatusAuditEvent::ImmunityExpired {
                target,
                immunity_id,
            });
        }

        StatusTickReport {
            current_tick: now,
            expired_effects,
            expired_immunities,
        }
    }

    pub fn dispel_effects(&mut self, request: StatusDispelRequest) -> StatusDispelReport {
        if request.dispel_mask == 0 || request.max_dispels == 0 {
            let remaining_instances = self
                .entities
                .get(&request.target)
                .map_or(0, |b| b.instances.len());
            return StatusDispelReport {
                tick: self.current_tick,
                target: request.target,
                removed_instances: Vec::new(),
                removed_stacks: 0,
                remaining_instances,
            };
        }

        let mut candidates: Vec<(u16, u64, StatusInstanceId)> = Vec::new();
        if let Some(bucket) = self.entities.get(&request.target) {
            for (&instance_id, inst) in &bucket.instances {
                let dispellable_match = (inst.dispellable_mask & request.dispel_mask) != 0;
                let tag_match = request.required_tags_mask == 0
                    || (inst.tags_mask & request.required_tags_mask) != 0;
                if dispellable_match && tag_match {
                    candidates.push((inst.priority, inst.expires_at_tick, instance_id));
                }
            }
        }

        candidates.sort_by(|a, b| {
            let priority_ord = match request.order {
                StatusDispelOrder::HighestPriorityFirst => b.0.cmp(&a.0),
                StatusDispelOrder::LowestPriorityFirst => a.0.cmp(&b.0),
            };
            priority_ord
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        let limit = usize::try_from(request.max_dispels).unwrap_or(usize::MAX);
        candidates.truncate(limit);

        let mut removed_instances = Vec::with_capacity(candidates.len());
        let mut removed_stacks = 0_u32;
        let mut audit_events = Vec::with_capacity(candidates.len());

        let remaining_instances = if let Some(bucket) = self.entities.get_mut(&request.target) {
            for (_, _, instance_id) in candidates {
                if let Some(inst) = bucket.instances.remove(&instance_id) {
                    removed_instances.push(instance_id);
                    removed_stacks = removed_stacks.saturating_add(inst.stacks);
                    audit_events.push((inst.effect_id, instance_id, inst.stacks));
                }
            }
            let remaining = bucket.instances.len();
            if bucket.is_empty() {
                self.entities.remove(&request.target);
            }
            remaining
        } else {
            0
        };

        self.stats.total_dispelled_effects = self
            .stats
            .total_dispelled_effects
            .saturating_add(removed_instances.len() as u64);

        for (effect_id, instance_id, stacks) in audit_events {
            self.push_audit(StatusAuditEvent::EffectDispelled {
                target: request.target,
                source: request.source,
                effect_id,
                instance_id,
                stacks,
                dispel_mask: request.dispel_mask,
            });
        }

        StatusDispelReport {
            tick: self.current_tick,
            target: request.target,
            removed_instances,
            removed_stacks,
            remaining_instances,
        }
    }

    #[must_use]
    pub fn aggregate_entity_modifiers(&self, target: StatusEntityId) -> StatusModifierSummary {
        let Some(bucket) = self.entities.get(&target) else {
            return StatusModifierSummary::default();
        };

        let mut channel_potency_bps: BTreeMap<StatusStatChannel, i64> = BTreeMap::new();
        let mut effect_stacks: BTreeMap<StatusEffectId, u32> = BTreeMap::new();
        let mut total_stacks = 0_u32;

        for inst in bucket.instances.values() {
            let entry = channel_potency_bps.entry(inst.stat_channel).or_insert(0);
            *entry = entry.saturating_add(inst.total_potency_bps());

            let stack_entry = effect_stacks.entry(inst.effect_id).or_insert(0);
            *stack_entry = stack_entry.saturating_add(inst.stacks);

            total_stacks = total_stacks.saturating_add(inst.stacks);
        }

        StatusModifierSummary {
            channel_potency_bps,
            effect_stacks,
            active_instance_count: bucket.instances.len(),
            total_stacks,
            effective_immunity_mask: bucket.effective_immunity_mask(),
        }
    }

    #[must_use]
    pub fn effective_stat_bps(&self, target: StatusEntityId, channel: StatusStatChannel) -> i64 {
        let Some(bucket) = self.entities.get(&target) else {
            return 0;
        };
        let mut total = 0_i64;
        for inst in bucket.instances.values() {
            if inst.stat_channel == channel {
                total = total.saturating_add(inst.total_potency_bps());
            }
        }
        total
    }

    #[must_use]
    pub fn effective_stacks(&self, target: StatusEntityId, effect_id: StatusEffectId) -> u32 {
        let Some(bucket) = self.entities.get(&target) else {
            return 0;
        };
        let mut total = 0_u32;
        for inst in bucket.instances.values() {
            if inst.effect_id == effect_id {
                total = total.saturating_add(inst.stacks);
            }
        }
        total
    }

    #[must_use]
    pub fn entity_snapshot(&self, target: StatusEntityId) -> StatusEntitySnapshot {
        let modifiers = self.aggregate_entity_modifiers(target);
        let (instances, immunities) = match self.entities.get(&target) {
            Some(bucket) => (
                bucket.instances.values().copied().collect(),
                bucket.immunities.values().copied().collect(),
            ),
            None => (Vec::new(), Vec::new()),
        };

        StatusEntitySnapshot {
            target,
            current_tick: self.current_tick,
            instances,
            immunities,
            modifiers,
        }
    }

    pub fn clear_runtime_state(&mut self) {
        self.current_tick = 0;
        self.next_instance_id = 1;
        self.next_immunity_id = 1;
        self.next_audit_sequence = 1;
        self.entities.clear();
        self.audit_log.clear();
        self.stats = StatusLedgerStats::default();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(DETERMINISTIC_STATUS_EFFECT_STACK_LEDGER_HASH_DOMAIN);

        hasher.write_u64(self.config.max_definitions as u64);
        hasher.write_u64(self.config.max_entities as u64);
        hasher.write_u64(self.config.max_instances_per_entity as u64);
        hasher.write_u64(self.config.max_immunities_per_entity as u64);
        hasher.write_u64(self.config.max_audit_records as u64);

        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.next_instance_id);
        hasher.write_u64(self.next_immunity_id);
        hasher.write_u64(self.next_audit_sequence);

        hasher.write_u64(self.definitions.len() as u64);
        for def in self.definitions.values() {
            hasher.write_u32(def.effect_id.0);
            hasher.write_u32(def.max_stacks);
            hasher.write_u64(def.base_duration_ticks);
            hasher.write_bytes(&[def.stack_policy.discriminant()]);
            if let StatusStackPolicy::ExtendDuration {
                max_total_duration_ticks,
            } = def.stack_policy
            {
                hasher.write_u64(max_total_duration_ticks);
            }
            hasher.write_u64(def.tags_mask);
            hasher.write_u64(def.dispellable_mask);
            hasher.write_u32(u32::from(def.priority));
            hasher.write_u32(u32::from(def.stat_channel.0));
            hasher.write_i64(def.potency_bps_per_stack);
        }

        hasher.write_u64(self.entities.len() as u64);
        for (&entity_id, bucket) in &self.entities {
            hasher.write_u64(entity_id.0);
            hasher.write_u64(bucket.instances.len() as u64);
            for inst in bucket.instances.values() {
                hasher.write_u64(inst.instance_id.0);
                hasher.write_u32(inst.effect_id.0);
                hasher.write_u64(inst.source.0);
                hasher.write_u32(inst.stacks);
                hasher.write_u64(inst.applied_tick);
                hasher.write_u64(inst.expires_at_tick);
                hasher.write_i64(inst.potency_bps_per_stack);
                hasher.write_u64(inst.tags_mask);
                hasher.write_u64(inst.dispellable_mask);
                hasher.write_u32(u32::from(inst.priority));
                hasher.write_u32(u32::from(inst.stat_channel.0));
            }
            hasher.write_u64(bucket.immunities.len() as u64);
            for entry in bucket.immunities.values() {
                hasher.write_u64(entry.immunity_id.0);
                hasher.write_u64(entry.tag_mask);
                hasher.write_u64(entry.granted_tick);
                hash_opt_u64(&mut hasher, entry.expires_at_tick);
            }
        }

        hasher.write_u64(self.audit_log.len() as u64);
        for record in &self.audit_log {
            hasher.write_u64(record.sequence);
            hasher.write_u64(record.tick);
            hash_audit_event(&mut hasher, record.event);
        }

        hasher.write_u64(self.stats.total_applied_created);
        hasher.write_u64(self.stats.total_refreshed);
        hasher.write_u64(self.stats.total_extended);
        hasher.write_u64(self.stats.total_evicted_for_cap);
        hasher.write_u64(self.stats.total_blocked_by_immunity);
        hasher.write_u64(self.stats.total_expired_effects);
        hasher.write_u64(self.stats.total_dispelled_effects);
        hasher.write_u64(self.stats.total_immunities_granted);
        hasher.write_u64(self.stats.total_immunities_expired);

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn ensure_entity_capacity(
        &self,
        target: StatusEntityId,
    ) -> Result<(), StatusEffectLedgerError> {
        if !self.entities.contains_key(&target) && self.entities.len() >= self.config.max_entities {
            return Err(StatusEffectLedgerError::EntityLimitReached {
                max_entities: self.config.max_entities,
            });
        }
        Ok(())
    }

    fn alloc_instance_id(&mut self) -> StatusInstanceId {
        let id = StatusInstanceId(self.next_instance_id);
        self.next_instance_id = self.next_instance_id.saturating_add(1);
        id
    }

    fn push_audit(&mut self, event: StatusAuditEvent) {
        let sequence = self.next_audit_sequence;
        self.next_audit_sequence = self.next_audit_sequence.saturating_add(1);
        if self.config.max_audit_records == 0 {
            return;
        }
        if self.audit_log.len() >= self.config.max_audit_records {
            let overflow = self.audit_log.len() + 1 - self.config.max_audit_records;
            self.audit_log.drain(0..overflow);
        }
        self.audit_log.push(StatusAuditRecord {
            sequence,
            tick: self.current_tick,
            event,
        });
    }

    fn apply_refresh_duration(
        &mut self,
        request: StatusEffectApplyRequest,
        definition: StatusEffectDefinition,
        duration_ticks: u64,
        potency_bps_per_stack: i64,
    ) -> Result<StatusApplyReport, StatusEffectLedgerError> {
        let existing_id = self.entities.get(&request.target).and_then(|bucket| {
            bucket
                .instances
                .values()
                .find(|inst| inst.effect_id == request.effect_id)
                .map(|inst| inst.instance_id)
        });

        let expires_at_tick = self.current_tick.saturating_add(duration_ticks);

        if let Some(instance_id) = existing_id {
            let (previous_stacks, new_stacks) = {
                let bucket = self.entities.entry(request.target).or_default();
                let inst = bucket
                    .instances
                    .get_mut(&instance_id)
                    .expect("existing instance id must be present");
                let prev = inst.stacks;
                let updated = prev
                    .saturating_add(request.stacks)
                    .min(definition.max_stacks);
                inst.stacks = updated;
                inst.source = request.source;
                inst.applied_tick = self.current_tick;
                inst.expires_at_tick = expires_at_tick;
                inst.potency_bps_per_stack = potency_bps_per_stack;
                (prev, updated)
            };

            self.stats.total_refreshed = self.stats.total_refreshed.saturating_add(1);
            self.push_audit(StatusAuditEvent::EffectRefreshed {
                target: request.target,
                source: request.source,
                effect_id: request.effect_id,
                instance_id,
                stacks: new_stacks,
                expires_at_tick,
            });
            return Ok(StatusApplyReport {
                tick: self.current_tick,
                target: request.target,
                effect_id: request.effect_id,
                outcome: StatusApplyOutcome::Refreshed {
                    instance_id,
                    previous_stacks,
                    new_stacks,
                    expires_at_tick,
                },
            });
        }

        let bucket_len = self
            .entities
            .get(&request.target)
            .map_or(0, |b| b.instances.len());
        if bucket_len >= self.config.max_instances_per_entity {
            return Err(StatusEffectLedgerError::InstanceLimitReached {
                target: request.target,
                max_instances_per_entity: self.config.max_instances_per_entity,
            });
        }

        let instance_id = self.alloc_instance_id();
        let clamped_stacks = request.stacks.min(definition.max_stacks);
        let instance = build_instance(
            instance_id,
            request.source,
            definition,
            clamped_stacks,
            self.current_tick,
            expires_at_tick,
            potency_bps_per_stack,
        );

        self.entities
            .entry(request.target)
            .or_default()
            .instances
            .insert(instance_id, instance);
        self.stats.total_applied_created = self.stats.total_applied_created.saturating_add(1);
        self.push_audit(StatusAuditEvent::EffectApplied {
            target: request.target,
            source: request.source,
            effect_id: request.effect_id,
            instance_id,
            stacks: clamped_stacks,
            expires_at_tick,
        });

        Ok(StatusApplyReport {
            tick: self.current_tick,
            target: request.target,
            effect_id: request.effect_id,
            outcome: StatusApplyOutcome::Created {
                instance_id,
                stacks: clamped_stacks,
                expires_at_tick,
            },
        })
    }

    fn apply_extend_duration(
        &mut self,
        request: StatusEffectApplyRequest,
        definition: StatusEffectDefinition,
        duration_ticks: u64,
        max_total_duration_ticks: u64,
        potency_bps_per_stack: i64,
    ) -> Result<StatusApplyReport, StatusEffectLedgerError> {
        let existing_id = self.entities.get(&request.target).and_then(|bucket| {
            bucket
                .instances
                .values()
                .find(|inst| inst.effect_id == request.effect_id)
                .map(|inst| inst.instance_id)
        });

        let max_expires_at = self.current_tick.saturating_add(max_total_duration_ticks);

        if let Some(instance_id) = existing_id {
            let (previous_stacks, new_stacks, expires_at_tick) = {
                let bucket = self.entities.entry(request.target).or_default();
                let inst = bucket
                    .instances
                    .get_mut(&instance_id)
                    .expect("existing instance id must be present");
                let prev = inst.stacks;
                let updated = prev
                    .saturating_add(request.stacks)
                    .min(definition.max_stacks);
                let extended = inst
                    .expires_at_tick
                    .saturating_add(duration_ticks)
                    .min(max_expires_at);
                inst.stacks = updated;
                inst.source = request.source;
                inst.expires_at_tick = extended;
                inst.potency_bps_per_stack = potency_bps_per_stack;
                (prev, updated, extended)
            };

            self.stats.total_extended = self.stats.total_extended.saturating_add(1);
            self.push_audit(StatusAuditEvent::EffectExtended {
                target: request.target,
                source: request.source,
                effect_id: request.effect_id,
                instance_id,
                stacks: new_stacks,
                expires_at_tick,
            });
            return Ok(StatusApplyReport {
                tick: self.current_tick,
                target: request.target,
                effect_id: request.effect_id,
                outcome: StatusApplyOutcome::Extended {
                    instance_id,
                    previous_stacks,
                    new_stacks,
                    expires_at_tick,
                },
            });
        }

        let bucket_len = self
            .entities
            .get(&request.target)
            .map_or(0, |b| b.instances.len());
        if bucket_len >= self.config.max_instances_per_entity {
            return Err(StatusEffectLedgerError::InstanceLimitReached {
                target: request.target,
                max_instances_per_entity: self.config.max_instances_per_entity,
            });
        }

        let instance_id = self.alloc_instance_id();
        let clamped_stacks = request.stacks.min(definition.max_stacks);
        let expires_at_tick = self
            .current_tick
            .saturating_add(duration_ticks)
            .min(max_expires_at);
        let instance = build_instance(
            instance_id,
            request.source,
            definition,
            clamped_stacks,
            self.current_tick,
            expires_at_tick,
            potency_bps_per_stack,
        );

        self.entities
            .entry(request.target)
            .or_default()
            .instances
            .insert(instance_id, instance);
        self.stats.total_applied_created = self.stats.total_applied_created.saturating_add(1);
        self.push_audit(StatusAuditEvent::EffectApplied {
            target: request.target,
            source: request.source,
            effect_id: request.effect_id,
            instance_id,
            stacks: clamped_stacks,
            expires_at_tick,
        });

        Ok(StatusApplyReport {
            tick: self.current_tick,
            target: request.target,
            effect_id: request.effect_id,
            outcome: StatusApplyOutcome::Created {
                instance_id,
                stacks: clamped_stacks,
                expires_at_tick,
            },
        })
    }

    fn apply_independent_instance(
        &mut self,
        request: StatusEffectApplyRequest,
        definition: StatusEffectDefinition,
        duration_ticks: u64,
        potency_bps_per_stack: i64,
    ) -> Result<StatusApplyReport, StatusEffectLedgerError> {
        let same_effect_instances: Vec<(u64, StatusInstanceId)> = self
            .entities
            .get(&request.target)
            .map(|bucket| {
                bucket
                    .instances
                    .values()
                    .filter(|inst| inst.effect_id == request.effect_id)
                    .map(|inst| (inst.expires_at_tick, inst.instance_id))
                    .collect()
            })
            .unwrap_or_default();

        let cap = usize::try_from(definition.max_stacks).unwrap_or(usize::MAX);
        let evicted_id = if same_effect_instances.len() >= cap {
            same_effect_instances
                .iter()
                .copied()
                .min()
                .map(|(_, id)| id)
        } else {
            None
        };

        if evicted_id.is_none() {
            let bucket_len = self
                .entities
                .get(&request.target)
                .map_or(0, |b| b.instances.len());
            if bucket_len >= self.config.max_instances_per_entity {
                return Err(StatusEffectLedgerError::InstanceLimitReached {
                    target: request.target,
                    max_instances_per_entity: self.config.max_instances_per_entity,
                });
            }
        }

        let instance_id = self.alloc_instance_id();
        let clamped_stacks = request.stacks.min(definition.max_stacks);
        let expires_at_tick = self.current_tick.saturating_add(duration_ticks);
        let instance = build_instance(
            instance_id,
            request.source,
            definition,
            clamped_stacks,
            self.current_tick,
            expires_at_tick,
            potency_bps_per_stack,
        );

        let bucket = self.entities.entry(request.target).or_default();
        if let Some(evict) = evicted_id {
            bucket.instances.remove(&evict);
        }
        bucket.instances.insert(instance_id, instance);

        self.stats.total_applied_created = self.stats.total_applied_created.saturating_add(1);
        if let Some(evicted_instance_id) = evicted_id {
            self.stats.total_evicted_for_cap = self.stats.total_evicted_for_cap.saturating_add(1);
            self.push_audit(StatusAuditEvent::EvictedForStackCap {
                target: request.target,
                effect_id: request.effect_id,
                evicted_instance_id,
                replaced_by_instance_id: instance_id,
            });
            self.push_audit(StatusAuditEvent::EffectApplied {
                target: request.target,
                source: request.source,
                effect_id: request.effect_id,
                instance_id,
                stacks: clamped_stacks,
                expires_at_tick,
            });
            Ok(StatusApplyReport {
                tick: self.current_tick,
                target: request.target,
                effect_id: request.effect_id,
                outcome: StatusApplyOutcome::CreatedWithEviction {
                    instance_id,
                    evicted_instance_id,
                    stacks: clamped_stacks,
                    expires_at_tick,
                },
            })
        } else {
            self.push_audit(StatusAuditEvent::EffectApplied {
                target: request.target,
                source: request.source,
                effect_id: request.effect_id,
                instance_id,
                stacks: clamped_stacks,
                expires_at_tick,
            });
            Ok(StatusApplyReport {
                tick: self.current_tick,
                target: request.target,
                effect_id: request.effect_id,
                outcome: StatusApplyOutcome::Created {
                    instance_id,
                    stacks: clamped_stacks,
                    expires_at_tick,
                },
            })
        }
    }
}

impl PieParticipant for DeterministicStatusEffectStackLedger {
    fn participant_name(&self) -> &'static str {
        "deterministic_status_effect_stack_ledger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(StatusEffectLedgerPieSnapshot {
            current_tick: self.current_tick,
            next_instance_id: self.next_instance_id,
            next_immunity_id: self.next_immunity_id,
            next_audit_sequence: self.next_audit_sequence,
            definitions: self.definitions.clone(),
            entities: self.entities.clone(),
            audit_log: self.audit_log.clone(),
            stats: self.stats,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.current_tick = saved.current_tick;
            self.next_instance_id = saved.next_instance_id;
            self.next_immunity_id = saved.next_immunity_id;
            self.next_audit_sequence = saved.next_audit_sequence;
            self.definitions = saved.definitions;
            self.entities = saved.entities;
            self.audit_log = saved.audit_log;
            self.stats = saved.stats;
        } else {
            self.clear_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

const fn build_instance(
    instance_id: StatusInstanceId,
    source: StatusEntityId,
    definition: StatusEffectDefinition,
    stacks: u32,
    applied_tick: u64,
    expires_at_tick: u64,
    potency_bps_per_stack: i64,
) -> StatusActiveInstance {
    StatusActiveInstance {
        instance_id,
        effect_id: definition.effect_id,
        source,
        stacks,
        applied_tick,
        expires_at_tick,
        potency_bps_per_stack,
        tags_mask: definition.tags_mask,
        dispellable_mask: definition.dispellable_mask,
        priority: definition.priority,
        stat_channel: definition.stat_channel,
    }
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u64(v);
        }
        None => hasher.write_bool(false),
    }
}

fn hash_audit_event(hasher: &mut Blake3Hasher, event: StatusAuditEvent) {
    match event {
        StatusAuditEvent::EffectApplied {
            target,
            source,
            effect_id,
            instance_id,
            stacks,
            expires_at_tick,
        } => {
            hasher.write_bytes(&[0]);
            hasher.write_u64(target.0);
            hasher.write_u64(source.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u64(instance_id.0);
            hasher.write_u32(stacks);
            hasher.write_u64(expires_at_tick);
        }
        StatusAuditEvent::EffectRefreshed {
            target,
            source,
            effect_id,
            instance_id,
            stacks,
            expires_at_tick,
        } => {
            hasher.write_bytes(&[1]);
            hasher.write_u64(target.0);
            hasher.write_u64(source.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u64(instance_id.0);
            hasher.write_u32(stacks);
            hasher.write_u64(expires_at_tick);
        }
        StatusAuditEvent::EffectExtended {
            target,
            source,
            effect_id,
            instance_id,
            stacks,
            expires_at_tick,
        } => {
            hasher.write_bytes(&[2]);
            hasher.write_u64(target.0);
            hasher.write_u64(source.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u64(instance_id.0);
            hasher.write_u32(stacks);
            hasher.write_u64(expires_at_tick);
        }
        StatusAuditEvent::EvictedForStackCap {
            target,
            effect_id,
            evicted_instance_id,
            replaced_by_instance_id,
        } => {
            hasher.write_bytes(&[3]);
            hasher.write_u64(target.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u64(evicted_instance_id.0);
            hasher.write_u64(replaced_by_instance_id.0);
        }
        StatusAuditEvent::BlockedByImmunity {
            target,
            source,
            effect_id,
            blocked_mask,
        } => {
            hasher.write_bytes(&[4]);
            hasher.write_u64(target.0);
            hasher.write_u64(source.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u64(blocked_mask);
        }
        StatusAuditEvent::EffectExpired {
            target,
            effect_id,
            instance_id,
            stacks,
        } => {
            hasher.write_bytes(&[5]);
            hasher.write_u64(target.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u64(instance_id.0);
            hasher.write_u32(stacks);
        }
        StatusAuditEvent::EffectDispelled {
            target,
            source,
            effect_id,
            instance_id,
            stacks,
            dispel_mask,
        } => {
            hasher.write_bytes(&[6]);
            hasher.write_u64(target.0);
            hasher.write_u64(source.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u64(instance_id.0);
            hasher.write_u32(stacks);
            hasher.write_u64(dispel_mask);
        }
        StatusAuditEvent::ImmunityGranted {
            target,
            immunity_id,
            tag_mask,
            expires_at_tick,
        } => {
            hasher.write_bytes(&[7]);
            hasher.write_u64(target.0);
            hasher.write_u64(immunity_id.0);
            hasher.write_u64(tag_mask);
            hash_opt_u64(hasher, expires_at_tick);
        }
        StatusAuditEvent::ImmunityRevoked {
            target,
            immunity_id,
        } => {
            hasher.write_bytes(&[8]);
            hasher.write_u64(target.0);
            hasher.write_u64(immunity_id.0);
        }
        StatusAuditEvent::ImmunityExpired {
            target,
            immunity_id,
        } => {
            hasher.write_bytes(&[9]);
            hasher.write_u64(target.0);
            hasher.write_u64(immunity_id.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG_POISON: u64 = 1 << 0;
    const TAG_BURN: u64 = 1 << 1;
    const TAG_BUFF: u64 = 1 << 2;
    const DISPEL_MAGIC: u64 = 1 << 0;
    const DISPEL_CURSE: u64 = 1 << 1;

    fn poison_def() -> StatusEffectDefinition {
        StatusEffectDefinition {
            effect_id: StatusEffectId(1),
            max_stacks: 5,
            base_duration_ticks: 10,
            stack_policy: StatusStackPolicy::RefreshDuration,
            tags_mask: TAG_POISON,
            dispellable_mask: DISPEL_MAGIC,
            priority: 10,
            stat_channel: StatusStatChannel(1),
            potency_bps_per_stack: -250,
        }
    }

    fn haste_extend_def() -> StatusEffectDefinition {
        StatusEffectDefinition {
            effect_id: StatusEffectId(2),
            max_stacks: 3,
            base_duration_ticks: 6,
            stack_policy: StatusStackPolicy::ExtendDuration {
                max_total_duration_ticks: 15,
            },
            tags_mask: TAG_BUFF,
            dispellable_mask: DISPEL_MAGIC,
            priority: 25,
            stat_channel: StatusStatChannel(2),
            potency_bps_per_stack: 500,
        }
    }

    fn burn_independent_def() -> StatusEffectDefinition {
        StatusEffectDefinition {
            effect_id: StatusEffectId(3),
            max_stacks: 2,
            base_duration_ticks: 8,
            stack_policy: StatusStackPolicy::IndependentInstances,
            tags_mask: TAG_BURN,
            dispellable_mask: DISPEL_MAGIC | DISPEL_CURSE,
            priority: 40,
            stat_channel: StatusStatChannel(1),
            potency_bps_per_stack: -400,
        }
    }

    #[test]
    fn refresh_duration_caps_stacks_and_resets_expiry() {
        let mut ledger = DeterministicStatusEffectStackLedger::default();
        ledger.register_definition(poison_def()).expect("register");

        let target = StatusEntityId(10);
        let caster = StatusEntityId(1);

        let first = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(1),
                stacks: 3,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("first apply");
        let StatusApplyOutcome::Created {
            instance_id,
            stacks,
            expires_at_tick,
        } = first.outcome
        else {
            panic!("expected Created");
        };
        assert_eq!(stacks, 3);
        assert_eq!(expires_at_tick, 10);

        ledger.advance_ticks(6);
        let second = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(1),
                stacks: 4,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("refresh apply");
        assert_eq!(
            second.outcome,
            StatusApplyOutcome::Refreshed {
                instance_id,
                previous_stacks: 3,
                new_stacks: 5,
                expires_at_tick: 16,
            }
        );
        assert_eq!(ledger.effective_stacks(target, StatusEffectId(1)), 5);
        assert_eq!(
            ledger.effective_stat_bps(target, StatusStatChannel(1)),
            -1250
        );
    }

    #[test]
    fn extend_duration_respects_max_total_duration_cap() {
        let mut ledger = DeterministicStatusEffectStackLedger::default();
        ledger
            .register_definition(haste_extend_def())
            .expect("register");

        let target = StatusEntityId(20);
        let caster = StatusEntityId(2);

        ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(2),
                stacks: 1,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("create");
        ledger.advance_ticks(2);

        let ext1 = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(2),
                stacks: 1,
                duration_override_ticks: Some(8),
                potency_bps_override: None,
            })
            .expect("extend 1");
        assert!(matches!(
            ext1.outcome,
            StatusApplyOutcome::Extended {
                previous_stacks: 1,
                new_stacks: 2,
                expires_at_tick: 14,
                ..
            }
        ));

        let ext2 = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(2),
                stacks: 5,
                duration_override_ticks: Some(20),
                potency_bps_override: None,
            })
            .expect("extend 2");
        assert!(matches!(
            ext2.outcome,
            StatusApplyOutcome::Extended {
                previous_stacks: 2,
                new_stacks: 3,
                expires_at_tick: 17,
                ..
            }
        ));
    }

    #[test]
    fn independent_instances_evict_earliest_expiring_on_cap() {
        let mut ledger = DeterministicStatusEffectStackLedger::default();
        ledger
            .register_definition(burn_independent_def())
            .expect("register");

        let target = StatusEntityId(30);
        let caster = StatusEntityId(3);

        let a = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(3),
                stacks: 1,
                duration_override_ticks: Some(12),
                potency_bps_override: None,
            })
            .expect("a");
        let StatusApplyOutcome::Created {
            instance_id: id_a, ..
        } = a.outcome
        else {
            panic!("expected Created");
        };

        let b = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(3),
                stacks: 1,
                duration_override_ticks: Some(5),
                potency_bps_override: None,
            })
            .expect("b");
        let StatusApplyOutcome::Created {
            instance_id: id_b, ..
        } = b.outcome
        else {
            panic!("expected Created");
        };

        // Cap is 2; id_b expires earliest (tick 5 < tick 12), so id_b must be evicted.
        let c = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(3),
                stacks: 1,
                duration_override_ticks: Some(9),
                potency_bps_override: None,
            })
            .expect("c");
        assert!(matches!(
            c.outcome,
            StatusApplyOutcome::CreatedWithEviction {
                evicted_instance_id,
                ..
            } if evicted_instance_id == id_b
        ));

        let snap = ledger.entity_snapshot(target);
        assert_eq!(snap.instances.len(), 2);
        assert!(snap.instances.iter().any(|i| i.instance_id == id_a));
        assert!(snap.instances.iter().all(|i| i.instance_id != id_b));
    }

    #[test]
    fn immunity_blocks_matching_tags_and_expires_deterministically() {
        let mut ledger = DeterministicStatusEffectStackLedger::default();
        ledger.register_definition(poison_def()).expect("register");

        let target = StatusEntityId(40);
        let caster = StatusEntityId(4);

        let imm_id = ledger
            .grant_immunity(target, TAG_POISON, Some(5))
            .expect("grant immunity");
        assert_eq!(ledger.effective_immunity_mask(target), TAG_POISON);

        let blocked = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(1),
                stacks: 2,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("blocked apply");
        assert_eq!(
            blocked.outcome,
            StatusApplyOutcome::BlockedByImmunity {
                blocked_mask: TAG_POISON
            }
        );
        assert_eq!(ledger.stats().total_blocked_by_immunity, 1);

        let tick_report = ledger.advance_ticks(5);
        assert_eq!(tick_report.expired_immunities, 1);
        assert_eq!(ledger.effective_immunity_mask(target), 0);
        assert!(!ledger.revoke_immunity(target, imm_id));

        let allowed = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(1),
                stacks: 2,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("allowed apply");
        assert!(matches!(
            allowed.outcome,
            StatusApplyOutcome::Created { .. }
        ));
    }

    #[test]
    fn dispel_respects_priority_order_tags_and_max_count() {
        let mut ledger = DeterministicStatusEffectStackLedger::default();
        ledger.register_definition(poison_def()).expect("poison");
        ledger
            .register_definition(haste_extend_def())
            .expect("haste");
        ledger
            .register_definition(burn_independent_def())
            .expect("burn");

        let target = StatusEntityId(50);
        let caster = StatusEntityId(5);

        let p = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(1),
                stacks: 2,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("poison");
        let h = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(2),
                stacks: 1,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("haste");
        let b = ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: caster,
                effect_id: StatusEffectId(3),
                stacks: 1,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("burn");

        let id_p = match p.outcome {
            StatusApplyOutcome::Created { instance_id, .. } => instance_id,
            _ => panic!("expected created"),
        };
        let id_h = match h.outcome {
            StatusApplyOutcome::Created { instance_id, .. } => instance_id,
            _ => panic!("expected created"),
        };
        let id_b = match b.outcome {
            StatusApplyOutcome::Created { instance_id, .. } => instance_id,
            _ => panic!("expected created"),
        };

        // Priorities: burn(40) > haste(25) > poison(10). Dispel top 2 with DISPEL_MAGIC.
        let report = ledger.dispel_effects(StatusDispelRequest {
            target,
            source: caster,
            dispel_mask: DISPEL_MAGIC,
            required_tags_mask: 0,
            max_dispels: 2,
            order: StatusDispelOrder::HighestPriorityFirst,
        });
        assert_eq!(report.removed_instances, vec![id_b, id_h]);
        assert_eq!(report.removed_stacks, 2);
        assert_eq!(report.remaining_instances, 1);

        let snap = ledger.entity_snapshot(target);
        assert_eq!(snap.instances.len(), 1);
        assert_eq!(snap.instances[0].instance_id, id_p);
    }

    #[test]
    fn validation_errors_and_capacity_limits_are_enforced() {
        let mut ledger = DeterministicStatusEffectStackLedger::new(StatusEffectLedgerConfig {
            max_definitions: 1,
            max_entities: 1,
            max_instances_per_entity: 1,
            max_immunities_per_entity: 1,
            max_audit_records: 4,
        });

        let mut bad_def = poison_def();
        bad_def.max_stacks = 0;
        assert_eq!(
            ledger.register_definition(bad_def),
            Err(StatusEffectLedgerError::InvalidMaxStacks)
        );

        ledger
            .register_definition(poison_def())
            .expect("register 1");
        assert_eq!(
            ledger.register_definition(haste_extend_def()),
            Err(StatusEffectLedgerError::DefinitionLimitReached { max_definitions: 1 })
        );

        assert_eq!(
            ledger.grant_immunity(StatusEntityId(1), 0, None),
            Err(StatusEffectLedgerError::EmptyImmunityMask)
        );
        ledger
            .grant_immunity(StatusEntityId(1), TAG_BURN, None)
            .expect("imm 1");
        assert_eq!(
            ledger.grant_immunity(StatusEntityId(1), TAG_BUFF, None),
            Err(StatusEffectLedgerError::ImmunityLimitReached {
                target: StatusEntityId(1),
                max_immunities_per_entity: 1
            })
        );
        assert_eq!(
            ledger.grant_immunity(StatusEntityId(2), TAG_BURN, None),
            Err(StatusEffectLedgerError::EntityLimitReached { max_entities: 1 })
        );
    }

    #[test]
    fn pie_participant_snapshot_reset_restore_roundtrip_matches_hash() {
        let mut ledger = DeterministicStatusEffectStackLedger::default();
        ledger.register_definition(poison_def()).expect("poison");
        ledger
            .register_definition(haste_extend_def())
            .expect("haste");

        let target = StatusEntityId(77);
        ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: StatusEntityId(1),
                effect_id: StatusEffectId(1),
                stacks: 2,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("apply");
        ledger.advance_ticks(3);

        let before_hash = ledger.state_hash();
        let before_hex = ledger.state_hash_hex();
        assert_eq!(before_hex.len(), 64);

        ledger.capture_pie_snapshot();
        assert_eq!(ledger.state_hash(), before_hash);

        ledger
            .apply_effect(StatusEffectApplyRequest {
                target,
                source: StatusEntityId(2),
                effect_id: StatusEffectId(2),
                stacks: 2,
                duration_override_ticks: None,
                potency_bps_override: None,
            })
            .expect("mutate");
        ledger.advance_ticks(20);
        assert_ne!(ledger.state_hash(), before_hash);

        ledger.reset_pie_state();
        assert_eq!(ledger.tracked_entity_count(), 0);
        assert_ne!(ledger.state_hash(), before_hash);

        ledger.restore_pie_snapshot();
        assert_eq!(
            ledger.participant_name(),
            "deterministic_status_effect_stack_ledger"
        );
        assert_eq!(ledger.state_hash(), before_hash);
        assert_eq!(ledger.current_tick(), 3);
        assert_eq!(ledger.effective_stacks(target, StatusEffectId(1)), 2);
    }
}

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const STATUS_EFFECT_STACK_LEDGER_HASH_DOMAIN: &[u8] =
    b"unbound.core.status_effect_stack_ledger.v1";
pub const DEFAULT_MAX_ENTITIES: usize = 4096;
pub const DEFAULT_MAX_INSTANCES_PER_ENTITY: usize = 64;
pub const DEFAULT_MAX_REGISTERED_SPECS: usize = 1024;
pub const DEFAULT_MAX_IMMUNITIES_PER_ENTITY: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EffectId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EffectTagId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExclusiveGroupId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceEntityId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TargetEntityId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LedgerConfig {
    pub max_entities: usize,
    pub max_instances_per_entity: usize,
    pub max_registered_specs: usize,
    pub max_immunities_per_entity: usize,
}

impl Default for LedgerConfig {
    fn default() -> Self {
        Self {
            max_entities: DEFAULT_MAX_ENTITIES,
            max_instances_per_entity: DEFAULT_MAX_INSTANCES_PER_ENTITY,
            max_registered_specs: DEFAULT_MAX_REGISTERED_SPECS,
            max_immunities_per_entity: DEFAULT_MAX_IMMUNITIES_PER_ENTITY,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StackRefreshPolicy {
    RefreshDuration,
    ExtendDuration { max_duration_ms: u32 },
    IndependentInstances,
    IgnoreWhenFull,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectSpec {
    pub effect_id: EffectId,
    pub max_stacks: u16,
    pub base_duration_ms: u32,
    pub refresh_policy: StackRefreshPolicy,
    pub exclusive_group: Option<ExclusiveGroupId>,
    pub priority: u16,
    pub tags: BTreeSet<EffectTagId>,
    pub dispellable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApplyOutcome {
    Applied { new_stacks: u16 },
    Refreshed { stacks: u16 },
    BlockedByImmunity { tag: EffectTagId },
    BlockedByExclusiveGroup { existing_effect: EffectId },
    IgnoredAtCap,
    UnknownEffect,
    CapacityExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusEvent {
    Applied {
        target: TargetEntityId,
        source: SourceEntityId,
        effect_id: EffectId,
        stacks: u16,
        duration_ms: u32,
        instance_seq: u64,
    },
    StackChanged {
        target: TargetEntityId,
        source: SourceEntityId,
        effect_id: EffectId,
        old_stacks: u16,
        new_stacks: u16,
        duration_ms: u32,
        instance_seq: u64,
    },
    ReplacedExclusive {
        target: TargetEntityId,
        replaced_effect: EffectId,
        replacing_effect: EffectId,
        group_id: ExclusiveGroupId,
        instance_seq: u64,
    },
    Dispelled {
        target: TargetEntityId,
        effect_id: EffectId,
        tag: EffectTagId,
        removed_stacks: u16,
        instance_seq: u64,
    },
    Expired {
        target: TargetEntityId,
        effect_id: EffectId,
        expired_stacks: u16,
        instance_seq: u64,
    },
    ImmunityBlocked {
        target: TargetEntityId,
        source: SourceEntityId,
        effect_id: EffectId,
        tag: EffectTagId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ActiveEffectInstance {
    pub instance_seq: u64,
    pub effect_id: EffectId,
    pub source: SourceEntityId,
    pub stacks: u16,
    pub remaining_ms: u32,
    pub priority: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct EntityLedgerState {
    instances: Vec<ActiveEffectInstance>,
    immunities: BTreeMap<EffectTagId, u32>,
}

impl EntityLedgerState {
    fn is_empty(&self) -> bool {
        self.instances.is_empty() && self.immunities.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LedgerPieSnapshot {
    specs: BTreeMap<EffectId, EffectSpec>,
    entities: BTreeMap<TargetEntityId, EntityLedgerState>,
    pending_events: Vec<StatusEvent>,
    next_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusEffectStackLedger {
    config: LedgerConfig,
    specs: BTreeMap<EffectId, EffectSpec>,
    entities: BTreeMap<TargetEntityId, EntityLedgerState>,
    pending_events: Vec<StatusEvent>,
    next_seq: u64,
    pie_snapshot: Option<LedgerPieSnapshot>,
}

impl Default for StatusEffectStackLedger {
    fn default() -> Self {
        Self::new(LedgerConfig::default())
    }
}

fn instance_arbitration_key(inst: &ActiveEffectInstance) -> (Reverse<u16>, EffectId, u64) {
    (Reverse(inst.priority), inst.effect_id, inst.instance_seq)
}

fn hash_status_event(hasher: &mut Blake3Hasher, event: &StatusEvent) {
    match *event {
        StatusEvent::Applied {
            target,
            source,
            effect_id,
            stacks,
            duration_ms,
            instance_seq,
        } => {
            hasher.write_u32(1);
            hasher.write_u64(target.0);
            hasher.write_u64(source.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u32(u32::from(stacks));
            hasher.write_u32(duration_ms);
            hasher.write_u64(instance_seq);
        }
        StatusEvent::StackChanged {
            target,
            source,
            effect_id,
            old_stacks,
            new_stacks,
            duration_ms,
            instance_seq,
        } => {
            hasher.write_u32(2);
            hasher.write_u64(target.0);
            hasher.write_u64(source.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u32(u32::from(old_stacks));
            hasher.write_u32(u32::from(new_stacks));
            hasher.write_u32(duration_ms);
            hasher.write_u64(instance_seq);
        }
        StatusEvent::ReplacedExclusive {
            target,
            replaced_effect,
            replacing_effect,
            group_id,
            instance_seq,
        } => {
            hasher.write_u32(3);
            hasher.write_u64(target.0);
            hasher.write_u32(replaced_effect.0);
            hasher.write_u32(replacing_effect.0);
            hasher.write_u32(u32::from(group_id.0));
            hasher.write_u64(instance_seq);
        }
        StatusEvent::Dispelled {
            target,
            effect_id,
            tag,
            removed_stacks,
            instance_seq,
        } => {
            hasher.write_u32(4);
            hasher.write_u64(target.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u32(tag.0);
            hasher.write_u32(u32::from(removed_stacks));
            hasher.write_u64(instance_seq);
        }
        StatusEvent::Expired {
            target,
            effect_id,
            expired_stacks,
            instance_seq,
        } => {
            hasher.write_u32(5);
            hasher.write_u64(target.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u32(u32::from(expired_stacks));
            hasher.write_u64(instance_seq);
        }
        StatusEvent::ImmunityBlocked {
            target,
            source,
            effect_id,
            tag,
        } => {
            hasher.write_u32(6);
            hasher.write_u64(target.0);
            hasher.write_u64(source.0);
            hasher.write_u32(effect_id.0);
            hasher.write_u32(tag.0);
        }
    }
}

impl StatusEffectStackLedger {
    #[must_use]
    pub fn new(config: LedgerConfig) -> Self {
        Self {
            config,
            specs: BTreeMap::new(),
            entities: BTreeMap::new(),
            pending_events: Vec::new(),
            next_seq: 0,
            pie_snapshot: None,
        }
    }

    fn allocate_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    pub fn register_spec(&mut self, spec: EffectSpec) -> bool {
        if !self.specs.contains_key(&spec.effect_id)
            && self.specs.len() >= self.config.max_registered_specs
        {
            return false;
        }
        self.specs.insert(spec.effect_id, spec);
        true
    }

    pub fn grant_immunity(&mut self, target: TargetEntityId, tag: EffectTagId, duration_ms: u32) {
        if duration_ms == 0 || self.config.max_immunities_per_entity == 0 {
            return;
        }
        if !self.entities.contains_key(&target) && self.entities.len() >= self.config.max_entities {
            return;
        }
        let entity = self.entities.entry(target).or_default();
        if !entity.immunities.contains_key(&tag)
            && entity.immunities.len() >= self.config.max_immunities_per_entity
        {
            if entity.is_empty() {
                self.entities.remove(&target);
            }
            return;
        }
        let entry = entity.immunities.entry(tag).or_insert(0);
        *entry = (*entry).max(duration_ms);
    }

    pub fn apply(
        &mut self,
        target: TargetEntityId,
        source: SourceEntityId,
        effect_id: EffectId,
        stacks: u16,
        duration_override_ms: Option<u32>,
    ) -> ApplyOutcome {
        let Some(spec) = self.specs.get(&effect_id).cloned() else {
            return ApplyOutcome::UnknownEffect;
        };

        if stacks == 0 || spec.max_stacks == 0 {
            return ApplyOutcome::IgnoredAtCap;
        }

        if let Some(entity) = self.entities.get(&target) {
            for &tag in &spec.tags {
                if entity.immunities.get(&tag).copied().unwrap_or(0) > 0 {
                    self.pending_events.push(StatusEvent::ImmunityBlocked {
                        target,
                        source,
                        effect_id,
                        tag,
                    });
                    return ApplyOutcome::BlockedByImmunity { tag };
                }
            }
        }

        let mut exclusive_conflicts: Vec<ActiveEffectInstance> = Vec::new();
        if let Some(group_id) = spec.exclusive_group
            && let Some(entity) = self.entities.get(&target)
        {
            for inst in &entity.instances {
                if inst.effect_id == effect_id {
                    continue;
                }
                if let Some(existing_spec) = self.specs.get(&inst.effect_id)
                    && existing_spec.exclusive_group == Some(group_id)
                {
                    exclusive_conflicts.push(*inst);
                }
            }
            exclusive_conflicts.sort_by_key(instance_arbitration_key);
            if let Some(highest) = exclusive_conflicts.first()
                && spec.priority <= highest.priority
            {
                return ApplyOutcome::BlockedByExclusiveGroup {
                    existing_effect: highest.effect_id,
                };
            }
        }

        let raw_duration_ms = duration_override_ms.unwrap_or(spec.base_duration_ms);
        let entity_exists = self.entities.contains_key(&target);
        let existing_instance_count = self
            .entities
            .get(&target)
            .map_or(0, |entity| entity.instances.len());
        let current_total_stacks: u16 = self.entities.get(&target).map_or(0, |entity| {
            entity
                .instances
                .iter()
                .filter(|inst| inst.effect_id == effect_id)
                .fold(0_u16, |acc, inst| acc.saturating_add(inst.stacks))
        });

        let needs_new_instance = match spec.refresh_policy {
            StackRefreshPolicy::IndependentInstances => true,
            StackRefreshPolicy::RefreshDuration
            | StackRefreshPolicy::ExtendDuration { .. }
            | StackRefreshPolicy::IgnoreWhenFull => current_total_stacks == 0,
        };

        if matches!(
            spec.refresh_policy,
            StackRefreshPolicy::IndependentInstances | StackRefreshPolicy::IgnoreWhenFull
        ) && current_total_stacks >= spec.max_stacks
        {
            return ApplyOutcome::IgnoredAtCap;
        }

        if needs_new_instance {
            if !entity_exists && self.entities.len() >= self.config.max_entities {
                return ApplyOutcome::CapacityExceeded;
            }
            let remaining_after_replace =
                existing_instance_count.saturating_sub(exclusive_conflicts.len());
            if self.config.max_instances_per_entity == 0
                || remaining_after_replace >= self.config.max_instances_per_entity
            {
                return ApplyOutcome::CapacityExceeded;
            }
        }

        if let Some(group_id) = spec.exclusive_group
            && !exclusive_conflicts.is_empty()
        {
            let remove_seqs: BTreeSet<u64> = exclusive_conflicts
                .iter()
                .map(|inst| inst.instance_seq)
                .collect();
            if let Some(entity) = self.entities.get_mut(&target) {
                entity
                    .instances
                    .retain(|inst| !remove_seqs.contains(&inst.instance_seq));
            }
            for replaced in &exclusive_conflicts {
                self.pending_events.push(StatusEvent::ReplacedExclusive {
                    target,
                    replaced_effect: replaced.effect_id,
                    replacing_effect: effect_id,
                    group_id,
                    instance_seq: replaced.instance_seq,
                });
            }
        }

        match spec.refresh_policy {
            StackRefreshPolicy::IndependentInstances => {
                let room = spec.max_stacks.saturating_sub(current_total_stacks);
                let added = stacks.min(room);
                let seq = self.allocate_seq();
                let entity = self.entities.entry(target).or_default();
                entity.instances.push(ActiveEffectInstance {
                    instance_seq: seq,
                    effect_id,
                    source,
                    stacks: added,
                    remaining_ms: raw_duration_ms,
                    priority: spec.priority,
                });
                let new_total = current_total_stacks.saturating_add(added);
                self.pending_events.push(StatusEvent::Applied {
                    target,
                    source,
                    effect_id,
                    stacks: added,
                    duration_ms: raw_duration_ms,
                    instance_seq: seq,
                });
                if current_total_stacks > 0 {
                    self.pending_events.push(StatusEvent::StackChanged {
                        target,
                        source,
                        effect_id,
                        old_stacks: current_total_stacks,
                        new_stacks: new_total,
                        duration_ms: raw_duration_ms,
                        instance_seq: seq,
                    });
                }
                ApplyOutcome::Applied {
                    new_stacks: new_total,
                }
            }
            StackRefreshPolicy::RefreshDuration
            | StackRefreshPolicy::ExtendDuration { .. }
            | StackRefreshPolicy::IgnoreWhenFull => {
                if !needs_new_instance {
                    let Some(entity) = self.entities.get_mut(&target) else {
                        return ApplyOutcome::CapacityExceeded;
                    };
                    let Some(existing) = entity
                        .instances
                        .iter_mut()
                        .find(|inst| inst.effect_id == effect_id)
                    else {
                        return ApplyOutcome::CapacityExceeded;
                    };
                    let old_stacks = existing.stacks;
                    let new_stacks = old_stacks.saturating_add(stacks).min(spec.max_stacks);
                    let new_duration = match spec.refresh_policy {
                        StackRefreshPolicy::ExtendDuration { max_duration_ms } => existing
                            .remaining_ms
                            .saturating_add(raw_duration_ms)
                            .min(max_duration_ms),
                        StackRefreshPolicy::RefreshDuration
                        | StackRefreshPolicy::IgnoreWhenFull => raw_duration_ms,
                        StackRefreshPolicy::IndependentInstances => raw_duration_ms,
                    };
                    existing.stacks = new_stacks;
                    existing.source = source;
                    existing.remaining_ms = new_duration;
                    let seq = existing.instance_seq;
                    if new_stacks != old_stacks {
                        self.pending_events.push(StatusEvent::StackChanged {
                            target,
                            source,
                            effect_id,
                            old_stacks,
                            new_stacks,
                            duration_ms: new_duration,
                            instance_seq: seq,
                        });
                        ApplyOutcome::Applied { new_stacks }
                    } else {
                        ApplyOutcome::Refreshed { stacks: new_stacks }
                    }
                } else {
                    let applied_stacks = stacks.min(spec.max_stacks);
                    let initial_duration = match spec.refresh_policy {
                        StackRefreshPolicy::ExtendDuration { max_duration_ms } => {
                            raw_duration_ms.min(max_duration_ms)
                        }
                        StackRefreshPolicy::RefreshDuration
                        | StackRefreshPolicy::IgnoreWhenFull
                        | StackRefreshPolicy::IndependentInstances => raw_duration_ms,
                    };
                    let seq = self.allocate_seq();
                    let entity = self.entities.entry(target).or_default();
                    entity.instances.push(ActiveEffectInstance {
                        instance_seq: seq,
                        effect_id,
                        source,
                        stacks: applied_stacks,
                        remaining_ms: initial_duration,
                        priority: spec.priority,
                    });
                    self.pending_events.push(StatusEvent::Applied {
                        target,
                        source,
                        effect_id,
                        stacks: applied_stacks,
                        duration_ms: initial_duration,
                        instance_seq: seq,
                    });
                    ApplyOutcome::Applied {
                        new_stacks: applied_stacks,
                    }
                }
            }
        }
    }

    pub fn dispel_by_tag(
        &mut self,
        target: TargetEntityId,
        tag: EffectTagId,
        max_removals: u16,
    ) -> Vec<EffectId> {
        if max_removals == 0 {
            return Vec::new();
        }
        let Some(entity) = self.entities.get(&target) else {
            return Vec::new();
        };

        let mut candidates: Vec<ActiveEffectInstance> = entity
            .instances
            .iter()
            .copied()
            .filter(|inst| {
                self.specs
                    .get(&inst.effect_id)
                    .is_some_and(|spec| spec.dispellable && spec.tags.contains(&tag))
            })
            .collect();

        if candidates.is_empty() {
            return Vec::new();
        }

        candidates.sort_by_key(instance_arbitration_key);
        candidates.truncate(usize::from(max_removals));

        let remove_seqs: BTreeSet<u64> = candidates.iter().map(|inst| inst.instance_seq).collect();
        if let Some(entity_mut) = self.entities.get_mut(&target) {
            entity_mut
                .instances
                .retain(|inst| !remove_seqs.contains(&inst.instance_seq));
            if entity_mut.is_empty() {
                self.entities.remove(&target);
            }
        }

        let mut removed_ids = Vec::with_capacity(candidates.len());
        for inst in candidates {
            removed_ids.push(inst.effect_id);
            self.pending_events.push(StatusEvent::Dispelled {
                target,
                effect_id: inst.effect_id,
                tag,
                removed_stacks: inst.stacks,
                instance_seq: inst.instance_seq,
            });
        }
        removed_ids
    }

    pub fn tick(&mut self, dt_ms: u32) -> Vec<StatusEvent> {
        if dt_ms == 0 {
            return Vec::new();
        }

        let mut events = std::mem::take(&mut self.pending_events);
        let mut empty_targets = Vec::new();

        for (&target, entity) in &mut self.entities {
            entity.immunities.retain(|_, remaining| {
                *remaining = remaining.saturating_sub(dt_ms);
                *remaining > 0
            });

            let mut expired = Vec::new();
            let mut surviving = Vec::with_capacity(entity.instances.len());
            for mut inst in std::mem::take(&mut entity.instances) {
                inst.remaining_ms = inst.remaining_ms.saturating_sub(dt_ms);
                if inst.remaining_ms == 0 {
                    expired.push(inst);
                } else {
                    surviving.push(inst);
                }
            }
            entity.instances = surviving;

            expired.sort_by_key(instance_arbitration_key);
            for inst in expired {
                events.push(StatusEvent::Expired {
                    target,
                    effect_id: inst.effect_id,
                    expired_stacks: inst.stacks,
                    instance_seq: inst.instance_seq,
                });
            }

            if entity.is_empty() {
                empty_targets.push(target);
            }
        }

        for target in empty_targets {
            self.entities.remove(&target);
        }

        events
    }

    #[must_use]
    pub fn active_stacks(&self, target: TargetEntityId, effect_id: EffectId) -> u16 {
        self.entities.get(&target).map_or(0, |entity| {
            entity
                .instances
                .iter()
                .filter(|inst| inst.effect_id == effect_id)
                .fold(0_u16, |acc, inst| acc.saturating_add(inst.stacks))
        })
    }

    #[must_use]
    pub fn active_instances(&self, target: TargetEntityId) -> Vec<ActiveEffectInstance> {
        let Some(entity) = self.entities.get(&target) else {
            return Vec::new();
        };
        let mut out = entity.instances.clone();
        out.sort_by_key(instance_arbitration_key);
        out
    }

    #[must_use]
    pub fn remaining_duration_ms(
        &self,
        target: TargetEntityId,
        effect_id: EffectId,
    ) -> Option<u32> {
        self.entities.get(&target).and_then(|entity| {
            entity
                .instances
                .iter()
                .filter(|inst| inst.effect_id == effect_id)
                .map(|inst| inst.remaining_ms)
                .max()
        })
    }

    #[must_use]
    pub fn immunity_remaining_ms(&self, target: TargetEntityId, tag: EffectTagId) -> u32 {
        self.entities
            .get(&target)
            .and_then(|entity| entity.immunities.get(&tag).copied())
            .unwrap_or(0)
    }

    #[must_use]
    pub fn has_immunity(&self, target: TargetEntityId, tag: EffectTagId) -> bool {
        self.immunity_remaining_ms(target, tag) > 0
    }

    #[must_use]
    pub fn config(&self) -> LedgerConfig {
        self.config
    }

    #[must_use]
    pub fn spec(&self, effect_id: EffectId) -> Option<&EffectSpec> {
        self.specs.get(&effect_id)
    }

    #[must_use]
    pub fn registered_spec_count(&self) -> usize {
        self.specs.len()
    }

    #[must_use]
    pub fn tracked_entity_count(&self) -> usize {
        self.entities.len()
    }

    #[must_use]
    pub fn pending_events(&self) -> &[StatusEvent] {
        &self.pending_events
    }

    pub fn drain_events(&mut self) -> Vec<StatusEvent> {
        std::mem::take(&mut self.pending_events)
    }

    pub fn remove_entity(&mut self, target: TargetEntityId) -> bool {
        self.entities.remove(&target).is_some()
    }

    pub fn clear_dynamic_state(&mut self) {
        self.entities.clear();
        self.pending_events.clear();
        self.next_seq = 0;
    }

    pub fn reset_for_pie(&mut self) {
        self.specs.clear();
        self.entities.clear();
        self.pending_events.clear();
        self.next_seq = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(STATUS_EFFECT_STACK_LEDGER_HASH_DOMAIN);

        hasher.write_u64(self.config.max_entities as u64);
        hasher.write_u64(self.config.max_instances_per_entity as u64);
        hasher.write_u64(self.config.max_registered_specs as u64);
        hasher.write_u64(self.config.max_immunities_per_entity as u64);
        hasher.write_u64(self.next_seq);

        hasher.write_u64(self.specs.len() as u64);
        for (&effect_id, spec) in &self.specs {
            hasher.write_u32(effect_id.0);
            hasher.write_u32(spec.effect_id.0);
            hasher.write_u32(u32::from(spec.max_stacks));
            hasher.write_u32(spec.base_duration_ms);
            match spec.refresh_policy {
                StackRefreshPolicy::RefreshDuration => {
                    hasher.write_u32(1);
                }
                StackRefreshPolicy::ExtendDuration { max_duration_ms } => {
                    hasher.write_u32(2);
                    hasher.write_u32(max_duration_ms);
                }
                StackRefreshPolicy::IndependentInstances => {
                    hasher.write_u32(3);
                }
                StackRefreshPolicy::IgnoreWhenFull => {
                    hasher.write_u32(4);
                }
            }
            match spec.exclusive_group {
                Some(group_id) => {
                    hasher.write_bool(true);
                    hasher.write_u32(u32::from(group_id.0));
                }
                None => {
                    hasher.write_bool(false);
                }
            }
            hasher.write_u32(u32::from(spec.priority));
            hasher.write_bool(spec.dispellable);
            hasher.write_u64(spec.tags.len() as u64);
            for &tag in &spec.tags {
                hasher.write_u32(tag.0);
            }
        }

        hasher.write_u64(self.entities.len() as u64);
        for (&target, entity) in &self.entities {
            hasher.write_u64(target.0);
            hasher.write_u64(entity.instances.len() as u64);
            for inst in &entity.instances {
                hasher.write_u64(inst.instance_seq);
                hasher.write_u32(inst.effect_id.0);
                hasher.write_u64(inst.source.0);
                hasher.write_u32(u32::from(inst.stacks));
                hasher.write_u32(inst.remaining_ms);
                hasher.write_u32(u32::from(inst.priority));
            }
            hasher.write_u64(entity.immunities.len() as u64);
            for (&tag, &remaining_ms) in &entity.immunities {
                hasher.write_u32(tag.0);
                hasher.write_u32(remaining_ms);
            }
        }

        hasher.write_u64(self.pending_events.len() as u64);
        for event in &self.pending_events {
            hash_status_event(&mut hasher, event);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

impl PieParticipant for StatusEffectStackLedger {
    fn participant_name(&self) -> &'static str {
        "status_effect_stack_ledger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(LedgerPieSnapshot {
            specs: self.specs.clone(),
            entities: self.entities.clone(),
            pending_events: self.pending_events.clone(),
            next_seq: self.next_seq,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.specs = saved.specs;
            self.entities = saved.entities;
            self.pending_events = saved.pending_events;
            self.next_seq = saved.next_seq;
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

    fn spec_with_policy(
        effect_id: u32,
        max_stacks: u16,
        base_duration_ms: u32,
        refresh_policy: StackRefreshPolicy,
    ) -> EffectSpec {
        EffectSpec {
            effect_id: EffectId(effect_id),
            max_stacks,
            base_duration_ms,
            refresh_policy,
            exclusive_group: None,
            priority: 10,
            tags: BTreeSet::new(),
            dispellable: true,
        }
    }

    #[test]
    fn zero_boundaries_are_noop_and_never_panic() {
        let mut ledger = StatusEffectStackLedger::default();
        assert!(ledger.register_spec(spec_with_policy(
            1,
            0,
            1_000,
            StackRefreshPolicy::RefreshDuration,
        )));
        assert!(ledger.register_spec(spec_with_policy(
            2,
            5,
            1_000,
            StackRefreshPolicy::RefreshDuration,
        )));

        let baseline_hash = ledger.state_hash();
        assert_eq!(
            ledger.apply(TargetEntityId(1), SourceEntityId(9), EffectId(1), 1, None),
            ApplyOutcome::IgnoredAtCap
        );
        assert_eq!(
            ledger.apply(TargetEntityId(1), SourceEntityId(9), EffectId(2), 0, None),
            ApplyOutcome::IgnoredAtCap
        );
        ledger.grant_immunity(TargetEntityId(1), EffectTagId(7), 0);
        assert!(
            ledger
                .dispel_by_tag(TargetEntityId(1), EffectTagId(7), 0)
                .is_empty()
        );
        assert!(ledger.tick(0).is_empty());
        assert_eq!(ledger.tracked_entity_count(), 0);
        assert_eq!(ledger.state_hash(), baseline_hash);
    }

    #[test]
    fn saturating_duration_arithmetic_never_overflows() {
        let mut ledger = StatusEffectStackLedger::default();
        assert!(ledger.register_spec(spec_with_policy(
            10,
            3,
            u32::MAX,
            StackRefreshPolicy::ExtendDuration {
                max_duration_ms: u32::MAX,
            },
        )));

        assert_eq!(
            ledger.apply(
                TargetEntityId(1),
                SourceEntityId(1),
                EffectId(10),
                1,
                Some(u32::MAX)
            ),
            ApplyOutcome::Applied { new_stacks: 1 }
        );
        assert_eq!(
            ledger.apply(
                TargetEntityId(1),
                SourceEntityId(2),
                EffectId(10),
                u16::MAX,
                Some(u32::MAX)
            ),
            ApplyOutcome::Applied { new_stacks: 3 }
        );
        assert_eq!(
            ledger.remaining_duration_ms(TargetEntityId(1), EffectId(10)),
            Some(u32::MAX)
        );
        let events = ledger.tick(u32::MAX);
        assert!(events.iter().any(|ev| matches!(
            ev,
            StatusEvent::Expired {
                target: TargetEntityId(1),
                effect_id: EffectId(10),
                expired_stacks: 3,
                ..
            }
        )));
        assert_eq!(ledger.active_stacks(TargetEntityId(1), EffectId(10)), 0);
        assert_eq!(ledger.tracked_entity_count(), 0);
    }

    #[test]
    fn duplicate_spec_registration_updates_in_place_at_capacity() {
        let mut ledger = StatusEffectStackLedger::new(LedgerConfig {
            max_entities: 8,
            max_instances_per_entity: 8,
            max_registered_specs: 1,
            max_immunities_per_entity: 4,
        });
        assert!(ledger.register_spec(spec_with_policy(
            1,
            2,
            500,
            StackRefreshPolicy::RefreshDuration
        )));
        assert!(!ledger.register_spec(spec_with_policy(
            2,
            2,
            500,
            StackRefreshPolicy::RefreshDuration
        )));
        assert!(ledger.register_spec(spec_with_policy(
            1,
            5,
            1_500,
            StackRefreshPolicy::RefreshDuration
        )));
        assert_eq!(ledger.registered_spec_count(), 1);
        assert_eq!(ledger.spec(EffectId(1)).map(|s| s.max_stacks), Some(5));
    }
}

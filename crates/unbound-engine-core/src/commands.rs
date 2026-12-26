use std::any::type_name;
use std::fmt;

use hecs::{Bundle, Component, DynamicBundle, Entity};

use crate::dirty::DirtySet;
use crate::ecs::World;
use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommandSequence(u64);

impl CommandSequence {
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CommandKind {
    Spawn,
    SpawnBatch,
    Despawn,
    InsertComponent,
    InsertBundle,
    RemoveComponent,
    Custom,
}

impl CommandKind {
    #[must_use]
    pub const fn stable_code(self) -> u8 {
        match self {
            Self::Spawn => 1,
            Self::SpawnBatch => 2,
            Self::Despawn => 3,
            Self::InsertComponent => 4,
            Self::InsertBundle => 5,
            Self::RemoveComponent => 6,
            Self::Custom => 7,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandFlushReport {
    pub executed_commands: usize,
    pub applied_commands: usize,
    pub spawned_entities: Vec<Entity>,
    pub despawned_entities: Vec<Entity>,
    pub component_writes: usize,
    pub component_removals: usize,
    pub skipped_stale_handles: usize,
    pub skipped_duplicate_despawns: usize,
}

impl CommandFlushReport {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.executed_commands == 0
    }

    pub fn clear(&mut self) {
        self.executed_commands = 0;
        self.applied_commands = 0;
        self.spawned_entities.clear();
        self.despawned_entities.clear();
        self.component_writes = 0;
        self.component_removals = 0;
        self.skipped_stale_handles = 0;
        self.skipped_duplicate_despawns = 0;
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorldCommandStats {
    pub enqueued_total: u64,
    pub flush_count: u64,
    pub executed_total: u64,
    pub applied_total: u64,
    pub spawned_total: u64,
    pub despawned_total: u64,
    pub component_writes_total: u64,
    pub component_removals_total: u64,
    pub skipped_stale_total: u64,
    pub skipped_duplicate_despawn_total: u64,
}

type CommandAction = Box<
    dyn FnOnce(&mut World, Option<&mut DirtySet>, &mut FlushScratch, &mut CommandFlushReport)
        + Send
        + Sync,
>;

#[derive(Default)]
struct FlatU64Set {
    keys: Vec<u64>,
    stamps: Vec<u32>,
    generation: u32,
    len: usize,
}

impl FlatU64Set {
    const fn new() -> Self {
        Self {
            keys: Vec::new(),
            stamps: Vec::new(),
            generation: 0,
            len: 0,
        }
    }

    #[inline]
    fn hash_u64(v: u64) -> usize {
        let mut x = v.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x ^= x >> 30;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 27;
        x as usize
    }

    fn clear(&mut self) {
        self.len = 0;
        if self.generation == u32::MAX {
            self.stamps.fill(0);
            self.generation = 1;
        } else {
            self.generation = self.generation.wrapping_add(1);
        }
    }

    fn grow(&mut self) {
        let new_cap = if self.keys.is_empty() {
            64
        } else {
            self.keys.len() * 2
        };
        let mut new_keys = vec![0_u64; new_cap];
        let mut new_stamps = vec![0_u32; new_cap];
        let mask = new_cap - 1;
        let gen_id = self.generation;
        for (idx, &stamp) in self.stamps.iter().enumerate() {
            if stamp == gen_id {
                let key = self.keys[idx];
                let mut pos = Self::hash_u64(key) & mask;
                while new_stamps[pos] == gen_id {
                    pos = (pos + 1) & mask;
                }
                new_keys[pos] = key;
                new_stamps[pos] = gen_id;
            }
        }
        self.keys = new_keys;
        self.stamps = new_stamps;
    }

    #[inline]
    fn contains(&self, key: u64) -> bool {
        if self.len == 0 || self.keys.is_empty() {
            return false;
        }
        let mask = self.keys.len() - 1;
        let gen_id = self.generation;
        let mut pos = Self::hash_u64(key) & mask;
        loop {
            if self.stamps[pos] != gen_id {
                return false;
            }
            if self.keys[pos] == key {
                return true;
            }
            pos = (pos + 1) & mask;
        }
    }

    fn insert(&mut self, key: u64) -> bool {
        if self.generation == 0 {
            self.generation = 1;
        }
        if self.keys.is_empty() || (self.len + 1) * 2 > self.keys.len() {
            self.grow();
        }
        let mask = self.keys.len() - 1;
        let gen_id = self.generation;
        let mut pos = Self::hash_u64(key) & mask;
        loop {
            if self.stamps[pos] != gen_id {
                self.keys[pos] = key;
                self.stamps[pos] = gen_id;
                self.len += 1;
                return true;
            }
            if self.keys[pos] == key {
                return false;
            }
            pos = (pos + 1) & mask;
        }
    }
}

#[derive(Default)]
struct FlushScratch {
    despawned_in_batch: FlatU64Set,
}

impl FlushScratch {
    const fn new() -> Self {
        Self {
            despawned_in_batch: FlatU64Set::new(),
        }
    }

    fn clear(&mut self) {
        self.despawned_in_batch.clear();
    }
}

struct QueuedCommand {
    kind: CommandKind,
    target: Option<Entity>,
    batch_hint: u64,
    type_tag: &'static str,
    action: CommandAction,
}

#[derive(Debug, Clone, Copy)]
struct CommandQueuePieSnapshot {
    next_sequence: u64,
    stats: WorldCommandStats,
}

#[derive(Default)]
pub struct WorldCommandQueue {
    pending: Vec<(CommandSequence, QueuedCommand)>,
    flush_scratch: FlushScratch,
    next_sequence: u64,
    stats: WorldCommandStats,
    pie_snapshot: Option<CommandQueuePieSnapshot>,
}

impl fmt::Debug for WorldCommandQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorldCommandQueue")
            .field("pending_len", &self.pending.len())
            .field("next_sequence", &self.next_sequence)
            .field("stats", &self.stats)
            .finish()
    }
}

impl WorldCommandQueue {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: Vec::new(),
            flush_scratch: FlushScratch::new(),
            next_sequence: 0,
            stats: WorldCommandStats {
                enqueued_total: 0,
                flush_count: 0,
                executed_total: 0,
                applied_total: 0,
                spawned_total: 0,
                despawned_total: 0,
                component_writes_total: 0,
                component_removals_total: 0,
                skipped_stale_total: 0,
                skipped_duplicate_despawn_total: 0,
            },
            pie_snapshot: None,
        }
    }

    fn enqueue_internal(
        &mut self,
        kind: CommandKind,
        target: Option<Entity>,
        batch_hint: u64,
        type_tag: &'static str,
        action: CommandAction,
    ) -> CommandSequence {
        let seq = CommandSequence(self.next_sequence);
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.stats.enqueued_total = self.stats.enqueued_total.saturating_add(1);
        self.pending.push((
            seq,
            QueuedCommand {
                kind,
                target,
                batch_hint,
                type_tag,
                action,
            },
        ));
        seq
    }

    pub fn spawn<B>(&mut self, components: B) -> CommandSequence
    where
        B: DynamicBundle + Send + Sync + 'static,
    {
        self.enqueue_internal(
            CommandKind::Spawn,
            None,
            1,
            type_name::<B>(),
            Box::new(move |world, _dirty, _scratch, report| {
                let entity = world.spawn(components);
                report.spawned_entities.push(entity);
                report.applied_commands = report.applied_commands.saturating_add(1);
            }),
        )
    }

    pub fn spawn_empty(&mut self) -> CommandSequence {
        self.spawn(())
    }

    pub fn spawn_batch<B, I>(&mut self, iter: I) -> CommandSequence
    where
        B: Bundle + Send + Sync + 'static,
        I: IntoIterator<Item = B>,
    {
        let items: Vec<B> = iter.into_iter().collect();
        let count = items.len() as u64;
        self.enqueue_internal(
            CommandKind::SpawnBatch,
            None,
            count,
            type_name::<B>(),
            Box::new(move |world, _dirty, _scratch, report| {
                if items.is_empty() {
                    return;
                }
                let spawned = world.spawn_batch(items);
                report.spawned_entities.extend(spawned);
                report.applied_commands = report.applied_commands.saturating_add(1);
            }),
        )
    }

    pub fn despawn(&mut self, entity: Entity) -> CommandSequence {
        self.enqueue_internal(
            CommandKind::Despawn,
            Some(entity),
            1,
            "",
            Box::new(move |world, dirty, scratch, report| {
                let bits = entity.to_bits().get();
                if scratch.despawned_in_batch.contains(bits) {
                    report.skipped_duplicate_despawns =
                        report.skipped_duplicate_despawns.saturating_add(1);
                    return;
                }
                if !world.is_alive(entity) {
                    report.skipped_stale_handles = report.skipped_stale_handles.saturating_add(1);
                    return;
                }
                if world.despawn(entity).is_ok() {
                    scratch.despawned_in_batch.insert(bits);
                    if let Some(dirty_set) = dirty {
                        dirty_set.remove_entity_all(entity);
                    }
                    report.despawned_entities.push(entity);
                    report.applied_commands = report.applied_commands.saturating_add(1);
                } else {
                    report.skipped_stale_handles = report.skipped_stale_handles.saturating_add(1);
                }
            }),
        )
    }

    pub fn despawn_batch<I>(&mut self, entities: I) -> usize
    where
        I: IntoIterator<Item = Entity>,
    {
        let mut count = 0_usize;
        for entity in entities {
            let _ = self.despawn(entity);
            count = count.saturating_add(1);
        }
        count
    }

    pub fn insert_one<T>(&mut self, entity: Entity, component: T) -> CommandSequence
    where
        T: Component + Send + Sync + 'static,
    {
        self.enqueue_internal(
            CommandKind::InsertComponent,
            Some(entity),
            1,
            type_name::<T>(),
            Box::new(move |world, _dirty, _scratch, report| {
                if !world.is_alive(entity) {
                    report.skipped_stale_handles = report.skipped_stale_handles.saturating_add(1);
                    return;
                }
                if world.insert_one(entity, component).is_ok() {
                    report.component_writes = report.component_writes.saturating_add(1);
                    report.applied_commands = report.applied_commands.saturating_add(1);
                } else {
                    report.skipped_stale_handles = report.skipped_stale_handles.saturating_add(1);
                }
            }),
        )
    }

    pub fn insert_bundle<B>(&mut self, entity: Entity, components: B) -> CommandSequence
    where
        B: DynamicBundle + Send + Sync + 'static,
    {
        self.enqueue_internal(
            CommandKind::InsertBundle,
            Some(entity),
            1,
            type_name::<B>(),
            Box::new(move |world, _dirty, _scratch, report| {
                if !world.is_alive(entity) {
                    report.skipped_stale_handles = report.skipped_stale_handles.saturating_add(1);
                    return;
                }
                if world.insert(entity, components).is_ok() {
                    report.component_writes = report.component_writes.saturating_add(1);
                    report.applied_commands = report.applied_commands.saturating_add(1);
                } else {
                    report.skipped_stale_handles = report.skipped_stale_handles.saturating_add(1);
                }
            }),
        )
    }

    pub fn remove_one<T>(&mut self, entity: Entity) -> CommandSequence
    where
        T: Component + Send + Sync + 'static,
    {
        self.enqueue_internal(
            CommandKind::RemoveComponent,
            Some(entity),
            1,
            type_name::<T>(),
            Box::new(move |world, _dirty, _scratch, report| {
                if !world.is_alive(entity) {
                    report.skipped_stale_handles = report.skipped_stale_handles.saturating_add(1);
                    return;
                }
                if world.remove_one::<T>(entity).is_ok() {
                    report.component_removals = report.component_removals.saturating_add(1);
                    report.applied_commands = report.applied_commands.saturating_add(1);
                }
            }),
        )
    }

    pub fn push_custom<F>(&mut self, tag: &'static str, op: F) -> CommandSequence
    where
        F: FnOnce(&mut World) + Send + Sync + 'static,
    {
        self.enqueue_internal(
            CommandKind::Custom,
            None,
            1,
            tag,
            Box::new(move |world, _dirty, _scratch, report| {
                op(world);
                report.applied_commands = report.applied_commands.saturating_add(1);
            }),
        )
    }

    pub fn flush(&mut self, world: &mut World) -> CommandFlushReport {
        self.flush_with_dirty(world, None)
    }

    pub fn flush_with_dirty(
        &mut self,
        world: &mut World,
        dirty: Option<&mut DirtySet>,
    ) -> CommandFlushReport {
        let mut report = CommandFlushReport::default();
        self.flush_with_dirty_into(world, dirty, &mut report);
        report
    }

    pub fn flush_with_dirty_into(
        &mut self,
        world: &mut World,
        mut dirty: Option<&mut DirtySet>,
        report: &mut CommandFlushReport,
    ) {
        report.clear();
        self.stats.flush_count = self.stats.flush_count.saturating_add(1);
        if self.pending.is_empty() {
            return;
        }

        let mut commands = std::mem::take(&mut self.pending);
        let mut scratch = std::mem::take(&mut self.flush_scratch);
        scratch.clear();
        report.executed_commands = commands.len();

        for (_seq, cmd) in commands.drain(..) {
            (cmd.action)(world, dirty.as_deref_mut(), &mut scratch, report);
        }

        if self.pending.is_empty() {
            self.pending = commands;
        }
        self.flush_scratch = scratch;

        self.stats.executed_total = self
            .stats
            .executed_total
            .saturating_add(report.executed_commands as u64);
        self.stats.applied_total = self
            .stats
            .applied_total
            .saturating_add(report.applied_commands as u64);
        self.stats.spawned_total = self
            .stats
            .spawned_total
            .saturating_add(report.spawned_entities.len() as u64);
        self.stats.despawned_total = self
            .stats
            .despawned_total
            .saturating_add(report.despawned_entities.len() as u64);
        self.stats.component_writes_total = self
            .stats
            .component_writes_total
            .saturating_add(report.component_writes as u64);
        self.stats.component_removals_total = self
            .stats
            .component_removals_total
            .saturating_add(report.component_removals as u64);
        self.stats.skipped_stale_total = self
            .stats
            .skipped_stale_total
            .saturating_add(report.skipped_stale_handles as u64);
        self.stats.skipped_duplicate_despawn_total = self
            .stats
            .skipped_duplicate_despawn_total
            .saturating_add(report.skipped_duplicate_despawns as u64);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    #[must_use]
    pub const fn next_sequence(&self) -> CommandSequence {
        CommandSequence(self.next_sequence)
    }

    #[must_use]
    pub const fn stats(&self) -> WorldCommandStats {
        self.stats
    }

    #[must_use]
    pub fn pending_sequences(&self) -> Vec<CommandSequence> {
        self.pending.iter().map(|(seq, _)| *seq).collect()
    }

    pub fn clear_pending(&mut self) {
        self.pending.clear();
    }

    pub fn reset_all(&mut self) {
        self.pending.clear();
        self.next_sequence = 0;
        self.stats = WorldCommandStats::default();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.next_sequence);
        hasher.write_u64(self.stats.enqueued_total);
        hasher.write_u64(self.stats.flush_count);
        hasher.write_u64(self.stats.executed_total);
        hasher.write_u64(self.stats.applied_total);
        hasher.write_u64(self.stats.spawned_total);
        hasher.write_u64(self.stats.despawned_total);
        hasher.write_u64(self.stats.component_writes_total);
        hasher.write_u64(self.stats.component_removals_total);
        hasher.write_u64(self.stats.skipped_stale_total);
        hasher.write_u64(self.stats.skipped_duplicate_despawn_total);

        hasher.write_u64(self.pending.len() as u64);
        for (seq, cmd) in &self.pending {
            hasher.write_u64(seq.raw());
            hasher.write_bytes(&[cmd.kind.stable_code()]);
            match cmd.target {
                Some(entity) => {
                    hasher.write_bool(true);
                    hasher.write_u64(entity.to_bits().get());
                }
                None => {
                    hasher.write_bool(false);
                }
            }
            hasher.write_u64(cmd.batch_hint);
            hasher.write_str(cmd.type_tag);
        }
        hasher.finalize()
    }
}

impl PieParticipant for WorldCommandQueue {
    fn participant_name(&self) -> &'static str {
        "core_world_command_queue"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(CommandQueuePieSnapshot {
            next_sequence: self.next_sequence,
            stats: self.stats,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_all();
    }

    fn restore_pie_snapshot(&mut self) {
        self.pending.clear();
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.next_sequence = snapshot.next_sequence;
            self.stats = snapshot.stats;
        } else {
            self.reset_all();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{CommandSequence, WorldCommandQueue};
    use crate::dirty::{DirtyDomain, DirtySet};
    use crate::ecs::World;
    use crate::pie::PieParticipant;

    #[test]
    fn empty_flush_is_idempotent_and_tracks_flush_count() {
        let mut world = World::new();
        let mut queue = WorldCommandQueue::new();
        let epoch_before = world.structural_epoch();

        let report = queue.flush(&mut world);
        assert!(report.is_empty());
        assert_eq!(report.executed_commands, 0);
        assert_eq!(report.applied_commands, 0);
        assert_eq!(world.structural_epoch(), epoch_before);
        assert_eq!(queue.stats().flush_count, 1);
    }

    #[test]
    fn duplicate_despawn_and_stale_handles_are_idempotent_without_panic() {
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let e1 = world.spawn((10_u32,));
        let e2 = world.spawn((20_u32,));
        dirty.mark(DirtyDomain::Transform, e1);

        world.despawn(e2).expect("despawn e2");

        let mut queue = WorldCommandQueue::new();
        let s0 = queue.despawn(e1);
        let s1 = queue.despawn(e1);
        let s2 = queue.despawn(e2);
        let s3 = queue.insert_one(e1, 99_u32);
        let s4 = queue.insert_one(e2, 88_u32);
        let s5 = queue.remove_one::<u32>(e2);

        assert_eq!(queue.pending_sequences(), vec![s0, s1, s2, s3, s4, s5]);
        assert_eq!(s0, CommandSequence(0));
        assert_eq!(s5, CommandSequence(5));

        let report = queue.flush_with_dirty(&mut world, Some(&mut dirty));
        assert_eq!(report.executed_commands, 6);
        assert_eq!(report.applied_commands, 1);
        assert_eq!(report.despawned_entities, vec![e1]);
        assert_eq!(report.skipped_duplicate_despawns, 1);
        assert_eq!(report.skipped_stale_handles, 4);
        assert!(!world.is_alive(e1));
        assert!(!dirty.is_dirty(DirtyDomain::Transform, e1));
        assert!(queue.is_empty());
    }

    #[test]
    fn pie_roundtrip_restores_exact_command_queue_state_hash() {
        let mut world = World::new();
        let mut queue = WorldCommandQueue::new();
        let _ = queue.spawn((1_u32,));
        let _ = queue.flush(&mut world);

        let baseline = queue.state_hash();
        queue.capture_pie_snapshot();

        let _ = queue.spawn_batch((0..4_u32).map(|v| (v,)));
        let _ = queue.flush(&mut world);
        let _ = queue.spawn((999_u32,));
        assert_ne!(queue.state_hash(), baseline);
        assert_eq!(queue.len(), 1);

        queue.reset_pie_state();
        queue.restore_pie_snapshot();
        assert_eq!(queue.participant_name(), "core_world_command_queue");
        assert!(queue.is_empty());
        assert_eq!(queue.state_hash(), baseline);
    }

    #[test]
    fn flush_with_dirty_into_reuses_report_and_scratch_across_frames() {
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut queue = WorldCommandQueue::new();
        let mut report = super::CommandFlushReport::default();

        for frame in 0..4_u32 {
            let e = world.spawn((frame,));
            dirty.mark(DirtyDomain::Transform, e);
            let _ = queue.despawn(e);
            let _ = queue.despawn(e);
            queue.flush_with_dirty_into(&mut world, Some(&mut dirty), &mut report);
            assert_eq!(report.executed_commands, 2);
            assert_eq!(report.applied_commands, 1);
            assert_eq!(report.skipped_duplicate_despawns, 1);
            assert_eq!(report.despawned_entities, vec![e]);
            assert!(!world.is_alive(e));
        }
    }
}

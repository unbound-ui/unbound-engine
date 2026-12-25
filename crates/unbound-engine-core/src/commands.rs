//! 确定性延迟命令缓冲队列（`WorldCommandQueue`）。
//!
//! 基于 `BTreeMap` 按单调递增提交序列号严格排队延迟结构变更（实体生成、批量生成、
//! 销毁、组件写入/移除与自定义世界操作），在 [`WorldCommandQueue::flush`] 时按确定性顺序
//! 一次性提交至 [`World`]：
//! - 对空队列、重复销毁与过期代际实体句柄保持幂等、零 panic，并在 [`CommandFlushReport`] 中精确统计；
//! - 提供基于 `BLAKE3` 的队列状态摘要与 [`PieParticipant`] 零残留快照/回滚。

use std::any::type_name;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use hecs::{Bundle, Component, DynamicBundle, Entity};

use crate::dirty::DirtySet;
use crate::ecs::World;
use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

/// 延迟命令提交序列号（单调递增，决定 [`WorldCommandQueue::flush`] 的严格执行次序）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommandSequence(u64);

impl CommandSequence {
    /// 返回底层单调递增序号。
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// 延迟命令类别标识（用于确定性摘要编码与诊断）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CommandKind {
    /// 生成单个实体。
    Spawn,
    /// 批量生成同类组件束实体。
    SpawnBatch,
    /// 销毁单个实体。
    Despawn,
    /// 为目标实体写入单个组件。
    InsertComponent,
    /// 为目标实体批量写入组件束。
    InsertBundle,
    /// 从目标实体移除单个组件。
    RemoveComponent,
    /// 自定义确定性世界变更闭包。
    Custom,
}

impl CommandKind {
    /// 返回稳定的单字节编码，供 `BLAKE3` 确定性状态哈希消费。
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

/// 单次 [`WorldCommandQueue::flush`] 的确定性执行报告。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandFlushReport {
    /// 本次 `flush` 消费的排队命令总数。
    pub executed_commands: usize,
    /// 实际生效（非空操作、非跳过）的命令数量。
    pub applied_commands: usize,
    /// 本次 `flush` 新生成的实体列表（按命令提交顺序排列）。
    pub spawned_entities: Vec<Entity>,
    /// 本次 `flush` 实际销毁的实体列表（按命令提交顺序排列）。
    pub despawned_entities: Vec<Entity>,
    /// 本次 `flush` 实际生效的组件写入次数（含单组件与组件束）。
    pub component_writes: usize,
    /// 本次 `flush` 实际生效的组件移除次数。
    pub component_removals: usize,
    /// 因目标实体已失效或为过期代际句柄而被幂等跳过的命令次数。
    pub skipped_stale_handles: usize,
    /// 因同一批次内重复销毁同一实体而被幂等跳过的命令次数。
    pub skipped_duplicate_despawns: usize,
}

impl CommandFlushReport {
    /// 判断本次 `flush` 是否未执行任何命令（空队列幂等返回）。
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.executed_commands == 0
    }
}

/// [`WorldCommandQueue`] 累计遥测统计（跨批次单调累计，支持 PIE 快照与回滚）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorldCommandStats {
    /// 历史累计入队命令数。
    pub enqueued_total: u64,
    /// 历史累计 `flush` 调用次数（含空队列调用）。
    pub flush_count: u64,
    /// 历史累计消费执行的命令总数。
    pub executed_total: u64,
    /// 历史累计实际生效的命令总数。
    pub applied_total: u64,
    /// 历史累计新生成实体总数。
    pub spawned_total: u64,
    /// 历史累计实际销毁实体总数。
    pub despawned_total: u64,
    /// 历史累计生效的组件写入次数。
    pub component_writes_total: u64,
    /// 历史累计生效的组件移除次数。
    pub component_removals_total: u64,
    /// 历史累计跳过的过期代际/失效句柄命令次数。
    pub skipped_stale_total: u64,
    /// 历史累计跳过的重复销毁命令次数。
    pub skipped_duplicate_despawn_total: u64,
}

type CommandAction = Box<
    dyn FnOnce(&mut World, Option<&mut DirtySet>, &mut FlushScratch, &mut CommandFlushReport)
        + Send
        + Sync,
>;

#[derive(Default)]
struct FlushScratch {
    despawned_in_batch: BTreeSet<u64>,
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

/// 基于 `BTreeMap` 的确定性延迟 ECS 命令队列（零 `HashMap`、幂等防呆、支持 PIE 零残留回滚）。
///
/// 所有结构变更命令均按单调递增的 [`CommandSequence`] 存入 `BTreeMap`，
/// 调用 [`Self::flush`] 或 [`Self::flush_with_dirty`] 时严格按序列号升序执行。
#[derive(Default)]
pub struct WorldCommandQueue {
    pending: BTreeMap<CommandSequence, QueuedCommand>,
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
    /// 创建空确定性延迟命令队列。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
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
        self.pending.insert(
            seq,
            QueuedCommand {
                kind,
                target,
                batch_hint,
                type_tag,
                action,
            },
        );
        seq
    }

    /// 排队生成携带初始组件束的新实体，返回分配的确定性序列号。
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

    /// 排队生成不携带组件的空实体，返回分配的确定性序列号。
    pub fn spawn_empty(&mut self) -> CommandSequence {
        self.spawn(())
    }

    /// 排队批量生成携带同类组件束的多个实体，返回分配的确定性序列号。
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

    /// 排队销毁指定实体（若同一批次重复销毁或目标为过期代际句柄，将在 `flush` 时幂等跳过）。
    pub fn despawn(&mut self, entity: Entity) -> CommandSequence {
        self.enqueue_internal(
            CommandKind::Despawn,
            Some(entity),
            1,
            "",
            Box::new(move |world, dirty, scratch, report| {
                let bits = entity.to_bits().get();
                if scratch.despawned_in_batch.contains(&bits) {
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

    /// 按迭代顺序批量排队多个实体销毁命令，返回成功入队的命令数量。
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

    /// 排队为目标实体写入单个组件（若目标实体已销毁或为过期代际句柄，将在 `flush` 时幂等跳过）。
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

    /// 排队为目标实体批量写入组件束（若目标实体已销毁或为过期代际句柄，将在 `flush` 时幂等跳过）。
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

    /// 排队从目标实体移除单个组件（目标失效时记入过期句柄跳过，组件本就不存在时幂等返回零 panic）。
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

    /// 排队自定义确定性世界变更操作（按提交序列号顺序执行）。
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

    /// 按提交序列号升序一次性提交所有排队命令至 `world`（空队列保持幂等零 panic）。
    pub fn flush(&mut self, world: &mut World) -> CommandFlushReport {
        self.flush_with_dirty(world, None)
    }

    /// 按提交序列号升序提交所有排队命令至 `world`，并在销毁实体时同步清理 `dirty` 集合残留。
    pub fn flush_with_dirty(
        &mut self,
        world: &mut World,
        mut dirty: Option<&mut DirtySet>,
    ) -> CommandFlushReport {
        self.stats.flush_count = self.stats.flush_count.saturating_add(1);
        if self.pending.is_empty() {
            return CommandFlushReport::default();
        }

        let commands = std::mem::take(&mut self.pending);
        let mut report = CommandFlushReport {
            executed_commands: commands.len(),
            ..CommandFlushReport::default()
        };
        let mut scratch = FlushScratch::default();

        for (_seq, cmd) in commands {
            (cmd.action)(world, dirty.as_deref_mut(), &mut scratch, &mut report);
        }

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

        report
    }

    /// 返回当前待提交队列中的命令数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// 判断当前待提交队列是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// 返回下一个待分配的提交序列号。
    #[must_use]
    pub const fn next_sequence(&self) -> CommandSequence {
        CommandSequence(self.next_sequence)
    }

    /// 返回累计遥测统计快照。
    #[must_use]
    pub const fn stats(&self) -> WorldCommandStats {
        self.stats
    }

    /// 按确定性升序返回当前队列中所有待执行命令的序列号列表。
    #[must_use]
    pub fn pending_sequences(&self) -> Vec<CommandSequence> {
        self.pending.keys().copied().collect()
    }

    /// 清空当前尚未 `flush` 的待提交命令（保留历史序列号与累计统计）。
    pub fn clear_pending(&mut self) {
        self.pending.clear();
    }

    /// 彻底重置命令队列状态（清空待提交命令并归零序列号与全部统计）。
    pub fn reset_all(&mut self) {
        self.pending.clear();
        self.next_sequence = 0;
        self.stats = WorldCommandStats::default();
    }

    /// 计算确定性命令队列 `BLAKE3` 状态哈希（涵盖序列号、累计统计与全部待提交命令元数据）。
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
        for (&seq, cmd) in &self.pending {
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

        // 先直接销毁 e2，使其成为过期句柄。
        world.despawn(e2).expect("despawn e2");

        let mut queue = WorldCommandQueue::new();
        let s0 = queue.despawn(e1);
        let s1 = queue.despawn(e1); // 同批次重复销毁
        let s2 = queue.despawn(e2); // 过期代际句柄销毁
        let s3 = queue.insert_one(e1, 99_u32); // 对刚被销毁的 e1 写入
        let s4 = queue.insert_one(e2, 88_u32); // 对过期句柄 e2 写入
        let s5 = queue.remove_one::<u32>(e2); // 对过期句柄 e2 移除组件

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

        // 模拟 PIE 期间新增未提交与已提交命令。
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
}

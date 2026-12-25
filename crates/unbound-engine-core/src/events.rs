//! 双缓冲类型化内存事件总线、独立读取游标与统一事件注册表（零 `HashMap`）。
//!
//! 支持无界、环形缓冲（[`EventOverflowPolicy::DropOldest`]）与背压尾丢弃（[`EventOverflowPolicy::DropNewest`]）
//! 三种容量控制策略，内置确定性单调序列号、多独立 [`EventReaderCursor`] 消费、
//! 确定性溢出丢弃遥测、`BLAKE3` 状态哈希与 [`PieParticipant`] 编辑态快照捕获/复位/回滚零残留契约。

use std::any::{Any, TypeId};
use std::collections::BTreeMap;
use std::marker::PhantomData;

use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

/// 事件总线在达到 `max_capacity` 时的溢出处理策略。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventOverflowPolicy {
    /// 无容量上限（默认，向后兼容既有行为）。
    #[default]
    Unbounded,
    /// 环形缓冲策略：满载时丢弃当前缓冲区最旧事件，保留最新 `max_capacity` 条事件（严格 FIFO）。
    DropOldest,
    /// 背压尾丢弃策略：满载时拒绝新事件写入，保留最早到达的 `max_capacity` 条事件（严格 FIFO）。
    DropNewest,
}

impl EventOverflowPolicy {
    /// 返回稳定策略编码（用于确定性哈希与遥测摘要）。
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Unbounded => 0,
            Self::DropOldest => 1,
            Self::DropNewest => 2,
        }
    }
}

/// 单个事件通道的背压与溢出丢弃遥测快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventBusTelemetry {
    /// 累计尝试推入的事件总数（包含因背压被拒收或挤出的条目）。
    pub pushed_total: u64,
    /// 累计成功写入缓冲区的事件总数。
    pub accepted_total: u64,
    /// 当前帧（自上次 `swap_buffers` 或 PIE 复位以来）因容量上限丢弃的事件数。
    pub dropped_current: u64,
    /// 上一帧（翻转至 `previous` 时）因容量上限丢弃的事件数。
    pub dropped_previous: u64,
    /// 自创建或上次 PIE/遥测复位以来累计丢弃的事件总数。
    pub dropped_total: u64,
    /// 单帧当前缓冲区的历史峰值长度。
    pub peak_buffered: usize,
    /// 当前配置的容量上限（`None` 表示无界）。
    pub max_capacity: Option<usize>,
    /// 当前生效的溢出策略。
    pub policy: EventOverflowPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EventBusPieSnapshot {
    max_capacity: Option<usize>,
    policy: EventOverflowPolicy,
    next_sequence: u64,
    swap_count: u64,
    pushed_total: u64,
    accepted_total: u64,
    dropped_current: u64,
    dropped_previous: u64,
    dropped_total: u64,
    peak_buffered: usize,
}

/// 构造有界事件总线时的预分配安全上限，避免畸形超大 `max_capacity` 引发 OOM。
const MAX_INITIAL_PREALLOC: usize = 1024;

/// 确定性双缓冲事件队列的语义别名（指向 [`EventBus<T>`]）。
pub type EventQueue<T> = EventBus<T>;

/// 双缓冲顺序事件队列，用于在仿真步与跨阶段消费子系统之间确定性传递事件。
///
/// - 每条被接收的事件均分配严格单调递增的确定性序列号（`u64`），支持多消费者通过
///   [`EventReaderCursor<T>`] 互不干扰地独立追赶消费；
/// - 写入始终进入 `current` 缓冲区；
/// - 调用 [`Self::swap_buffers`]（或语义别名 [`Self::update`]）会清空旧 `previous` 并将 `current`
///   翻转为新的 `previous`，使跨帧/跨阶段（例如 `FixedUpdate` -> `Update` / `RenderExtract`）
///   消费者均能无遗漏读取；
/// - 支持可选容量上限与环形/背压溢出策略，采用摊还 `O(1)` 环形头指针压缩并记录精确溢出遥测；
/// - 实现 [`PieParticipant`] 编辑态快照捕获、清零复位与回滚。
#[derive(Debug)]
pub struct EventBus<T> {
    previous: Vec<T>,
    previous_seqs: Vec<u64>,
    current: Vec<T>,
    current_seqs: Vec<u64>,
    current_head: usize,
    next_sequence: u64,
    swap_count: u64,
    max_capacity: Option<usize>,
    policy: EventOverflowPolicy,
    pushed_total: u64,
    accepted_total: u64,
    dropped_current: u64,
    dropped_previous: u64,
    dropped_total: u64,
    peak_buffered: usize,
    pie_snapshot: Option<EventBusPieSnapshot>,
}

impl<T> Default for EventBus<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> EventBus<T> {
    /// 创建空无界双缓冲事件总线。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            previous: Vec::new(),
            previous_seqs: Vec::new(),
            current: Vec::new(),
            current_seqs: Vec::new(),
            current_head: 0,
            next_sequence: 0,
            swap_count: 0,
            max_capacity: None,
            policy: EventOverflowPolicy::Unbounded,
            pushed_total: 0,
            accepted_total: 0,
            dropped_current: 0,
            dropped_previous: 0,
            dropped_total: 0,
            peak_buffered: 0,
            pie_snapshot: None,
        }
    }

    /// 创建带显式容量上限与溢出策略的双缓冲事件总线。
    ///
    /// 当 `policy` 为 [`EventOverflowPolicy::Unbounded`] 时，不会触发截断丢弃，仅将
    /// `max_capacity` 作为有界预分配提示；若需强制环形或背压限流，请使用
    /// [`EventOverflowPolicy::DropOldest`] 或 [`EventOverflowPolicy::DropNewest`]。
    #[must_use]
    pub fn with_capacity_limit(max_capacity: usize, policy: EventOverflowPolicy) -> Self {
        let prealloc = max_capacity.min(MAX_INITIAL_PREALLOC);
        Self {
            previous: Vec::with_capacity(prealloc),
            previous_seqs: Vec::with_capacity(prealloc),
            current: Vec::with_capacity(prealloc),
            current_seqs: Vec::with_capacity(prealloc),
            current_head: 0,
            next_sequence: 0,
            swap_count: 0,
            max_capacity: Some(max_capacity),
            policy,
            pushed_total: 0,
            accepted_total: 0,
            dropped_current: 0,
            dropped_previous: 0,
            dropped_total: 0,
            peak_buffered: 0,
            pie_snapshot: None,
        }
    }

    /// 创建环形缓冲事件总线（满载时按 FIFO 丢弃最旧事件，保留最新 `max_capacity` 条）。
    #[must_use]
    pub fn with_ring_capacity(max_capacity: usize) -> Self {
        Self::with_capacity_limit(max_capacity, EventOverflowPolicy::DropOldest)
    }

    /// 创建背压尾丢弃事件总线（满载时拒绝新事件，保留最早 `max_capacity` 条）。
    #[must_use]
    pub fn with_backpressure_capacity(max_capacity: usize) -> Self {
        Self::with_capacity_limit(max_capacity, EventOverflowPolicy::DropNewest)
    }

    /// 动态调整容量上限与溢出策略；若当前缓冲区已超过新上限，则立即按策略确定性裁剪并计入遥测。
    pub fn set_overflow_policy(
        &mut self,
        max_capacity: Option<usize>,
        policy: EventOverflowPolicy,
    ) {
        self.max_capacity = max_capacity;
        self.policy = policy;
        self.enforce_capacity_invariant();
    }

    /// 返回当前配置的容量上限（`None` 表示无界）。
    #[must_use]
    pub const fn max_capacity(&self) -> Option<usize> {
        self.max_capacity
    }

    /// 返回当前溢出策略。
    #[must_use]
    pub const fn overflow_policy(&self) -> EventOverflowPolicy {
        self.policy
    }

    /// 返回下一条将被分配的确定性事件序列号。
    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// 返回累计已执行的双缓冲翻转（帧切换）次数。
    #[must_use]
    pub const fn swap_count(&self) -> u64 {
        self.swap_count
    }

    /// 创建一个从序列号 `0` 开始读取的独立消费者游标。
    #[must_use]
    pub const fn cursor(&self) -> EventReaderCursor<T> {
        EventReaderCursor::new()
    }

    /// 创建一个从当前最新序列号尾部开始读取的独立消费者游标（仅消费此后新写入的事件）。
    #[must_use]
    pub const fn cursor_at_tail(&self) -> EventReaderCursor<T> {
        EventReaderCursor::starting_at(self.next_sequence)
    }

    /// 返回当前背压与溢出丢弃遥测快照。
    #[must_use]
    pub const fn telemetry(&self) -> EventBusTelemetry {
        EventBusTelemetry {
            pushed_total: self.pushed_total,
            accepted_total: self.accepted_total,
            dropped_current: self.dropped_current,
            dropped_previous: self.dropped_previous,
            dropped_total: self.dropped_total,
            peak_buffered: self.peak_buffered,
            max_capacity: self.max_capacity,
            policy: self.policy,
        }
    }

    /// 返回当前帧因背压丢弃的事件数。
    #[must_use]
    pub const fn dropped_current(&self) -> u64 {
        self.dropped_current
    }

    /// 返回累计因背压丢弃的事件总数。
    #[must_use]
    pub const fn dropped_total(&self) -> u64 {
        self.dropped_total
    }

    /// 仅归零遥测计数器，保留当前缓冲区事件、序列号与容量策略。
    pub fn reset_telemetry(&mut self) {
        self.pushed_total = 0;
        self.accepted_total = 0;
        self.dropped_current = 0;
        self.dropped_previous = 0;
        self.dropped_total = 0;
        self.peak_buffered = 0;
    }

    /// PIE 退出零残留复位：彻底清空双缓冲事件、序列号、翻转计数与全部遥测计数器（保留容量策略与堆容量）。
    pub fn reset_pie_state(&mut self) {
        self.clear();
        self.next_sequence = 0;
        self.swap_count = 0;
        self.reset_telemetry();
    }

    /// 计算通道长度、序列号、翻转计数、遥测与策略配置的确定性 `BLAKE3` 摘要（用于 PIE 零残留校验）。
    #[must_use]
    pub fn telemetry_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.previous.len() as u64);
        hasher.write_u64(self.len() as u64);
        hasher.write_u64(self.next_sequence);
        hasher.write_u64(self.swap_count);
        hasher.write_bool(self.max_capacity.is_some());
        hasher.write_u64(self.max_capacity.unwrap_or(0) as u64);
        hasher.write_bytes(&[self.policy.tag()]);
        hasher.write_u64(self.pushed_total);
        hasher.write_u64(self.accepted_total);
        hasher.write_u64(self.dropped_current);
        hasher.write_u64(self.dropped_previous);
        hasher.write_u64(self.dropped_total);
        hasher.write_u64(self.peak_buffered as u64);
        hasher.finalize()
    }

    /// 计算包含遥测元数据与双缓冲全量 `(sequence, event)` 载荷的确定性 `BLAKE3` 状态哈希。
    #[must_use]
    pub fn state_hash_with<F>(&self, mut hash_item: F) -> [u8; 32]
    where
        F: FnMut(&mut Blake3Hasher, &T),
    {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&self.telemetry_hash());
        hasher.write_u64(self.previous.len() as u64);
        for (&seq, item) in self.previous_seqs.iter().zip(self.previous.iter()) {
            hasher.write_u64(seq);
            hash_item(&mut hasher, item);
        }
        let curr_seqs = self.current_seqs_slice();
        let curr_items = self.as_slice();
        hasher.write_u64(curr_items.len() as u64);
        for (&seq, item) in curr_seqs.iter().zip(curr_items.iter()) {
            hasher.write_u64(seq);
            hash_item(&mut hasher, item);
        }
        hasher.finalize()
    }

    /// 推入一条事件至当前缓冲区（按配置的溢出策略执行背压或摊还 `O(1)` 环形覆盖）。
    pub fn push(&mut self, event: T) {
        self.pushed_total = self.pushed_total.saturating_add(1);
        match (self.max_capacity, self.policy) {
            (Some(0), EventOverflowPolicy::DropOldest | EventOverflowPolicy::DropNewest) => {
                self.record_drop(1);
            }
            (Some(cap), EventOverflowPolicy::DropNewest) => {
                if self.len() >= cap {
                    self.record_drop(1);
                } else {
                    self.push_current_unchecked(event);
                    self.record_accept(1);
                }
            }
            (Some(cap), EventOverflowPolicy::DropOldest) => {
                if self.len() >= cap {
                    let excess = self.len() - cap + 1;
                    self.current_head = self.current_head.saturating_add(excess);
                    self.record_drop(excess as u64);
                    if self.current_head >= cap.max(64) {
                        self.compact_current();
                    }
                }
                self.push_current_unchecked(event);
                self.record_accept(1);
            }
            (None, _) | (Some(_), EventOverflowPolicy::Unbounded) => {
                self.push_current_unchecked(event);
                self.record_accept(1);
            }
        }
    }

    /// 发送一条事件（[`Self::push`] 的语义别名）。
    pub fn send(&mut self, event: T) {
        self.push(event);
    }

    /// 批量推入多条事件至当前缓冲区（对环形溢出采用摊还 `O(1)` 窗口压缩，避免突发写入退化）。
    pub fn extend<I>(&mut self, events: I)
    where
        I: IntoIterator<Item = T>,
    {
        match (self.max_capacity, self.policy) {
            (Some(0), EventOverflowPolicy::DropOldest | EventOverflowPolicy::DropNewest) => {
                let mut count = 0_u64;
                for _ in events {
                    count = count.saturating_add(1);
                }
                self.pushed_total = self.pushed_total.saturating_add(count);
                self.record_drop(count);
            }
            (Some(cap), EventOverflowPolicy::DropNewest) => {
                let mut pushed = 0_u64;
                let mut accepted = 0_u64;
                let mut dropped = 0_u64;
                for event in events {
                    pushed = pushed.saturating_add(1);
                    if self.len() < cap {
                        self.push_current_unchecked(event);
                        accepted = accepted.saturating_add(1);
                    } else {
                        dropped = dropped.saturating_add(1);
                    }
                }
                self.pushed_total = self.pushed_total.saturating_add(pushed);
                if accepted > 0 {
                    self.record_accept(accepted);
                }
                if dropped > 0 {
                    self.record_drop(dropped);
                }
            }
            (Some(cap), EventOverflowPolicy::DropOldest) => {
                let compact_threshold = cap.saturating_mul(2).max(cap.saturating_add(64));
                let mut pushed = 0_u64;
                let mut accepted = 0_u64;
                let mut dropped = 0_u64;
                for event in events {
                    pushed = pushed.saturating_add(1);
                    accepted = accepted.saturating_add(1);
                    self.push_current_unchecked(event);
                    if self.len() > cap {
                        let excess = self.len() - cap;
                        self.current_head = self.current_head.saturating_add(excess);
                        dropped = dropped.saturating_add(excess as u64);
                        if self.current_head >= compact_threshold {
                            self.compact_current();
                        }
                    }
                }
                self.compact_current();
                self.pushed_total = self.pushed_total.saturating_add(pushed);
                if accepted > 0 {
                    self.accepted_total = self.accepted_total.saturating_add(accepted);
                    self.peak_buffered = self.peak_buffered.max(self.len());
                }
                if dropped > 0 {
                    self.record_drop(dropped);
                }
            }
            (None, _) | (Some(_), EventOverflowPolicy::Unbounded) => {
                let mut added = 0_u64;
                for event in events {
                    self.push_current_unchecked(event);
                    added = added.saturating_add(1);
                }
                self.pushed_total = self.pushed_total.saturating_add(added);
                if added > 0 {
                    self.record_accept(added);
                }
            }
        }
    }

    /// 返回当前缓冲区中尚未翻转的事件数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.current.len().saturating_sub(self.current_head)
    }

    /// 返回双缓冲（上一帧保留 + 当前帧写入）累计事件总数。
    #[must_use]
    pub fn total_len(&self) -> usize {
        self.previous.len() + self.len()
    }

    /// 判断当前缓冲区是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 判断双缓冲是否全部为空。
    #[must_use]
    pub fn is_all_empty(&self) -> bool {
        self.previous.is_empty() && self.is_empty()
    }

    /// 以只读切片查看当前缓冲区中的事件。
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.current[self.current_head..]
    }

    /// 以只读切片查看上一轮翻转保留的事件。
    #[must_use]
    pub fn previous_slice(&self) -> &[T] {
        &self.previous
    }

    /// 按严格 FIFO 顺序迭代全部可读事件（先 `previous`，后 `current`）。
    pub fn read(&self) -> impl Iterator<Item = &T> {
        self.previous.iter().chain(self.as_slice().iter())
    }

    /// 按严格 FIFO 顺序迭代全部可读事件及其确定性序列号（先 `previous`，后 `current`）。
    pub fn read_with_sequence(&self) -> EventCursorSeqIter<'_, T> {
        EventCursorSeqIter {
            previous_seqs: self.previous_seqs.iter(),
            previous: self.previous.iter(),
            current_seqs: self.current_seqs_slice().iter(),
            current: self.as_slice().iter(),
        }
    }

    /// 翻转双缓冲：清空过期 `previous`，将 `current` 提升为 `previous` 并同步滚动单帧丢弃计数。
    pub fn swap_buffers(&mut self) {
        self.compact_current();
        self.previous.clear();
        self.previous_seqs.clear();
        std::mem::swap(&mut self.previous, &mut self.current);
        std::mem::swap(&mut self.previous_seqs, &mut self.current_seqs);
        self.dropped_previous = self.dropped_current;
        self.dropped_current = 0;
        self.swap_count = self.swap_count.saturating_add(1);
    }

    /// 帧切换翻转双缓冲（[`Self::swap_buffers`] 的语义别名）。
    pub fn update(&mut self) {
        self.swap_buffers();
    }

    /// 取出当前缓冲区中的全部事件并清空当前缓冲区（保留容量）。
    pub fn drain_all(&mut self) -> Vec<T> {
        self.compact_current();
        let mut out = Vec::with_capacity(self.current.len());
        out.append(&mut self.current);
        self.current_seqs.clear();
        out
    }

    /// 清空双缓冲全部事件（保留容量、序列号与累计遥测历史）。
    pub fn clear(&mut self) {
        self.previous.clear();
        self.previous_seqs.clear();
        self.current.clear();
        self.current_seqs.clear();
        self.current_head = 0;
    }

    #[inline]
    fn current_seqs_slice(&self) -> &[u64] {
        &self.current_seqs[self.current_head..]
    }

    #[inline]
    fn push_current_unchecked(&mut self, event: T) {
        let seq = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.current.push(event);
        self.current_seqs.push(seq);
    }

    #[inline]
    fn compact_current(&mut self) {
        if self.current_head > 0 {
            self.current.drain(..self.current_head);
            self.current_seqs.drain(..self.current_head);
            self.current_head = 0;
        }
    }

    #[inline]
    fn record_accept(&mut self, count: u64) {
        self.accepted_total = self.accepted_total.saturating_add(count);
        self.peak_buffered = self.peak_buffered.max(self.len());
    }

    #[inline]
    fn record_drop(&mut self, count: u64) {
        self.dropped_current = self.dropped_current.saturating_add(count);
        self.dropped_total = self.dropped_total.saturating_add(count);
    }

    fn enforce_capacity_invariant(&mut self) {
        let Some(cap) = self.max_capacity else {
            return;
        };
        self.compact_current();
        if self.current.len() <= cap {
            return;
        }
        let excess = self.current.len() - cap;
        match self.policy {
            EventOverflowPolicy::Unbounded => {}
            EventOverflowPolicy::DropOldest => {
                self.current.drain(..excess);
                self.current_seqs.drain(..excess);
                self.record_drop(excess as u64);
            }
            EventOverflowPolicy::DropNewest => {
                self.current.truncate(cap);
                self.current_seqs.truncate(cap);
                self.record_drop(excess as u64);
            }
        }
    }
}

impl<T> PieParticipant for EventBus<T> {
    fn participant_name(&self) -> &'static str {
        "core_event_bus"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(EventBusPieSnapshot {
            max_capacity: self.max_capacity,
            policy: self.policy,
            next_sequence: self.next_sequence,
            swap_count: self.swap_count,
            pushed_total: self.pushed_total,
            accepted_total: self.accepted_total,
            dropped_current: self.dropped_current,
            dropped_previous: self.dropped_previous,
            dropped_total: self.dropped_total,
            peak_buffered: self.peak_buffered,
        });
    }

    fn reset_pie_state(&mut self) {
        EventBus::reset_pie_state(self);
    }

    fn restore_pie_snapshot(&mut self) {
        self.clear();
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.max_capacity = snapshot.max_capacity;
            self.policy = snapshot.policy;
            self.next_sequence = snapshot.next_sequence;
            self.swap_count = snapshot.swap_count;
            self.pushed_total = snapshot.pushed_total;
            self.accepted_total = snapshot.accepted_total;
            self.dropped_current = snapshot.dropped_current;
            self.dropped_previous = snapshot.dropped_previous;
            self.dropped_total = snapshot.dropped_total;
            self.peak_buffered = snapshot.peak_buffered;
        } else {
            EventBus::reset_pie_state(self);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.telemetry_hash()
    }
}

/// [`EventReaderCursor<T>`] 返回的零分配双缓冲事件只读迭代器。
#[derive(Debug)]
pub struct EventCursorIter<'a, T> {
    previous: std::slice::Iter<'a, T>,
    current: std::slice::Iter<'a, T>,
}

impl<'a, T> EventCursorIter<'a, T> {
    fn empty() -> Self {
        Self {
            previous: [].iter(),
            current: [].iter(),
        }
    }
}

impl<'a, T> Iterator for EventCursorIter<'a, T> {
    type Item = &'a T;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.previous.next().or_else(|| self.current.next())
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.previous.len() + self.current.len();
        (len, Some(len))
    }
}

impl<T> ExactSizeIterator for EventCursorIter<'_, T> {
    #[inline]
    fn len(&self) -> usize {
        self.previous.len() + self.current.len()
    }
}

impl<T> DoubleEndedIterator for EventCursorIter<'_, T> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        self.current
            .next_back()
            .or_else(|| self.previous.next_back())
    }
}

/// [`EventReaderCursor<T>`] 返回的零分配带序列号双缓冲事件迭代器。
#[derive(Debug)]
pub struct EventCursorSeqIter<'a, T> {
    previous_seqs: std::slice::Iter<'a, u64>,
    previous: std::slice::Iter<'a, T>,
    current_seqs: std::slice::Iter<'a, u64>,
    current: std::slice::Iter<'a, T>,
}

impl<'a, T> EventCursorSeqIter<'a, T> {
    fn empty() -> Self {
        Self {
            previous_seqs: [].iter(),
            previous: [].iter(),
            current_seqs: [].iter(),
            current: [].iter(),
        }
    }
}

impl<'a, T> Iterator for EventCursorSeqIter<'a, T> {
    type Item = (u64, &'a T);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if let (Some(&seq), Some(item)) = (self.previous_seqs.next(), self.previous.next()) {
            return Some((seq, item));
        }
        match (self.current_seqs.next(), self.current.next()) {
            (Some(&seq), Some(item)) => Some((seq, item)),
            _ => None,
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.previous.len() + self.current.len();
        (len, Some(len))
    }
}

impl<T> ExactSizeIterator for EventCursorSeqIter<'_, T> {
    #[inline]
    fn len(&self) -> usize {
        self.previous.len() + self.current.len()
    }
}

/// 独立事件消费游标：支持多个消费者按各自节奏无干扰地读取同一 [`EventBus<T>`]。
///
/// 游标内部记录下一个未读确定性序列号 `next_sequence`、累计消费条目 `read_total` 与因跨帧过期
/// 或环形背压淘汰导致的漏读计数 `missed_count`，并可与 [`EventBus<T>`] 一同执行确定性重置。
pub struct EventReaderCursor<T> {
    next_sequence: u64,
    missed_count: u64,
    read_total: u64,
    _marker: PhantomData<fn() -> T>,
}

impl<T> std::fmt::Debug for EventReaderCursor<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventReaderCursor")
            .field("next_sequence", &self.next_sequence)
            .field("missed_count", &self.missed_count)
            .field("read_total", &self.read_total)
            .finish()
    }
}

impl<T> Clone for EventReaderCursor<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for EventReaderCursor<T> {}

impl<T> Default for EventReaderCursor<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> PartialEq for EventReaderCursor<T> {
    fn eq(&self, other: &Self) -> bool {
        self.next_sequence == other.next_sequence
            && self.missed_count == other.missed_count
            && self.read_total == other.read_total
    }
}

impl<T> Eq for EventReaderCursor<T> {}

impl<T> EventReaderCursor<T> {
    /// 创建从序列号 `0` 开始的新游标。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_sequence: 0,
            missed_count: 0,
            read_total: 0,
            _marker: PhantomData,
        }
    }

    /// 创建从指定起始序列号开始的游标。
    #[must_use]
    pub const fn starting_at(next_sequence: u64) -> Self {
        Self {
            next_sequence,
            missed_count: 0,
            read_total: 0,
            _marker: PhantomData,
        }
    }

    /// 返回游标期待读取的下一个事件序列号。
    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// 返回累计因帧过期或环形覆盖未能及时读取的事件数。
    #[must_use]
    pub const fn missed_count(&self) -> u64 {
        self.missed_count
    }

    /// 返回本游标累计成功消费的事件总数。
    #[must_use]
    pub const fn read_total(&self) -> u64 {
        self.read_total
    }

    /// 重置游标至初始零态（用于 PIE 退出回滚或重放重启）。
    pub fn reset(&mut self) {
        self.next_sequence = 0;
        self.missed_count = 0;
        self.read_total = 0;
    }

    /// 计算当前未读且仍在双缓冲窗口内的可读事件数量（不推进游标）。
    #[must_use]
    pub fn len(&self, bus: &EventBus<T>) -> usize {
        let curr_seqs = bus.current_seqs_slice();
        let prev_start = bus
            .previous_seqs
            .partition_point(|&seq| seq < self.next_sequence);
        let curr_start = curr_seqs.partition_point(|&seq| seq < self.next_sequence);
        (bus.previous_seqs.len() - prev_start) + (curr_seqs.len() - curr_start)
    }

    /// 判断当前是否已无未读事件（不推进游标）。
    #[must_use]
    pub fn is_empty(&self, bus: &EventBus<T>) -> bool {
        self.len(bus) == 0
    }

    /// 推进游标并按严格 FIFO 顺序迭代全部未读事件（先 `previous`，后 `current`）。
    pub fn read<'a>(&mut self, bus: &'a EventBus<T>) -> EventCursorIter<'a, T> {
        let (prev_start, curr_start) = self.advance_and_ranges(bus);
        EventCursorIter {
            previous: bus.previous[prev_start..].iter(),
            current: bus.as_slice()[curr_start..].iter(),
        }
    }

    /// 推进游标并按严格 FIFO 顺序迭代全部未读 `(sequence, &event)`。
    pub fn read_with_sequence<'a>(&mut self, bus: &'a EventBus<T>) -> EventCursorSeqIter<'a, T> {
        let (prev_start, curr_start) = self.advance_and_ranges(bus);
        EventCursorSeqIter {
            previous_seqs: bus.previous_seqs[prev_start..].iter(),
            previous: bus.previous[prev_start..].iter(),
            current_seqs: bus.current_seqs_slice()[curr_start..].iter(),
            current: bus.as_slice()[curr_start..].iter(),
        }
    }

    /// 直接从 [`EventRegistry`] 中读取对应类型通道的未读事件（通道未注册时返回空迭代器）。
    pub fn read_from_registry<'a>(&mut self, registry: &'a EventRegistry) -> EventCursorIter<'a, T>
    where
        T: Send + Sync + 'static,
    {
        match registry.bus::<T>() {
            Some(bus) => self.read(bus),
            None => EventCursorIter::empty(),
        }
    }

    /// 直接从 [`EventRegistry`] 中读取对应类型通道的未读 `(sequence, &event)`。
    pub fn read_from_registry_with_sequence<'a>(
        &mut self,
        registry: &'a EventRegistry,
    ) -> EventCursorSeqIter<'a, T>
    where
        T: Send + Sync + 'static,
    {
        match registry.bus::<T>() {
            Some(bus) => self.read_with_sequence(bus),
            None => EventCursorSeqIter::empty(),
        }
    }

    fn advance_and_ranges(&mut self, bus: &EventBus<T>) -> (usize, usize) {
        let curr_seqs = bus.current_seqs_slice();
        let oldest_available = bus
            .previous_seqs
            .first()
            .copied()
            .or_else(|| curr_seqs.first().copied())
            .unwrap_or(bus.next_sequence);

        if self.next_sequence < oldest_available {
            self.missed_count = self
                .missed_count
                .saturating_add(oldest_available - self.next_sequence);
            self.next_sequence = oldest_available;
        }

        let prev_start = bus
            .previous_seqs
            .partition_point(|&seq| seq < self.next_sequence);
        let curr_start = curr_seqs.partition_point(|&seq| seq < self.next_sequence);

        let prev_unread = bus.previous_seqs.len() - prev_start;
        let curr_unread = curr_seqs.len() - curr_start;
        self.read_total = self
            .read_total
            .saturating_add((prev_unread + curr_unread) as u64);

        if curr_start < curr_seqs.len()
            && let Some(&last) = curr_seqs.last()
        {
            self.next_sequence = last.saturating_add(1);
        } else if prev_start < bus.previous_seqs.len()
            && let Some(&last) = bus.previous_seqs.last()
        {
            self.next_sequence = last.saturating_add(1);
        } else {
            self.next_sequence = self.next_sequence.max(bus.next_sequence);
        }

        (prev_start, curr_start)
    }
}

trait AnyEventBus: Any + Send + Sync {
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
    fn swap_buffers(&mut self);
    fn clear(&mut self);
    fn reset_pie_state(&mut self);
    fn capture_pie_snapshot(&mut self);
    fn restore_pie_snapshot(&mut self);
    fn total_len(&self) -> usize;
    fn dropped_total(&self) -> u64;
    fn policy_config(&self) -> (Option<usize>, EventOverflowPolicy);
    fn set_policy_config(&mut self, max_capacity: Option<usize>, policy: EventOverflowPolicy);
    fn telemetry_hash(&self) -> [u8; 32];
}

impl<T: Send + Sync + 'static> AnyEventBus for EventBus<T> {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn swap_buffers(&mut self) {
        EventBus::swap_buffers(self);
    }

    fn clear(&mut self) {
        EventBus::clear(self);
    }

    fn reset_pie_state(&mut self) {
        EventBus::reset_pie_state(self);
    }

    fn capture_pie_snapshot(&mut self) {
        <EventBus<T> as PieParticipant>::capture_pie_snapshot(self);
    }

    fn restore_pie_snapshot(&mut self) {
        <EventBus<T> as PieParticipant>::restore_pie_snapshot(self);
    }

    fn total_len(&self) -> usize {
        EventBus::total_len(self)
    }

    fn dropped_total(&self) -> u64 {
        EventBus::dropped_total(self)
    }

    fn policy_config(&self) -> (Option<usize>, EventOverflowPolicy) {
        (self.max_capacity(), self.overflow_policy())
    }

    fn set_policy_config(&mut self, max_capacity: Option<usize>, policy: EventOverflowPolicy) {
        EventBus::set_overflow_policy(self, max_capacity, policy);
    }

    fn telemetry_hash(&self) -> [u8; 32] {
        EventBus::telemetry_hash(self)
    }
}

/// 按事件类型托管全部 [`EventBus<T>`] 的统一注册表（零 `HashMap`）。
///
/// 实现 [`PieParticipant`] 契约：进入 PIE 前捕获已注册通道集合、各通道序列号/遥测与背压策略快照，
/// 退出 PIE 时彻底清空试玩事件、归零溢出遥测并裁剪试玩期临时注册通道，保证零残留。
#[derive(Default)]
pub struct EventRegistry {
    buses: BTreeMap<TypeId, Box<dyn AnyEventBus>>,
    pie_snapshot: Option<BTreeMap<TypeId, (Option<usize>, EventOverflowPolicy)>>,
}

impl std::fmt::Debug for EventRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventRegistry")
            .field("channels", &self.buses.len())
            .field("total_buffered", &self.total_buffered())
            .field("total_dropped", &self.total_dropped())
            .finish()
    }
}

impl EventRegistry {
    /// 创建空事件注册表。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buses: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// 显式注册某种事件类型的双缓冲通道（重复注册幂等）。
    pub fn register<T: Send + Sync + 'static>(&mut self) {
        self.buses
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Box::new(EventBus::<T>::new()));
    }

    /// 注册或更新指定事件类型的容量上限与溢出策略。
    pub fn register_with_policy<T: Send + Sync + 'static>(
        &mut self,
        max_capacity: Option<usize>,
        policy: EventOverflowPolicy,
    ) {
        self.bus_mut::<T>()
            .set_overflow_policy(max_capacity, policy);
    }

    /// 发送一条类型化事件；若对应通道尚未注册则自动创建。
    pub fn send<T: Send + Sync + 'static>(&mut self, event: T) {
        self.bus_mut::<T>().send(event);
    }

    /// 获取指定类型事件总线的只读引用（未注册时返回 `None`）。
    #[must_use]
    pub fn bus<T: Send + Sync + 'static>(&self) -> Option<&EventBus<T>> {
        self.buses
            .get(&TypeId::of::<T>())
            .and_then(|boxed| boxed.as_any().downcast_ref::<EventBus<T>>())
    }

    /// 获取指定类型事件总线的可变引用；若未注册则自动创建。
    pub fn bus_mut<T: Send + Sync + 'static>(&mut self) -> &mut EventBus<T> {
        let entry = self
            .buses
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Box::new(EventBus::<T>::new()));
        entry
            .as_any_mut()
            .downcast_mut::<EventBus<T>>()
            .unwrap_or_else(|| unreachable!("event bus type mismatch for exact TypeId key"))
    }

    /// 便捷读取指定类型事件的全部未过期条目（若未注册则返回空列表）。
    #[must_use]
    pub fn read<T: Send + Sync + 'static>(&self) -> Vec<&T> {
        self.bus::<T>()
            .map(|bus| bus.read().collect())
            .unwrap_or_default()
    }

    /// 查询指定类型事件通道的遥测快照（未注册时返回 `None`）。
    #[must_use]
    pub fn telemetry<T: Send + Sync + 'static>(&self) -> Option<EventBusTelemetry> {
        self.bus::<T>().map(EventBus::telemetry)
    }

    /// 计算指定类型事件通道的完整载荷与遥测确定性 `BLAKE3` 哈希（未注册时返回 `None`）。
    #[must_use]
    pub fn state_hash_of<T, F>(&self, hash_item: F) -> Option<[u8; 32]>
    where
        T: Send + Sync + 'static,
        F: FnMut(&mut Blake3Hasher, &T),
    {
        self.bus::<T>().map(|bus| bus.state_hash_with(hash_item))
    }

    /// 返回当前已注册的事件通道数量。
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.buses.len()
    }

    /// 返回全部已注册通道中双缓冲事件总数。
    #[must_use]
    pub fn total_buffered(&self) -> usize {
        self.buses.values().map(|bus| bus.total_len()).sum()
    }

    /// 返回全部已注册通道累计因背压丢弃的事件总数。
    #[must_use]
    pub fn total_dropped(&self) -> u64 {
        self.buses
            .values()
            .fold(0_u64, |acc, bus| acc.saturating_add(bus.dropped_total()))
    }

    /// 对所有已注册事件通道统一执行双缓冲翻转（通常在每帧结束时由 `EngineApp` 调用）。
    pub fn swap_all(&mut self) {
        for bus in self.buses.values_mut() {
            bus.swap_buffers();
        }
    }

    /// 对所有已注册事件通道统一执行帧切换翻转（[`Self::swap_all`] 的语义别名）。
    pub fn update(&mut self) {
        self.swap_all();
    }

    /// 清空全部已注册事件通道的缓冲事件（保留累计遥测历史）。
    pub fn clear_all(&mut self) {
        for bus in self.buses.values_mut() {
            bus.clear();
        }
    }

    /// 对全部已注册事件通道执行 PIE 退出零残留复位（清空双缓冲并归零全部遥测与序列号）。
    pub fn reset_all_pie(&mut self) {
        for bus in self.buses.values_mut() {
            bus.reset_pie_state();
        }
    }
}

impl PieParticipant for EventRegistry {
    fn participant_name(&self) -> &'static str {
        "core_events"
    }

    fn capture_pie_snapshot(&mut self) {
        let mut snapshot = BTreeMap::new();
        for (&type_id, bus) in &mut self.buses {
            bus.capture_pie_snapshot();
            snapshot.insert(type_id, bus.policy_config());
        }
        self.pie_snapshot = Some(snapshot);
    }

    fn reset_pie_state(&mut self) {
        self.reset_all_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.buses
                .retain(|type_id, _| snapshot.contains_key(type_id));
            for (type_id, (max_capacity, policy)) in snapshot {
                if let Some(bus) = self.buses.get_mut(&type_id) {
                    bus.restore_pie_snapshot();
                    bus.set_policy_config(max_capacity, policy);
                }
            }
        } else {
            self.reset_all_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.buses.len() as u64);
        for bus in self.buses.values() {
            hasher.write_bytes(&bus.telemetry_hash());
        }
        hasher.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::{EventBus, EventOverflowPolicy, EventQueue, EventReaderCursor, EventRegistry};
    use crate::pie::PieParticipant;

    #[test]
    fn event_bus_preserves_fifo_order_and_double_buffering() {
        let mut bus = EventBus::new();
        bus.push(1_u32);
        bus.extend([2, 3]);
        assert_eq!(bus.len(), 3);
        assert_eq!(bus.as_slice(), &[1, 2, 3]);
        assert_eq!(bus.next_sequence(), 3);
        assert_eq!(bus.swap_count(), 0);

        bus.swap_buffers();
        assert!(bus.is_empty());
        assert_eq!(bus.swap_count(), 1);
        assert_eq!(bus.previous_slice(), &[1, 2, 3]);
        bus.send(4);
        let all: Vec<u32> = bus.read().copied().collect();
        assert_eq!(all, vec![1, 2, 3, 4]);

        bus.update();
        assert_eq!(bus.swap_count(), 2);
        let after_second_swap: Vec<u32> = bus.read().copied().collect();
        assert_eq!(after_second_swap, vec![4]);

        bus.push(5);
        assert_eq!(bus.drain_all(), vec![5]);
        assert!(bus.is_empty());
    }

    #[test]
    fn event_reader_cursors_consume_independently_and_track_missed_events() {
        let mut queue: EventQueue<u32> = EventQueue::new();
        let mut fast = queue.cursor();
        let mut delayed = EventReaderCursor::new();
        let mut lagging = EventReaderCursor::new();

        queue.extend([10, 20, 30]);
        assert_eq!(fast.len(&queue), 3);
        let fast_f0: Vec<(u64, u32)> = fast
            .read_with_sequence(&queue)
            .map(|(seq, &val)| (seq, val))
            .collect();
        assert_eq!(fast_f0, vec![(0, 10), (1, 20), (2, 30)]);
        assert!(fast.is_empty(&queue));

        queue.swap_buffers();
        queue.extend([40, 50]);

        let fast_f1: Vec<u32> = fast.read(&queue).copied().collect();
        assert_eq!(fast_f1, vec![40, 50]);
        assert_eq!(fast.missed_count(), 0);
        assert_eq!(fast.read_total(), 5);

        // delayed 晚一帧读取仍可完整收到两帧的全部 5 条事件。
        let delayed_f1: Vec<u32> = delayed.read(&queue).copied().collect();
        assert_eq!(delayed_f1, vec![10, 20, 30, 40, 50]);
        assert_eq!(delayed.missed_count(), 0);
        assert_eq!(delayed.read_total(), 5);

        // 再次翻转后，第 0 帧事件过期，lagging 游标精确统计 3 条漏读。
        queue.swap_buffers();
        let lagging_f2: Vec<u32> = lagging.read(&queue).copied().collect();
        assert_eq!(lagging_f2, vec![40, 50]);
        assert_eq!(lagging.missed_count(), 3);
        assert_eq!(lagging.read_total(), 2);
    }

    #[test]
    fn event_bus_ring_and_backpressure_policies_track_telemetry_deterministically() {
        let mut ring = EventBus::with_ring_capacity(3);
        ring.extend([10_u32, 20, 30, 40, 50]);
        assert_eq!(ring.as_slice(), &[30, 40, 50]);
        let t = ring.telemetry();
        assert_eq!(t.pushed_total, 5);
        assert_eq!(t.accepted_total, 5);
        assert_eq!(t.dropped_current, 2);
        assert_eq!(t.dropped_total, 2);
        assert_eq!(t.peak_buffered, 3);
        assert_eq!(t.max_capacity, Some(3));
        assert_eq!(t.policy, EventOverflowPolicy::DropOldest);

        ring.swap_buffers();
        assert_eq!(ring.telemetry().dropped_current, 0);
        assert_eq!(ring.telemetry().dropped_previous, 2);
        assert_eq!(ring.telemetry().dropped_total, 2);

        let mut bp = EventBus::with_backpressure_capacity(2);
        bp.push(1_u32);
        bp.push(2);
        bp.push(3);
        bp.extend([4, 5]);
        assert_eq!(bp.as_slice(), &[1, 2]);
        let bp_t = bp.telemetry();
        assert_eq!(bp_t.pushed_total, 5);
        assert_eq!(bp_t.accepted_total, 2);
        assert_eq!(bp_t.dropped_current, 3);
        assert_eq!(bp_t.dropped_total, 3);
        assert_eq!(bp_t.peak_buffered, 2);
    }

    #[test]
    fn event_bus_handles_zero_capacity_and_dynamic_shrink_without_panic() {
        let mut zero_bus = EventBus::with_ring_capacity(0);
        zero_bus.push(1_u32);
        zero_bus.extend([2, 3, 4]);
        assert!(zero_bus.is_all_empty());
        assert_eq!(zero_bus.dropped_current(), 4);
        assert_eq!(zero_bus.dropped_total(), 4);

        let mut dynamic = EventBus::new();
        dynamic.extend([1_u32, 2, 3, 4, 5]);
        dynamic.set_overflow_policy(Some(2), EventOverflowPolicy::DropOldest);
        assert_eq!(dynamic.as_slice(), &[4, 5]);
        assert_eq!(dynamic.dropped_total(), 3);

        dynamic.set_overflow_policy(Some(1), EventOverflowPolicy::DropNewest);
        assert_eq!(dynamic.as_slice(), &[4]);
        assert_eq!(dynamic.dropped_total(), 4);
    }

    #[test]
    fn event_bus_and_registry_pie_participant_restore_exact_state_hash() {
        let mut single = EventBus::<u32>::with_ring_capacity(8);
        let single_baseline = single.state_hash();
        single.capture_pie_snapshot();
        single.extend(0..32);
        single.swap_buffers();
        single.set_overflow_policy(Some(2), EventOverflowPolicy::DropNewest);
        assert_ne!(single.state_hash(), single_baseline);

        single.reset_pie_state();
        single.restore_pie_snapshot();
        assert_eq!(single.participant_name(), "core_event_bus");
        assert_eq!(single.state_hash(), single_baseline);
        assert_eq!(single.max_capacity(), Some(8));
        assert_eq!(single.overflow_policy(), EventOverflowPolicy::DropOldest);
        assert_eq!(single.next_sequence(), 0);
        assert_eq!(single.swap_count(), 0);

        let mut reg = EventRegistry::new();
        reg.register_with_policy::<i32>(Some(4), EventOverflowPolicy::DropOldest);
        let pre_pie_hash = reg.state_hash();
        reg.capture_pie_snapshot();

        // 试玩期突发写入、修改策略并动态新增临时通道。
        reg.bus_mut::<i32>().extend(0..10);
        reg.swap_all();
        reg.register_with_policy::<i32>(Some(2), EventOverflowPolicy::DropNewest);
        reg.send("transient_pie_event");
        assert_eq!(reg.channel_count(), 2);
        assert!(reg.total_dropped() > 0);
        assert_ne!(reg.state_hash(), pre_pie_hash);

        reg.reset_pie_state();
        reg.restore_pie_snapshot();

        assert_eq!(reg.participant_name(), "core_events");
        assert_eq!(reg.channel_count(), 1);
        assert_eq!(reg.total_buffered(), 0);
        assert_eq!(reg.total_dropped(), 0);
        assert!(reg.bus::<&str>().is_none());
        let i32_bus = reg.bus::<i32>().expect("baseline i32 channel preserved");
        assert_eq!(i32_bus.max_capacity(), Some(4));
        assert_eq!(i32_bus.overflow_policy(), EventOverflowPolicy::DropOldest);
        assert_eq!(i32_bus.next_sequence(), 0);
        assert_eq!(i32_bus.swap_count(), 0);
        assert_eq!(reg.state_hash(), pre_pie_hash);
    }
}

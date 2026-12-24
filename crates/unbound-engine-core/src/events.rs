//! 双缓冲类型化内存事件总线与统一事件注册表（零 `HashMap`）。

use std::any::{Any, TypeId};
use std::collections::BTreeMap;

/// 双缓冲顺序事件队列，用于在仿真步与跨阶段消费子系统之间确定性传递事件。
///
/// - 写入始终进入 `current` 缓冲区；
/// - 调用 [`Self::swap_buffers`] 会清空旧 `previous` 并将 `current` 翻转为新的 `previous`，
///   使跨帧/跨阶段（例如 `FixedUpdate` -> `Update` / `RenderExtract`）消费者均能无遗漏读取；
/// - 保留 `push`/`extend`/`as_slice`/`drain_all`/`clear` 兼容旧接口。
#[derive(Debug)]
pub struct EventBus<T> {
    previous: Vec<T>,
    current: Vec<T>,
}

impl<T> Default for EventBus<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> EventBus<T> {
    /// 创建空双缓冲事件总线。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            previous: Vec::new(),
            current: Vec::new(),
        }
    }

    /// 推入一条事件至当前缓冲区。
    pub fn push(&mut self, event: T) {
        self.current.push(event);
    }

    /// 发送一条事件（[`Self::push`] 的语义别名）。
    pub fn send(&mut self, event: T) {
        self.push(event);
    }

    /// 批量推入多条事件至当前缓冲区。
    pub fn extend<I>(&mut self, events: I)
    where
        I: IntoIterator<Item = T>,
    {
        self.current.extend(events);
    }

    /// 返回当前缓冲区中尚未翻转的事件数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.current.len()
    }

    /// 返回双缓冲（上一帧保留 + 当前帧写入）累计事件总数。
    #[must_use]
    pub fn total_len(&self) -> usize {
        self.previous.len() + self.current.len()
    }

    /// 判断当前缓冲区是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.current.is_empty()
    }

    /// 判断双缓冲是否全部为空。
    #[must_use]
    pub fn is_all_empty(&self) -> bool {
        self.previous.is_empty() && self.current.is_empty()
    }

    /// 以只读切片查看当前缓冲区中的事件。
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.current
    }

    /// 以只读切片查看上一轮翻转保留的事件。
    #[must_use]
    pub fn previous_slice(&self) -> &[T] {
        &self.previous
    }

    /// 按严格 FIFO 顺序迭代全部可读事件（先 `previous`，后 `current`）。
    pub fn read(&self) -> impl Iterator<Item = &T> {
        self.previous.iter().chain(self.current.iter())
    }

    /// 翻转双缓冲：清空过期 `previous`，将 `current` 提升为 `previous` 并保留堆容量。
    pub fn swap_buffers(&mut self) {
        self.previous.clear();
        std::mem::swap(&mut self.previous, &mut self.current);
    }

    /// 取出当前缓冲区中的全部事件并清空当前缓冲区（保留容量）。
    pub fn drain_all(&mut self) -> Vec<T> {
        let mut out = Vec::with_capacity(self.current.len());
        out.append(&mut self.current);
        out
    }

    /// 清空双缓冲全部事件（保留容量）。
    pub fn clear(&mut self) {
        self.previous.clear();
        self.current.clear();
    }
}

trait AnyEventBus: Any + Send + Sync {
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
    fn swap_buffers(&mut self);
    fn clear(&mut self);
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
}

/// 按事件类型托管全部 [`EventBus<T>`] 的统一注册表（零 `HashMap`）。
#[derive(Default)]
pub struct EventRegistry {
    buses: BTreeMap<TypeId, Box<dyn AnyEventBus>>,
}

impl std::fmt::Debug for EventRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventRegistry")
            .field("channels", &self.buses.len())
            .finish()
    }
}

impl EventRegistry {
    /// 创建空事件注册表。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buses: BTreeMap::new(),
        }
    }

    /// 显式注册某种事件类型的双缓冲通道（重复注册幂等）。
    pub fn register<T: Send + Sync + 'static>(&mut self) {
        self.buses
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Box::new(EventBus::<T>::new()));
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

    /// 便捷读取指定类型事件的全部未过期条目（若未注册则返回空切片组合）。
    pub fn read<T: Send + Sync + 'static>(&self) -> Vec<&T> {
        self.bus::<T>()
            .map(|bus| bus.read().collect())
            .unwrap_or_default()
    }

    /// 对所有已注册事件通道统一执行双缓冲翻转（通常在每帧结束时由 `EngineApp` 调用）。
    pub fn swap_all(&mut self) {
        for bus in self.buses.values_mut() {
            bus.swap_buffers();
        }
    }

    /// 清空全部已注册事件通道。
    pub fn clear_all(&mut self) {
        for bus in self.buses.values_mut() {
            bus.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EventBus, EventRegistry};

    #[test]
    fn event_bus_preserves_fifo_order_and_double_buffering() {
        let mut bus = EventBus::new();
        bus.push(1_u32);
        bus.extend([2, 3]);
        assert_eq!(bus.len(), 3);
        assert_eq!(bus.as_slice(), &[1, 2, 3]);

        bus.swap_buffers();
        assert!(bus.is_empty());
        assert_eq!(bus.previous_slice(), &[1, 2, 3]);
        bus.send(4);
        let all: Vec<u32> = bus.read().copied().collect();
        assert_eq!(all, vec![1, 2, 3, 4]);

        bus.swap_buffers();
        let after_second_swap: Vec<u32> = bus.read().copied().collect();
        assert_eq!(after_second_swap, vec![4]);

        bus.push(5);
        assert_eq!(bus.drain_all(), vec![5]);
        assert!(bus.is_empty());
    }

    #[test]
    fn event_registry_manages_typed_channels() {
        let mut reg = EventRegistry::new();
        reg.send(10_i32);
        reg.send("spawned");
        assert_eq!(reg.read::<i32>(), vec![&10]);
        assert_eq!(reg.read::<&str>(), vec![&"spawned"]);

        reg.swap_all();
        assert_eq!(reg.read::<i32>(), vec![&10]);
        reg.swap_all();
        assert!(reg.read::<i32>().is_empty());
    }
}

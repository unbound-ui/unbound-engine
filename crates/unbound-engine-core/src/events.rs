//! 泛型内存事件总线，用于在仿真步与消费子系统之间解耦传递事件。

/// 顺序缓存的泛型事件总线。
#[derive(Debug)]
pub struct EventBus<T> {
    queue: Vec<T>,
}

impl<T> Default for EventBus<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> EventBus<T> {
    /// 创建空事件总线。
    #[must_use]
    pub const fn new() -> Self {
        Self { queue: Vec::new() }
    }

    /// 推入一条事件。
    pub fn push(&mut self, event: T) {
        self.queue.push(event);
    }

    /// 批量推入多条事件。
    pub fn extend<I>(&mut self, events: I)
    where
        I: IntoIterator<Item = T>,
    {
        self.queue.extend(events);
    }

    /// 返回当前待消费事件数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// 判断事件总线是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// 以只读切片查看尚未消费的事件。
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.queue
    }

    /// 取出全部事件并清空内部队列（保留容量）。
    pub fn drain_all(&mut self) -> Vec<T> {
        let mut out = Vec::with_capacity(self.queue.len());
        out.append(&mut self.queue);
        out
    }

    /// 清空全部未消费事件。
    pub fn clear(&mut self) {
        self.queue.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::EventBus;

    #[test]
    fn event_bus_preserves_fifo_order_and_clears_on_drain() {
        let mut bus = EventBus::new();
        bus.push(1_u32);
        bus.extend([2, 3]);
        assert_eq!(bus.len(), 3);
        assert_eq!(bus.as_slice(), &[1, 2, 3]);
        assert_eq!(bus.drain_all(), vec![1, 2, 3]);
        assert!(bus.is_empty());
    }
}

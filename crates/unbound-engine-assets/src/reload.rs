//! 热重载事件契约与确定性防抖/半写退避重试队列。
//!
//! 全模块使用逻辑毫秒时钟（`u64`）驱动防抖窗口与 `50/100/200ms` 阶梯退避重试，
//! 零墙钟时间依赖，满足纯 CPU 无头确定性回归测试与 PIE 退出清理契约。

use std::collections::BTreeMap;

use crate::error::AssetError;
use crate::uid::{AssetKind, AssetUid, normalize_asset_path};

/// 默认热重载防抖合并窗口（毫秒，落在 100–200ms 工程推荐区间）。
pub const DEFAULT_RELOAD_DEBOUNCE_MS: u64 = 150;

/// 默认热重载半写退避重试间隔序列（毫秒）：`50ms -> 100ms -> 200ms`，最多重试 3 次。
pub const DEFAULT_RELOAD_RETRY_BACKOFF_MS: [u64; 3] = [50, 100, 200];

/// 资产热重载成功广播事件（可发布至 `unbound_engine_core::EventBus<AssetReloaded>`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetReloaded {
    /// 重载完成的资产稳定 [`AssetUid`]。
    pub uid: AssetUid,
    /// 资产分类。
    pub kind: AssetKind,
    /// 当前规范化相对路径。
    pub path: String,
    /// 严格单调递增的新版本号。
    pub new_version: u64,
}

/// 资产热重载失败广播事件（坏资产保旧：保留上一份有效数据且不递增版本号）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetReloadFailed {
    /// 重载失败的资产稳定 [`AssetUid`]。
    pub uid: AssetUid,
    /// 当前规范化相对路径。
    pub path: String,
    /// 保留的上一份有效版本号（未加载过时为 `0`）。
    pub kept_version: u64,
    /// 结构化错误原因。
    pub error: AssetError,
}

/// 单次调用 [`crate::server::AssetServer::process_reloads`] 的汇总结果。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReloadReport {
    /// 成功重载并递增版本号的事件列表。
    pub reloaded: Vec<AssetReloaded>,
    /// 重试耗尽后最终失败并触发保旧机制的事件列表。
    pub failed: Vec<AssetReloadFailed>,
    /// 因 `BLAKE3` 内容哈希未变化而被跳过的路径数。
    pub skipped_unchanged: usize,
    /// 因半写/临时解析失败而被排入阶梯退避重试队列的路径数。
    pub retries_scheduled: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingReload {
    due_ms: u64,
    retry_count: usize,
}

/// 基于确定性逻辑时间戳的热重载防抖合并与半写退避重试队列。
///
/// 同一路径在防抖窗口内多次保存仅保留最新到期时间；首次解析或读取失败时，
/// 按阶梯退避序列（默认 `50/100/200ms`）调度重试，到期后按字典序稳定弹出。
#[derive(Debug, Clone)]
pub struct ReloadDebounceQueue {
    debounce_ms: u64,
    retry_backoff_ms: Vec<u64>,
    pending: BTreeMap<String, PendingReload>,
}

impl Default for ReloadDebounceQueue {
    fn default() -> Self {
        Self::new(DEFAULT_RELOAD_DEBOUNCE_MS)
    }
}

impl ReloadDebounceQueue {
    /// 使用指定防抖窗口（毫秒）与默认 `50/100/200ms` 重试序列构造队列。
    #[must_use]
    pub fn new(debounce_ms: u64) -> Self {
        Self::with_retry_backoff(debounce_ms, DEFAULT_RELOAD_RETRY_BACKOFF_MS.to_vec())
    }

    /// 使用自定义防抖窗口与阶梯退避重试间隔序列（毫秒）构造队列。
    #[must_use]
    pub fn with_retry_backoff(debounce_ms: u64, retry_backoff_ms: Vec<u64>) -> Self {
        Self {
            debounce_ms,
            retry_backoff_ms,
            pending: BTreeMap::new(),
        }
    }

    /// 返回当前防抖窗口毫秒数。
    #[must_use]
    pub const fn debounce_ms(&self) -> u64 {
        self.debounce_ms
    }

    /// 更新防抖窗口时长（毫秒），保留当前重试退避配置。
    pub fn set_debounce_ms(&mut self, debounce_ms: u64) {
        self.debounce_ms = debounce_ms;
    }

    /// 返回当前半写退避重试间隔序列（毫秒）。
    #[must_use]
    pub fn retry_backoff_ms(&self) -> &[u64] {
        &self.retry_backoff_ms
    }

    /// 更新半写退避重试间隔序列（传空切片可关闭重试）。
    pub fn set_retry_backoff_ms(&mut self, retry_backoff_ms: Vec<u64>) {
        self.retry_backoff_ms = retry_backoff_ms;
    }

    /// 记录一次路径变更，并重置该路径的重试计数与防抖到期时间戳。
    pub fn enqueue(&mut self, raw_path: &str, now_ms: u64) {
        let key = normalize_asset_path(raw_path).unwrap_or_else(|_| raw_path.to_owned());
        let due_ms = now_ms.saturating_add(self.debounce_ms);
        self.pending.insert(
            key,
            PendingReload {
                due_ms,
                retry_count: 0,
            },
        );
    }

    /// 按阶梯退避序列为失败路径调度下一次重试。
    ///
    /// 若仍有剩余重试预算，返回新排定的逻辑到期时间戳 `Some(due_ms)`；
    /// 若已耗尽全部重试次数，返回 `None`。
    pub fn schedule_retry(
        &mut self,
        raw_path: &str,
        now_ms: u64,
        completed_retries: usize,
    ) -> Option<u64> {
        let delay_ms = self.retry_backoff_ms.get(completed_retries).copied()?;
        let key = normalize_asset_path(raw_path).unwrap_or_else(|_| raw_path.to_owned());
        let due_ms = now_ms.saturating_add(delay_ms);
        self.pending.insert(
            key,
            PendingReload {
                due_ms,
                retry_count: completed_retries + 1,
            },
        );
        Some(due_ms)
    }

    /// 弹出所有在 `now_ms` 时刻已到期的规范化路径（按字典序稳定排序）。
    #[must_use]
    pub fn drain_ready(&mut self, now_ms: u64) -> Vec<String> {
        self.drain_ready_with_attempts(now_ms)
            .into_iter()
            .map(|(path, _)| path)
            .collect()
    }

    /// 弹出所有在 `now_ms` 时刻已到期的 `(规范化路径, 已完成重试次数)`。
    #[must_use]
    pub(crate) fn drain_ready_with_attempts(&mut self, now_ms: u64) -> Vec<(String, usize)> {
        let ready: Vec<(String, usize)> = self
            .pending
            .iter()
            .filter_map(|(path, entry)| {
                if entry.due_ms <= now_ms {
                    Some((path.clone(), entry.retry_count))
                } else {
                    None
                }
            })
            .collect();
        for (path, _) in &ready {
            self.pending.remove(path);
        }
        ready
    }

    /// 返回当前仍在等待（含初次防抖与退避重试）的路径总数。
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// 返回当前处于半写退避重试等待中的路径数量。
    #[must_use]
    pub fn pending_retry_len(&self) -> usize {
        self.pending
            .values()
            .filter(|entry| entry.retry_count > 0)
            .count()
    }

    /// 清空全部待处理热重载与重试条目（用于 PIE 退出清理）。
    pub fn clear(&mut self) {
        self.pending.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_RELOAD_RETRY_BACKOFF_MS, ReloadDebounceQueue};

    #[test]
    fn debounce_coalesces_burst_writes_deterministically() {
        let mut queue = ReloadDebounceQueue::new(150);
        queue.enqueue("scenes/level.scene.ron", 10);
        queue.enqueue("scenes/level.scene.ron", 30);
        queue.enqueue("scenes/level.scene.ron", 50);

        assert!(queue.drain_ready(199).is_empty());
        assert_eq!(queue.pending_len(), 1);
        assert_eq!(queue.pending_retry_len(), 0);

        let ready = queue.drain_ready(200);
        assert_eq!(ready, vec![String::from("scenes/level.scene.ron")]);
        assert_eq!(queue.pending_len(), 0);
    }

    #[test]
    fn retry_backoff_follows_50_100_200_ms_and_clears_on_pie_exit() {
        let mut queue = ReloadDebounceQueue::new(100);
        assert_eq!(queue.retry_backoff_ms(), &DEFAULT_RELOAD_RETRY_BACKOFF_MS);

        assert_eq!(
            queue.schedule_retry("scenes/arena.scene.ron", 400, 0),
            Some(450)
        );
        assert_eq!(queue.pending_len(), 1);
        assert_eq!(queue.pending_retry_len(), 1);
        assert!(queue.drain_ready_with_attempts(449).is_empty());
        assert_eq!(
            queue.drain_ready_with_attempts(450),
            vec![(String::from("scenes/arena.scene.ron"), 1)]
        );

        assert_eq!(
            queue.schedule_retry("scenes/arena.scene.ron", 450, 1),
            Some(550)
        );
        assert!(queue.drain_ready_with_attempts(549).is_empty());
        assert_eq!(
            queue.drain_ready_with_attempts(550),
            vec![(String::from("scenes/arena.scene.ron"), 2)]
        );

        assert_eq!(
            queue.schedule_retry("scenes/arena.scene.ron", 550, 2),
            Some(750)
        );
        assert!(queue.drain_ready_with_attempts(749).is_empty());
        assert_eq!(
            queue.drain_ready_with_attempts(750),
            vec![(String::from("scenes/arena.scene.ron"), 3)]
        );

        // 第 3 次重试完成后预算耗尽，不再继续排期。
        assert_eq!(queue.schedule_retry("scenes/arena.scene.ron", 750, 3), None);

        // PIE 退出清理必须同时清空待防抖与待重试条目。
        queue.enqueue("scenes/a.scene.ron", 1000);
        queue.schedule_retry("scenes/b.scene.ron", 1000, 0);
        assert_eq!(queue.pending_len(), 2);
        assert_eq!(queue.pending_retry_len(), 1);
        queue.clear();
        assert_eq!(queue.pending_len(), 0);
        assert_eq!(queue.pending_retry_len(), 0);
        assert!(queue.drain_ready(u64::MAX).is_empty());
    }
}

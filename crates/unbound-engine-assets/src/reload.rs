//! 热重载事件契约与确定性防抖队列。
//!
//! 全模块使用逻辑毫秒时钟（`u64`）驱动防抖窗口，零墙钟时间依赖，
//! 满足纯 CPU 无头确定性回归测试与 PIE 退出清理契约。

use std::collections::BTreeMap;

use crate::error::AssetError;
use crate::uid::{AssetKind, AssetUid, normalize_asset_path};

/// 默认热重载防抖合并窗口（毫秒，落在 100–200ms 工程推荐区间）。
pub const DEFAULT_RELOAD_DEBOUNCE_MS: u64 = 150;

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
    /// 重载失败并触发保旧机制的事件列表。
    pub failed: Vec<AssetReloadFailed>,
    /// 因 `BLAKE3` 内容哈希未变化而被跳过的路径数。
    pub skipped_unchanged: usize,
}

/// 基于确定性逻辑时间戳的热重载防抖合并队列。
///
/// 同一路径在防抖窗口内多次保存仅保留最新到期时间，到期后按字典序稳定弹出。
#[derive(Debug, Clone)]
pub struct ReloadDebounceQueue {
    debounce_ms: u64,
    pending_due_ms: BTreeMap<String, u64>,
}

impl Default for ReloadDebounceQueue {
    fn default() -> Self {
        Self::new(DEFAULT_RELOAD_DEBOUNCE_MS)
    }
}

impl ReloadDebounceQueue {
    /// 使用指定防抖窗口（毫秒）构造队列。
    #[must_use]
    pub const fn new(debounce_ms: u64) -> Self {
        Self {
            debounce_ms,
            pending_due_ms: BTreeMap::new(),
        }
    }

    /// 返回当前防抖窗口毫秒数。
    #[must_use]
    pub const fn debounce_ms(&self) -> u64 {
        self.debounce_ms
    }

    /// 记录一次路径变更，并刷新该路径的防抖到期时间戳。
    pub fn enqueue(&mut self, raw_path: &str, now_ms: u64) {
        let key = normalize_asset_path(raw_path).unwrap_or_else(|_| raw_path.to_owned());
        let due = now_ms.saturating_add(self.debounce_ms);
        self.pending_due_ms.insert(key, due);
    }

    /// 弹出所有在 `now_ms` 时刻已过防抖窗口的规范化路径（按字典序稳定排序）。
    #[must_use]
    pub fn drain_ready(&mut self, now_ms: u64) -> Vec<String> {
        let ready: Vec<String> = self
            .pending_due_ms
            .iter()
            .filter_map(|(path, &due)| {
                if due <= now_ms {
                    Some(path.clone())
                } else {
                    None
                }
            })
            .collect();
        for path in &ready {
            self.pending_due_ms.remove(path);
        }
        ready
    }

    /// 返回当前仍在防抖等待中的路径数量。
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending_due_ms.len()
    }

    /// 清空全部待处理热重载条目（用于 PIE 退出清理）。
    pub fn clear(&mut self) {
        self.pending_due_ms.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::ReloadDebounceQueue;

    #[test]
    fn debounce_coalesces_burst_writes_deterministically() {
        let mut queue = ReloadDebounceQueue::new(150);
        queue.enqueue("scenes/level.scene.ron", 10);
        queue.enqueue("scenes/level.scene.ron", 30);
        queue.enqueue("scenes/level.scene.ron", 50);

        assert!(queue.drain_ready(199).is_empty());
        assert_eq!(queue.pending_len(), 1);

        let ready = queue.drain_ready(200);
        assert_eq!(ready, vec![String::from("scenes/level.scene.ron")]);
        assert_eq!(queue.pending_len(), 0);
    }
}

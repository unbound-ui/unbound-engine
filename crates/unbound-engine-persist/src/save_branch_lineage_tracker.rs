//! 确定性多分支存档谱系树与孤儿裁剪账本（Save Branch Lineage Tracker）。
//!
//! 本模块以纯整数、哈希字节数组与 `BTreeMap` / `BTreeSet` 维护有向无环存档谱系森林：
//! - 支持多分支提交（`commit_save`）、分支分叉（`fork_branch`）、节点钉选保护（`set_pinned`）与分支头移除（`delete_branch_head`）。
//! - 支持带步数上限保护的祖先链回溯（`ancestry_chain`）与最近公共祖先查询（`lowest_common_ancestor`）。
//! - 支持从活跃分支头与钉选节点反向标记可达集合的安全孤儿裁剪（`prune_unreachable`），字节回收使用饱和算术。
//! - 提供域隔离 BLAKE3 `state_hash()` 与 `PieParticipant` 零残留支持。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

/// `SaveBranchLineageTracker::state_hash()` 使用的 BLAKE3 域隔离前缀。
pub const SAVE_BRANCH_LINEAGE_TRACKER_STATE_DOMAIN: &[u8] =
    b"unbound.persist.save_branch_lineage_tracker.v1";

/// 存档谱系节点唯一标识（单调递增分配）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SaveNodeId(pub u64);

/// 存档分支唯一标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SaveBranchId(pub u64);

/// 单个存档谱系节点的不可变元数据与钉选状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveLineageNode {
    pub node_id: SaveNodeId,
    pub parent_id: Option<SaveNodeId>,
    pub branch_id: SaveBranchId,
    pub generation: u64,
    pub payload_hash: [u8; 32],
    pub payload_bytes: u64,
    pub pinned: bool,
}

/// 孤儿节点裁剪执行报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineagePruneReport {
    /// 被回收的不可达孤儿节点 ID 列表（严格按 `SaveNodeId` 升序排列）。
    pub pruned_nodes: Vec<SaveNodeId>,
    /// 本次裁剪回收的总字节数（使用 `u64::saturating_add` 饱和累加）。
    pub reclaimed_bytes: u64,
    /// 裁剪完成后仍保留在谱系树中的节点总数。
    pub remaining_nodes: usize,
}

/// 存档谱系树操作错误类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LineageError {
    /// 提交存档时指定的父节点不存在。
    ParentNotFound(SaveNodeId),
    /// 查询或操作的谱系节点不存在。
    NodeNotFound(SaveNodeId),
    /// 分叉目标分支标识已存在活跃分支头。
    BranchAlreadyExists(SaveBranchId),
    /// 节点 ID 分配器已达 `u64::MAX` 上限。
    NodeIdExhausted,
    /// 遍历祖先链时触发环路或步数上限保护。
    CycleDetected(SaveNodeId),
}

impl fmt::Display for LineageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParentNotFound(id) => write!(f, "save lineage parent node {} not found", id.0),
            Self::NodeNotFound(id) => write!(f, "save lineage node {} not found", id.0),
            Self::BranchAlreadyExists(id) => {
                write!(f, "save lineage branch {} already exists", id.0)
            }
            Self::NodeIdExhausted => write!(f, "save lineage node id space exhausted"),
            Self::CycleDetected(id) => {
                write!(
                    f,
                    "save lineage cycle detected while traversing node {}",
                    id.0
                )
            }
        }
    }
}

impl std::error::Error for LineageError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SaveBranchLineageTrackerState {
    next_node_id: u64,
    branch_heads: BTreeMap<SaveBranchId, SaveNodeId>,
    nodes: BTreeMap<SaveNodeId, SaveLineageNode>,
}

impl SaveBranchLineageTrackerState {
    const fn empty() -> Self {
        Self {
            next_node_id: 1,
            branch_heads: BTreeMap::new(),
            nodes: BTreeMap::new(),
        }
    }
}

/// 确定性多分支存档谱系树与孤儿裁剪账本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveBranchLineageTracker {
    state: SaveBranchLineageTrackerState,
    pie_snapshot: Option<SaveBranchLineageTrackerState>,
}

impl Default for SaveBranchLineageTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SaveBranchLineageTracker {
    /// 创建一个空的存档谱系账本。
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: SaveBranchLineageTrackerState::empty(),
            pie_snapshot: None,
        }
    }

    /// 提交一个新的存档节点并推进对应分支头。
    ///
    /// - 若指定了不存在的 `parent_id`，返回 `Err(LineageError::ParentNotFound)` 且不修改内部状态。
    /// - 节点 ID 单调递增分配，天然保证 DAG 无环；`generation` 使用 `saturating_add(1)` 防溢出。
    pub fn commit_save(
        &mut self,
        branch_id: SaveBranchId,
        parent_id: Option<SaveNodeId>,
        payload_hash: [u8; 32],
        payload_bytes: u64,
    ) -> Result<SaveNodeId, LineageError> {
        let generation = match parent_id {
            Some(pid) => {
                let parent = self
                    .state
                    .nodes
                    .get(&pid)
                    .ok_or(LineageError::ParentNotFound(pid))?;
                parent.generation.saturating_add(1)
            }
            None => 0,
        };

        let allocated_raw = self.state.next_node_id;
        let next_raw = allocated_raw
            .checked_add(1)
            .ok_or(LineageError::NodeIdExhausted)?;

        let node_id = SaveNodeId(allocated_raw);
        self.state.next_node_id = next_raw;
        self.state.nodes.insert(
            node_id,
            SaveLineageNode {
                node_id,
                parent_id,
                branch_id,
                generation,
                payload_hash,
                payload_bytes,
                pinned: false,
            },
        );
        self.state.branch_heads.insert(branch_id, node_id);
        Ok(node_id)
    }

    /// 从既有节点分叉出一条新的存档分支。
    ///
    /// - 若 `from_node` 不存在，返回 `Err(LineageError::NodeNotFound)`。
    /// - 若 `new_branch_id` 已有活跃分支头，返回 `Err(LineageError::BranchAlreadyExists)`。
    pub fn fork_branch(
        &mut self,
        from_node: SaveNodeId,
        new_branch_id: SaveBranchId,
    ) -> Result<(), LineageError> {
        if !self.state.nodes.contains_key(&from_node) {
            return Err(LineageError::NodeNotFound(from_node));
        }
        if self.state.branch_heads.contains_key(&new_branch_id) {
            return Err(LineageError::BranchAlreadyExists(new_branch_id));
        }
        self.state.branch_heads.insert(new_branch_id, from_node);
        Ok(())
    }

    /// 设置指定节点的钉选（Pin）保护状态。
    ///
    /// 钉选为 `true` 的节点及其全部祖先在 `prune_unreachable` 中不会被裁剪。
    pub fn set_pinned(&mut self, node_id: SaveNodeId, pinned: bool) -> Result<(), LineageError> {
        let node = self
            .state
            .nodes
            .get_mut(&node_id)
            .ok_or(LineageError::NodeNotFound(node_id))?;
        node.pinned = pinned;
        Ok(())
    }

    /// 移除指定分支的活跃分支头指针，返回该分支此前是否存在。
    ///
    /// 本操作仅解除分支头引用，不会立即删除节点；孤儿节点需通过 `prune_unreachable` 显式裁剪。
    pub fn delete_branch_head(&mut self, branch_id: SaveBranchId) -> bool {
        self.state.branch_heads.remove(&branch_id).is_some()
    }

    /// 返回从 `node_id` 自身开始、沿父指针向上直至根节点的祖先链 `[node_id, parent, ..., root]`。
    ///
    /// 内置节点总数上限步数保护，防御任何异常状态下的死循环。
    pub fn ancestry_chain(&self, node_id: SaveNodeId) -> Result<Vec<SaveNodeId>, LineageError> {
        if !self.state.nodes.contains_key(&node_id) {
            return Err(LineageError::NodeNotFound(node_id));
        }

        let max_steps = self.state.nodes.len();
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        let mut cursor = Some(node_id);

        while let Some(curr) = cursor {
            if chain.len() >= max_steps || !visited.insert(curr) {
                return Err(LineageError::CycleDetected(curr));
            }
            let node = self
                .state
                .nodes
                .get(&curr)
                .ok_or(LineageError::ParentNotFound(curr))?;
            chain.push(curr);
            cursor = node.parent_id;
        }

        Ok(chain)
    }

    /// 查询两个节点的最近公共祖先（Lowest Common Ancestor）。
    ///
    /// - 若任一节点不存在，返回 `Err(LineageError::NodeNotFound)`。
    /// - 若两节点属于谱系森林中互不相交的不同根节点子树，返回 `Ok(None)`。
    /// - 内置节点总数上限步数保护，防御异常状态下的死循环。
    pub fn lowest_common_ancestor(
        &self,
        a: SaveNodeId,
        b: SaveNodeId,
    ) -> Result<Option<SaveNodeId>, LineageError> {
        if !self.state.nodes.contains_key(&a) {
            return Err(LineageError::NodeNotFound(a));
        }
        if !self.state.nodes.contains_key(&b) {
            return Err(LineageError::NodeNotFound(b));
        }

        let chain_a = self.ancestry_chain(a)?;
        let ancestors_a: BTreeSet<SaveNodeId> = chain_a.into_iter().collect();

        let max_steps = self.state.nodes.len();
        let mut visited_b = BTreeSet::new();
        let mut cursor = Some(b);
        let mut steps = 0usize;

        while let Some(curr) = cursor {
            if steps >= max_steps || !visited_b.insert(curr) {
                return Err(LineageError::CycleDetected(curr));
            }
            steps += 1;

            if ancestors_a.contains(&curr) {
                return Ok(Some(curr));
            }

            let node = self
                .state
                .nodes
                .get(&curr)
                .ok_or(LineageError::ParentNotFound(curr))?;
            cursor = node.parent_id;
        }

        Ok(None)
    }

    /// 从所有活跃分支头（`branch_heads`）和所有 `pinned == true` 的节点出发反向标记全部祖先为可达，
    /// 安全裁剪所有不可达孤儿节点并返回确定性裁剪报告。
    pub fn prune_unreachable(&mut self) -> LineagePruneReport {
        let max_steps = self.state.nodes.len();
        let mut reachable = BTreeSet::new();
        let mut seeds: Vec<SaveNodeId> = Vec::new();

        for &head in self.state.branch_heads.values() {
            seeds.push(head);
        }
        for (&node_id, node) in &self.state.nodes {
            if node.pinned {
                seeds.push(node_id);
            }
        }

        for seed in seeds {
            let mut cursor = Some(seed);
            let mut steps = 0usize;
            while let Some(curr) = cursor {
                if steps >= max_steps {
                    break;
                }
                steps += 1;

                if !reachable.insert(curr) {
                    break;
                }

                cursor = self.state.nodes.get(&curr).and_then(|node| node.parent_id);
            }
        }

        let mut pruned_nodes = Vec::new();
        let mut reclaimed_bytes = 0u64;

        for (&node_id, node) in &self.state.nodes {
            if !reachable.contains(&node_id) {
                pruned_nodes.push(node_id);
                reclaimed_bytes = reclaimed_bytes.saturating_add(node.payload_bytes);
            }
        }

        for &node_id in &pruned_nodes {
            self.state.nodes.remove(&node_id);
        }

        LineagePruneReport {
            pruned_nodes,
            reclaimed_bytes,
            remaining_nodes: self.state.nodes.len(),
        }
    }

    /// 查询指定分支当前的活跃分支头节点。
    #[must_use]
    pub fn branch_head(&self, branch_id: SaveBranchId) -> Option<SaveNodeId> {
        self.state.branch_heads.get(&branch_id).copied()
    }

    /// 按节点 ID 查询谱系节点元数据。
    #[must_use]
    pub fn node(&self, node_id: SaveNodeId) -> Option<&SaveLineageNode> {
        self.state.nodes.get(&node_id)
    }

    /// 返回当前谱系树中的节点总数。
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.state.nodes.len()
    }

    /// 返回当前活跃分支总数。
    #[must_use]
    pub fn branch_count(&self) -> usize {
        self.state.branch_heads.len()
    }

    /// 判断谱系账本是否为空（无节点且无活跃分支）。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state.nodes.is_empty() && self.state.branch_heads.is_empty()
    }

    /// 计算域隔离的确定性 BLAKE3 状态哈希（统一小端字节序、按 `BTreeMap` 键升序遍历）。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAVE_BRANCH_LINEAGE_TRACKER_STATE_DOMAIN);

        hasher.update(b"\0next_node_id\0");
        hasher.update(&self.state.next_node_id.to_le_bytes());

        hasher.update(b"\0branch_heads\0");
        let branch_count = u64::try_from(self.state.branch_heads.len()).unwrap_or(u64::MAX);
        hasher.update(&branch_count.to_le_bytes());
        for (branch_id, head_node_id) in &self.state.branch_heads {
            hasher.update(&branch_id.0.to_le_bytes());
            hasher.update(&head_node_id.0.to_le_bytes());
        }

        hasher.update(b"\0nodes\0");
        let node_count = u64::try_from(self.state.nodes.len()).unwrap_or(u64::MAX);
        hasher.update(&node_count.to_le_bytes());
        for (node_id, node) in &self.state.nodes {
            hasher.update(&node_id.0.to_le_bytes());
            hasher.update(&node.node_id.0.to_le_bytes());
            hash_opt_u64(&mut hasher, node.parent_id.map(|id| id.0));
            hasher.update(&node.branch_id.0.to_le_bytes());
            hasher.update(&node.generation.to_le_bytes());
            hasher.update(&node.payload_hash);
            hasher.update(&node.payload_bytes.to_le_bytes());
            hasher.update(&[u8::from(node.pinned)]);
        }

        *hasher.finalize().as_bytes()
    }

    /// 清空所有谱系节点、活跃分支头并重置节点 ID 分配器，确保 PIE 会话零残留。
    pub fn reset_for_pie(&mut self) {
        self.state = SaveBranchLineageTrackerState::empty();
    }
}

impl PieParticipant for SaveBranchLineageTracker {
    fn participant_name(&self) -> &'static str {
        "SaveBranchLineageTracker"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.state.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.state = saved;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn hash_opt_u64(hasher: &mut blake3::Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hasher.update(&v.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_byte(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    #[test]
    fn commit_rejects_missing_parent_without_mutating_state() {
        let mut tracker = SaveBranchLineageTracker::new();
        let initial_hash = tracker.state_hash();

        let err = tracker.commit_save(SaveBranchId(1), Some(SaveNodeId(99)), hash_byte(0xAA), 128);
        assert_eq!(err, Err(LineageError::ParentNotFound(SaveNodeId(99))));
        assert!(tracker.is_empty());
        assert_eq!(tracker.state_hash(), initial_hash);
    }

    #[test]
    fn generation_saturates_at_u64_max_without_overflow() {
        let mut tracker = SaveBranchLineageTracker::new();
        let Ok(root) = tracker.commit_save(SaveBranchId(1), None, hash_byte(0x01), 64) else {
            panic!("root commit must succeed");
        };
        if let Some(node) = tracker.state.nodes.get_mut(&root) {
            node.generation = u64::MAX;
        }

        let Ok(child) = tracker.commit_save(SaveBranchId(1), Some(root), hash_byte(0x02), 64)
        else {
            panic!("child commit must succeed");
        };
        assert_eq!(tracker.node(child).map(|n| n.generation), Some(u64::MAX));
    }

    #[test]
    fn node_id_exhaustion_returns_error_without_wraparound() {
        let mut tracker = SaveBranchLineageTracker::new();
        tracker.state.next_node_id = u64::MAX;

        let err = tracker.commit_save(SaveBranchId(1), None, hash_byte(0xFF), 32);
        assert_eq!(err, Err(LineageError::NodeIdExhausted));
        assert!(tracker.is_empty());
    }

    #[test]
    fn cycle_guard_prevents_infinite_loop_in_ancestry_and_lca() {
        let mut tracker = SaveBranchLineageTracker::new();
        let Ok(n1) = tracker.commit_save(SaveBranchId(1), None, hash_byte(0x01), 10) else {
            panic!("n1 commit must succeed");
        };
        let Ok(n2) = tracker.commit_save(SaveBranchId(1), Some(n1), hash_byte(0x02), 20) else {
            panic!("n2 commit must succeed");
        };
        // 人为构造异常环路，验证步数/访问集合防死循环保护。
        if let Some(node) = tracker.state.nodes.get_mut(&n1) {
            node.parent_id = Some(n2);
        }

        assert!(matches!(
            tracker.ancestry_chain(n2),
            Err(LineageError::CycleDetected(_))
        ));
        assert!(matches!(
            tracker.lowest_common_ancestor(n1, n2),
            Err(LineageError::CycleDetected(_))
        ));

        // 裁剪在异常环路下同样受步数保护，不会死循环。
        let report = tracker.prune_unreachable();
        assert_eq!(report.remaining_nodes, 2);
        assert!(report.pruned_nodes.is_empty());
    }

    #[test]
    fn prune_reclaimed_bytes_uses_saturating_addition() {
        let mut tracker = SaveBranchLineageTracker::new();
        let Ok(n1) = tracker.commit_save(SaveBranchId(1), None, hash_byte(0x01), u64::MAX - 5)
        else {
            panic!("n1 commit must succeed");
        };
        let Ok(n2) = tracker.commit_save(SaveBranchId(1), Some(n1), hash_byte(0x02), 100) else {
            panic!("n2 commit must succeed");
        };
        assert!(tracker.delete_branch_head(SaveBranchId(1)));

        let report = tracker.prune_unreachable();
        assert_eq!(report.pruned_nodes, vec![n1, n2]);
        assert_eq!(report.reclaimed_bytes, u64::MAX);
        assert_eq!(report.remaining_nodes, 0);
    }
}

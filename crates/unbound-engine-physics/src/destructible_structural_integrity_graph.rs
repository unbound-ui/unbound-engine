//! 确定性可破坏建筑结构支撑连通性与坍塌求解器。
//!
//! 本模块采用纯整数图论与地基 BFS 连通性规则，在建筑构件受损或销毁后
//! 确定性判定失去地基支撑的构件并按节点 ID 升序输出级联坍塌清单。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

/// 确定性结构完整性图的 BLAKE3 状态哈希域隔离前缀。
pub const DESTRUCTIBLE_STRUCTURAL_INTEGRITY_GRAPH_HASH_DOMAIN: &[u8] =
    b"unbound.physics.destructible_structural_integrity_graph.v1";

/// 结构构件节点唯一标识符。
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct StructuralNodeId(pub u64);

/// 结构构件节点的纯整数规格描述。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuralNodeSpec {
    /// 节点唯一标识符。
    pub id: StructuralNodeId,
    /// 最大耐久值（必须大于 0）。
    pub max_hp: u32,
    /// 构件质量（千克）。
    pub mass_kg: u32,
    /// 构件额定承重能力（千克）。
    pub support_capacity_kg: u32,
    /// 是否直接锚定于地基。
    pub is_foundation: bool,
}

/// 单次受击后的确定性破坏与级联坍塌报告。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollapseReport {
    /// 本次受击直接耐久归零并销毁的节点（按 ID 升序）。
    pub destroyed_directly: Vec<StructuralNodeId>,
    /// 因失去地基连通支撑而级联坍塌的节点（按 ID 升序）。
    pub collapsed_unsupported: Vec<StructuralNodeId>,
    /// 本次求解后图中仍保持完好的节点总数。
    pub remaining_intact: usize,
}

/// 结构图操作错误类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuralGraphError {
    /// 节点规格非法（例如 `max_hp == 0`）。
    InvalidSpec(&'static str),
    /// 引用了尚未注册的节点 ID。
    UnknownNode(StructuralNodeId),
    /// 试图在节点与自身之间建立自环连接。
    SelfLink(StructuralNodeId),
}

impl fmt::Display for StructuralGraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSpec(reason) => write!(f, "非法的结构节点规格: {reason}"),
            Self::UnknownNode(id) => write!(f, "未找到结构节点 {}", id.0),
            Self::SelfLink(id) => write!(f, "不允许结构节点 {} 建立自环连接", id.0),
        }
    }
}

impl std::error::Error for StructuralGraphError {}

/// 结构节点运行时内部状态记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StructuralNodeRecord {
    spec: StructuralNodeSpec,
    current_hp: u32,
    intact: bool,
}

/// PIE 运行前捕获的结构图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
struct StructuralGraphPieSnapshot {
    nodes: BTreeMap<StructuralNodeId, StructuralNodeRecord>,
    adjacency: BTreeMap<StructuralNodeId, BTreeSet<StructuralNodeId>>,
}

/// 确定性可破坏建筑结构支撑连通性与坍塌求解器。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DestructibleStructuralIntegrityGraph {
    nodes: BTreeMap<StructuralNodeId, StructuralNodeRecord>,
    adjacency: BTreeMap<StructuralNodeId, BTreeSet<StructuralNodeId>>,
    pie_snapshot: Option<StructuralGraphPieSnapshot>,
}

impl DestructibleStructuralIntegrityGraph {
    /// 创建一个空的结构支撑完整性图。
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            adjacency: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// 新增或更新一个结构节点规格，并将其恢复为满耐久完好状态。
    ///
    /// 若 `spec.max_hp == 0`，返回 [`StructuralGraphError::InvalidSpec`]。
    pub fn upsert_node(&mut self, spec: StructuralNodeSpec) -> Result<(), StructuralGraphError> {
        if spec.max_hp == 0 {
            return Err(StructuralGraphError::InvalidSpec("max_hp 必须大于 0"));
        }

        self.nodes.insert(
            spec.id,
            StructuralNodeRecord {
                spec,
                current_hp: spec.max_hp,
                intact: true,
            },
        );
        self.adjacency.entry(spec.id).or_default();
        Ok(())
    }

    /// 在两个已注册的结构节点之间建立幂等去重的无向支撑边。
    ///
    /// 若 `a == b` 返回 [`StructuralGraphError::SelfLink`]；
    /// 若任一节点未注册返回 [`StructuralGraphError::UnknownNode`]。
    pub fn link_nodes(
        &mut self,
        a: StructuralNodeId,
        b: StructuralNodeId,
    ) -> Result<(), StructuralGraphError> {
        if a == b {
            return Err(StructuralGraphError::SelfLink(a));
        }
        if !self.nodes.contains_key(&a) {
            return Err(StructuralGraphError::UnknownNode(a));
        }
        if !self.nodes.contains_key(&b) {
            return Err(StructuralGraphError::UnknownNode(b));
        }

        self.adjacency.entry(a).or_default().insert(b);
        self.adjacency.entry(b).or_default().insert(a);
        Ok(())
    }

    /// 对目标节点施加饱和伤害，并基于全部存活地基节点执行确定性 BFS 连通性坍塌求解。
    ///
    /// - 若节点未注册，返回 [`StructuralGraphError::UnknownNode`]。
    /// - 若节点此前已销毁或坍塌，幂等返回空坍塌增量且不 Panic。
    /// - 所有从存活地基不可达的存活节点按 `StructuralNodeId` 升序写入 `collapsed_unsupported` 并移除出存活集合。
    pub fn apply_damage(
        &mut self,
        id: StructuralNodeId,
        damage: u32,
    ) -> Result<CollapseReport, StructuralGraphError> {
        let Some(record) = self.nodes.get_mut(&id) else {
            return Err(StructuralGraphError::UnknownNode(id));
        };

        if !record.intact {
            return Ok(CollapseReport {
                destroyed_directly: Vec::new(),
                collapsed_unsupported: Vec::new(),
                remaining_intact: self.intact_count(),
            });
        }

        record.current_hp = record.current_hp.saturating_sub(damage);
        let mut destroyed_directly = Vec::new();
        if record.current_hp == 0 {
            record.intact = false;
            destroyed_directly.push(id);
        }

        let collapsed_unsupported = self.collapse_unsupported_nodes();
        let remaining_intact = self.intact_count();

        Ok(CollapseReport {
            destroyed_directly,
            collapsed_unsupported,
            remaining_intact,
        })
    }

    /// 查询指定节点当前是否处于存活完好状态。
    #[must_use]
    pub fn is_intact(&self, id: StructuralNodeId) -> bool {
        self.nodes.get(&id).is_some_and(|record| record.intact)
    }

    /// 返回图中已注册的节点总数（包含已销毁/已坍塌节点）。
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// 返回图中当前仍存活完好的节点数量。
    #[must_use]
    pub fn intact_count(&self) -> usize {
        self.nodes.values().filter(|record| record.intact).count()
    }

    /// 查询指定节点的当前剩余耐久值。
    #[must_use]
    pub fn current_hp(&self, id: StructuralNodeId) -> Option<u32> {
        self.nodes.get(&id).map(|record| record.current_hp)
    }

    /// 查询指定节点的规格定义。
    #[must_use]
    pub fn node_spec(&self, id: StructuralNodeId) -> Option<&StructuralNodeSpec> {
        self.nodes.get(&id).map(|record| &record.spec)
    }

    /// 查询指定节点的有序邻接节点集合。
    #[must_use]
    pub fn neighbors(&self, id: StructuralNodeId) -> Option<&BTreeSet<StructuralNodeId>> {
        self.adjacency.get(&id)
    }

    /// 计算与节点插入和连边顺序无关的域隔离 BLAKE3 完整状态哈希。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(DESTRUCTIBLE_STRUCTURAL_INTEGRITY_GRAPH_HASH_DOMAIN);

        hasher.write_u64(self.nodes.len() as u64);
        for (&id, record) in &self.nodes {
            hasher.write_u64(id.0);
            hasher.write_u32(record.spec.max_hp);
            hasher.write_u32(record.spec.mass_kg);
            hasher.write_u32(record.spec.support_capacity_kg);
            hasher.write_u32(u32::from(record.spec.is_foundation));
            hasher.write_u32(record.current_hp);
            hasher.write_u32(u32::from(record.intact));
        }

        hasher.write_u64(self.adjacency.len() as u64);
        for (&id, neighbors) in &self.adjacency {
            hasher.write_u64(id.0);
            hasher.write_u64(neighbors.len() as u64);
            for &neighbor in neighbors {
                hasher.write_u64(neighbor.0);
            }
        }

        hasher.finalize()
    }

    /// 返回十六进制编码的 BLAKE3 状态哈希。
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// 清空全部节点与连接边，确保 PIE 会话零残留。
    pub fn reset_for_pie(&mut self) {
        self.nodes.clear();
        self.adjacency.clear();
    }

    /// 从全部存活地基节点出发执行确定性 BFS，坍塌并移除所有不可达的存活节点。
    fn collapse_unsupported_nodes(&mut self) -> Vec<StructuralNodeId> {
        let mut supported = BTreeSet::new();
        let mut queue = VecDeque::new();

        for (&id, record) in &self.nodes {
            if record.intact && record.spec.is_foundation && supported.insert(id) {
                queue.push_back(id);
            }
        }

        while let Some(current) = queue.pop_front() {
            if let Some(neighbors) = self.adjacency.get(&current) {
                for &neighbor in neighbors {
                    let neighbor_intact = self.nodes.get(&neighbor).is_some_and(|n| n.intact);
                    if neighbor_intact && supported.insert(neighbor) {
                        queue.push_back(neighbor);
                    }
                }
            }
        }

        let mut collapsed = Vec::new();
        for (&id, record) in &mut self.nodes {
            if record.intact && !supported.contains(&id) {
                record.intact = false;
                record.current_hp = 0;
                collapsed.push(id);
            }
        }

        collapsed
    }
}

impl PieParticipant for DestructibleStructuralIntegrityGraph {
    fn participant_name(&self) -> &'static str {
        "physics.destructible_structural_integrity_graph"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(StructuralGraphPieSnapshot {
            nodes: self.nodes.clone(),
            adjacency: self.adjacency.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.nodes = snapshot.nodes;
            self.adjacency = snapshot.adjacency;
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

    fn spec(id: u64, max_hp: u32, is_foundation: bool) -> StructuralNodeSpec {
        StructuralNodeSpec {
            id: StructuralNodeId(id),
            max_hp,
            mass_kg: 100,
            support_capacity_kg: 500,
            is_foundation,
        }
    }

    #[test]
    fn validates_spec_self_link_and_unknown_nodes() {
        let mut graph = DestructibleStructuralIntegrityGraph::new();
        assert_eq!(
            graph.upsert_node(spec(1, 0, true)),
            Err(StructuralGraphError::InvalidSpec("max_hp 必须大于 0"))
        );

        graph.upsert_node(spec(1, 100, true)).expect("插入地基节点");
        assert_eq!(
            graph.link_nodes(StructuralNodeId(1), StructuralNodeId(1)),
            Err(StructuralGraphError::SelfLink(StructuralNodeId(1)))
        );
        assert_eq!(
            graph.link_nodes(StructuralNodeId(1), StructuralNodeId(99)),
            Err(StructuralGraphError::UnknownNode(StructuralNodeId(99)))
        );
        assert_eq!(
            graph.apply_damage(StructuralNodeId(99), 10),
            Err(StructuralGraphError::UnknownNode(StructuralNodeId(99)))
        );
    }

    #[test]
    fn undirected_link_is_idempotent_and_deduplicated() {
        let mut graph = DestructibleStructuralIntegrityGraph::new();
        graph.upsert_node(spec(1, 100, true)).expect("节点1");
        graph.upsert_node(spec(2, 100, false)).expect("节点2");

        graph
            .link_nodes(StructuralNodeId(1), StructuralNodeId(2))
            .expect("首次连边");
        let hash_once = graph.state_hash();

        graph
            .link_nodes(StructuralNodeId(2), StructuralNodeId(1))
            .expect("反向重复连边");
        graph
            .link_nodes(StructuralNodeId(1), StructuralNodeId(2))
            .expect("正向重复连边");

        assert_eq!(graph.state_hash(), hash_once);
        assert_eq!(
            graph.neighbors(StructuralNodeId(1)).map(BTreeSet::len),
            Some(1)
        );
        assert_eq!(
            graph.neighbors(StructuralNodeId(2)).map(BTreeSet::len),
            Some(1)
        );
    }

    #[test]
    fn saturating_damage_and_idempotent_redestruction() {
        let mut graph = DestructibleStructuralIntegrityGraph::new();
        graph.upsert_node(spec(1, 50, true)).expect("地基");
        graph.upsert_node(spec(2, 50, false)).expect("立柱");
        graph
            .link_nodes(StructuralNodeId(1), StructuralNodeId(2))
            .expect("连边");

        let partial = graph
            .apply_damage(StructuralNodeId(1), 20)
            .expect("部分伤害");
        assert!(partial.destroyed_directly.is_empty());
        assert!(partial.collapsed_unsupported.is_empty());
        assert_eq!(partial.remaining_intact, 2);
        assert_eq!(graph.current_hp(StructuralNodeId(1)), Some(30));

        let destroy = graph
            .apply_damage(StructuralNodeId(1), u32::MAX)
            .expect("饱和溢出销毁");
        assert_eq!(destroy.destroyed_directly, vec![StructuralNodeId(1)]);
        assert_eq!(destroy.collapsed_unsupported, vec![StructuralNodeId(2)]);
        assert_eq!(destroy.remaining_intact, 0);
        assert!(!graph.is_intact(StructuralNodeId(1)));
        assert!(!graph.is_intact(StructuralNodeId(2)));

        let repeat = graph
            .apply_damage(StructuralNodeId(1), 999)
            .expect("重复销毁幂等");
        assert!(repeat.destroyed_directly.is_empty());
        assert!(repeat.collapsed_unsupported.is_empty());
        assert_eq!(repeat.remaining_intact, 0);
    }

    #[test]
    fn state_hash_is_independent_of_insert_and_link_order() {
        let mut g1 = DestructibleStructuralIntegrityGraph::new();
        for id in [1, 2, 3, 4] {
            g1.upsert_node(spec(id, 100, id == 1)).expect("g1 节点");
        }
        g1.link_nodes(StructuralNodeId(1), StructuralNodeId(2))
            .expect("g1 边");
        g1.link_nodes(StructuralNodeId(2), StructuralNodeId(3))
            .expect("g1 边");
        g1.link_nodes(StructuralNodeId(2), StructuralNodeId(4))
            .expect("g1 边");

        let mut g2 = DestructibleStructuralIntegrityGraph::new();
        for id in [4, 2, 1, 3] {
            g2.upsert_node(spec(id, 100, id == 1)).expect("g2 节点");
        }
        g2.link_nodes(StructuralNodeId(4), StructuralNodeId(2))
            .expect("g2 边");
        g2.link_nodes(StructuralNodeId(3), StructuralNodeId(2))
            .expect("g2 边");
        g2.link_nodes(StructuralNodeId(2), StructuralNodeId(1))
            .expect("g2 边");

        assert_eq!(g1.state_hash(), g2.state_hash());
        assert_eq!(g1.state_hash_hex(), g2.state_hash_hex());
    }

    #[test]
    fn pie_participant_snapshot_reset_and_restore_zero_residue() {
        let mut graph = DestructibleStructuralIntegrityGraph::new();
        graph.upsert_node(spec(1, 100, true)).expect("地基");
        graph.upsert_node(spec(2, 100, false)).expect("屋顶");
        graph
            .link_nodes(StructuralNodeId(1), StructuralNodeId(2))
            .expect("连边");

        let before_pie_hash = graph.state_hash();
        assert_eq!(
            graph.participant_name(),
            "physics.destructible_structural_integrity_graph"
        );
        graph.capture_pie_snapshot();

        graph
            .apply_damage(StructuralNodeId(1), 100)
            .expect("PIE 中销毁地基");
        assert_eq!(graph.intact_count(), 0);
        assert_ne!(graph.state_hash(), before_pie_hash);

        graph.restore_pie_snapshot();
        assert_eq!(graph.state_hash(), before_pie_hash);
        assert_eq!(graph.intact_count(), 2);

        graph.reset_pie_state();
        assert_eq!(graph.node_count(), 0);
        assert_eq!(graph.intact_count(), 0);
        assert_eq!(
            graph.state_hash(),
            DestructibleStructuralIntegrityGraph::new().state_hash()
        );
    }
}

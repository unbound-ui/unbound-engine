//! 确定性资产热重载依赖图拓扑失效与级联刷新规划器。
//!
//! 本模块采用纯整数算术与 `BTreeMap`/`BTreeSet` 有序集合，提供零浮点、跨平台完全一致的
//! 资产依赖图维护与级联热重载刷新规划能力：
//! - 支持资产节点与有向依赖边（`dependent -> dependency`）注册与注销；
//! - 注册依赖边时执行确定性环路检测，显式拒绝自环或任意长度有向环并保持图状态不变；
//! - 给定变更根资产集合，按 Kahn 拓扑分层计算最小受影响子图的确定性级联失效与重载计划
//!   （按拓扑层级 `level: u32` 升序，同层按 `asset_id: u64` 升序），并递增受影响节点世代号；
//! - 记录有界 FIFO 失效历史并提供单节点与全图依赖度统计查询；
//! - 提供域分离 BLAKE3 状态哈希与完整 5 方法 `PieParticipant` 实现。

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

/// 资产热重载依赖图拓扑失效规划器的 BLAKE3 状态哈希域前缀。
pub const ASSET_HOT_RELOAD_DEPENDENCY_GRAPH_INVALIDATOR_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.assets.asset_hot_reload_dependency_graph_invalidator.v1";

/// 单次级联失效刷新计划的 BLAKE3 摘要域前缀。
pub const ASSET_HOT_RELOAD_DEPENDENCY_GRAPH_PLAN_HASH_DOMAIN: &[u8] =
    b"unbound.assets.asset_hot_reload_dependency_graph_plan.v1";

/// 默认允许注册的最大资产节点数。
pub const DEFAULT_INVALIDATOR_MAX_NODES: usize = 65_536;

/// 默认允许注册的最大有向依赖边数。
pub const DEFAULT_INVALIDATOR_MAX_EDGES: usize = 262_144;

/// 默认保留的最大失效历史记录条数。
pub const DEFAULT_INVALIDATOR_MAX_HISTORY_ENTRIES: usize = 1_024;

/// 资产热重载依赖图失效规划器配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HotReloadInvalidatorConfig {
    /// 允许注册的最大资产节点数（必须大于 0）。
    pub max_nodes: usize,
    /// 允许注册的最大有向依赖边数（必须大于 0）。
    pub max_edges: usize,
    /// 内存中保留的最大失效历史条数（必须大于 0，超限时按序号 FIFO 淘汰最旧记录）。
    pub max_history_entries: usize,
}

impl Default for HotReloadInvalidatorConfig {
    fn default() -> Self {
        Self {
            max_nodes: DEFAULT_INVALIDATOR_MAX_NODES,
            max_edges: DEFAULT_INVALIDATOR_MAX_EDGES,
            max_history_entries: DEFAULT_INVALIDATOR_MAX_HISTORY_ENTRIES,
        }
    }
}

impl HotReloadInvalidatorConfig {
    /// 校验配置参数合法性。
    pub fn validate(&self) -> Result<(), HotReloadInvalidatorError> {
        if self.max_nodes == 0 {
            return Err(HotReloadInvalidatorError::ZeroMaxNodes);
        }
        if self.max_edges == 0 {
            return Err(HotReloadInvalidatorError::ZeroMaxEdges);
        }
        if self.max_history_entries == 0 {
            return Err(HotReloadInvalidatorError::ZeroMaxHistoryEntries);
        }
        Ok(())
    }
}

/// 依赖图中单个资产节点的运行时状态记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HotReloadAssetRecord {
    /// 唯一资产标识。
    pub asset_id: u64,
    /// 当前资产世代号（注册时为 `1`，每次被级联失效命中时递增 `1`）。
    pub generation: u64,
    /// 该资产累计被失效/触发重载的次数。
    pub invalidation_count: u64,
    /// 最近一次被失效的计划序号（尚未失效过时为 `None`）。
    pub last_invalidated_seq: Option<u64>,
}

/// 单次级联失效计划中单个受影响资产的刷新条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HotReloadInvalidationEntry {
    /// 受影响资产标识。
    pub asset_id: u64,
    /// 所属拓扑刷新层级（`0` 表示受影响子图中的最上游源层）。
    pub level: u32,
    /// 是否属于本次调用显式传入的变更根资产集合。
    pub is_root: bool,
    /// 本次失效前的世代号。
    pub previous_generation: u64,
    /// 本次失效后的新世代号。
    pub new_generation: u64,
    /// 本次受影响子图中触发该节点刷新的直接上游依赖列表（按资产 ID 升序）。
    pub direct_affected_dependencies: Vec<u64>,
}

/// 按拓扑层级分组的单层刷新批次（同层资产彼此无依赖，可按确定性顺序并行或顺序重载）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HotReloadTopologyLayer {
    /// 拓扑层级编号（从 `0` 开始递增）。
    pub level: u32,
    /// 本层内所有待刷新资产条目（严格按 `asset_id` 升序排列）。
    pub entries: Vec<HotReloadInvalidationEntry>,
}

/// 给定变更根资产集合计算出的确定性级联失效与重载计划。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadInvalidationPlan {
    /// 单调递增的失效计划序号（从 `1` 开始）。
    pub sequence: u64,
    /// 去重并按升序排列的变更根资产列表。
    pub root_assets: Vec<u64>,
    /// 按拓扑层级 `0..=max_depth` 分组的级联刷新批次。
    pub layers: Vec<HotReloadTopologyLayer>,
    /// 本次受影响的资产总数（包含根资产与全部传递下游资产）。
    pub total_affected_assets: u32,
    /// 本次级联刷新计划的最大拓扑层级编号。
    pub max_depth: u32,
    /// 基于域分离 BLAKE3 的确定性计划摘要。
    pub plan_hash: [u8; 32],
}

impl HotReloadInvalidationPlan {
    /// 按确定性拓扑顺序（层序优先，同层按 `asset_id` 升序）返回所有受影响资产 ID。
    #[must_use]
    pub fn flattened_reload_order(&self) -> Vec<u64> {
        let mut order = Vec::with_capacity(self.total_affected_assets as usize);
        for layer in &self.layers {
            for entry in &layer.entries {
                order.push(entry.asset_id);
            }
        }
        order
    }

    /// 返回小写十六进制编码的计划 BLAKE3 摘要（64 字符）。
    #[must_use]
    pub fn plan_hash_hex(&self) -> String {
        blake3::Hash::from_bytes(self.plan_hash)
            .to_hex()
            .to_string()
    }
}

/// 持久化在规划器内存中的单次失效历史审计摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadInvalidationHistoryEntry {
    /// 失效计划序号。
    pub sequence: u64,
    /// 变更根资产列表（升序）。
    pub root_assets: Vec<u64>,
    /// 受影响资产总数。
    pub total_affected_assets: u32,
    /// 拓扑层数。
    pub layer_count: u32,
    /// 最大拓扑层级编号。
    pub max_depth: u32,
    /// 对应计划的 BLAKE3 摘要。
    pub plan_hash: [u8; 32],
}

/// 单个资产节点的依赖度与失效统计信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AssetDependencyDegreeStats {
    /// 资产标识。
    pub asset_id: u64,
    /// 直接依赖的上游资产数量（入度）。
    pub in_degree: u32,
    /// 直接依赖本资产的下游资产数量（出度）。
    pub out_degree: u32,
    /// 传递依赖的全部上游资产数量。
    pub transitive_dependency_count: u32,
    /// 本资产变更时会被级联波及的全部下游资产数量（不含自身）。
    pub transitive_dependent_count: u32,
    /// 当前世代号。
    pub generation: u64,
    /// 累计被失效次数。
    pub invalidation_count: u64,
}

/// 全图拓扑结构与失效统计摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HotReloadGraphStats {
    /// 当前已注册资产节点总数。
    pub node_count: u32,
    /// 当前已注册有向依赖边总数。
    pub edge_count: u32,
    /// 无上游依赖的源资产节点数（`in_degree == 0`）。
    pub root_node_count: u32,
    /// 无下游依赖的末端资产节点数（`out_degree == 0`）。
    pub leaf_node_count: u32,
    /// 既无上游也无下游的孤立节点数。
    pub isolated_node_count: u32,
    /// 全图最大入度（单节点最多直接依赖的上游数）。
    pub max_in_degree: u32,
    /// 全图最大出度（单节点最多直接影响的下游数）。
    pub max_out_degree: u32,
    /// 全图 DAG 的最大拓扑深度（空图或无边时为 `0`）。
    pub max_dag_depth: u32,
    /// 累计执行的级联失效规划次数。
    pub total_invalidation_runs: u64,
    /// 累计被失效刷新的资产实例总人次。
    pub total_invalidated_asset_instances: u64,
    /// 当前保留在历史缓冲区中的失效记录条数。
    pub retained_history_count: u32,
}

/// 资产热重载依赖图拓扑失效规划器错误类型。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HotReloadInvalidatorError {
    /// 配置的 `max_nodes` 为 0。
    ZeroMaxNodes,
    /// 配置的 `max_edges` 为 0。
    ZeroMaxEdges,
    /// 配置的 `max_history_entries` 为 0。
    ZeroMaxHistoryEntries,
    /// 资产节点已存在。
    DuplicateAsset { asset_id: u64 },
    /// 资产节点数量已达到配置上限。
    NodeCapacityExceeded { max_nodes: usize },
    /// 未找到指定资产节点。
    AssetNotFound { asset_id: u64 },
    /// 试图注册自环依赖（资产依赖自身）。
    SelfDependency { asset_id: u64 },
    /// 有向依赖边已存在。
    DuplicateDependency {
        dependent_asset_id: u64,
        dependency_asset_id: u64,
    },
    /// 未找到指定有向依赖边。
    DependencyNotFound {
        dependent_asset_id: u64,
        dependency_asset_id: u64,
    },
    /// 有向依赖边数量已达到配置上限。
    EdgeCapacityExceeded { max_edges: usize },
    /// 添加该依赖边将引入有向环，已被显式拒绝。
    CycleDetected {
        dependent_asset_id: u64,
        dependency_asset_id: u64,
        /// 形成环路的确定性资产 ID 路径（首尾闭合）。
        cycle_path: Vec<u64>,
    },
    /// 变更根资产集合为空。
    EmptyRootSet,
}

impl fmt::Display for HotReloadInvalidatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroMaxNodes => write!(f, "max_nodes must be greater than zero"),
            Self::ZeroMaxEdges => write!(f, "max_edges must be greater than zero"),
            Self::ZeroMaxHistoryEntries => {
                write!(f, "max_history_entries must be greater than zero")
            }
            Self::DuplicateAsset { asset_id } => {
                write!(f, "asset node {asset_id} is already registered")
            }
            Self::NodeCapacityExceeded { max_nodes } => {
                write!(f, "asset node capacity exceeded (max {max_nodes})")
            }
            Self::AssetNotFound { asset_id } => {
                write!(f, "asset node {asset_id} is not registered")
            }
            Self::SelfDependency { asset_id } => {
                write!(f, "self dependency is forbidden for asset {asset_id}")
            }
            Self::DuplicateDependency {
                dependent_asset_id,
                dependency_asset_id,
            } => write!(
                f,
                "dependency edge ({dependent_asset_id} -> {dependency_asset_id}) already exists"
            ),
            Self::DependencyNotFound {
                dependent_asset_id,
                dependency_asset_id,
            } => write!(
                f,
                "dependency edge ({dependent_asset_id} -> {dependency_asset_id}) does not exist"
            ),
            Self::EdgeCapacityExceeded { max_edges } => {
                write!(f, "dependency edge capacity exceeded (max {max_edges})")
            }
            Self::CycleDetected {
                dependent_asset_id,
                dependency_asset_id,
                cycle_path,
            } => write!(
                f,
                "adding dependency ({dependent_asset_id} -> {dependency_asset_id}) would introduce a cycle: {cycle_path:?}"
            ),
            Self::EmptyRootSet => write!(f, "changed root asset set must not be empty"),
        }
    }
}

impl Error for HotReloadInvalidatorError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct InvalidatorPieSnapshot {
    config: HotReloadInvalidatorConfig,
    nodes: BTreeMap<u64, HotReloadAssetRecord>,
    dependencies: BTreeMap<u64, BTreeSet<u64>>,
    dependents: BTreeMap<u64, BTreeSet<u64>>,
    edge_count: usize,
    invalidation_sequence: u64,
    total_invalidated_asset_instances: u64,
    history: BTreeMap<u64, HotReloadInvalidationHistoryEntry>,
}

/// 确定性资产热重载依赖图拓扑失效与级联刷新规划器。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetHotReloadDependencyGraphInvalidator {
    config: HotReloadInvalidatorConfig,
    nodes: BTreeMap<u64, HotReloadAssetRecord>,
    /// `dependent -> { dependency }`：键资产直接依赖的上游资产集合。
    dependencies: BTreeMap<u64, BTreeSet<u64>>,
    /// `dependency -> { dependent }`：直接依赖键资产的下游资产集合。
    dependents: BTreeMap<u64, BTreeSet<u64>>,
    edge_count: usize,
    invalidation_sequence: u64,
    total_invalidated_asset_instances: u64,
    history: BTreeMap<u64, HotReloadInvalidationHistoryEntry>,
    pie_snapshot: Option<InvalidatorPieSnapshot>,
}

impl AssetHotReloadDependencyGraphInvalidator {
    /// 使用给定配置构造依赖图失效规划器。
    pub fn new(config: HotReloadInvalidatorConfig) -> Result<Self, HotReloadInvalidatorError> {
        config.validate()?;
        Ok(Self {
            config,
            nodes: BTreeMap::new(),
            dependencies: BTreeMap::new(),
            dependents: BTreeMap::new(),
            edge_count: 0,
            invalidation_sequence: 0,
            total_invalidated_asset_instances: 0,
            history: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// 返回当前配置。
    #[must_use]
    pub const fn config(&self) -> &HotReloadInvalidatorConfig {
        &self.config
    }

    /// 返回当前已注册资产节点数量。
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// 返回当前已注册有向依赖边总数。
    #[must_use]
    pub const fn edge_count(&self) -> usize {
        self.edge_count
    }

    /// 返回当前累计失效规划序号。
    #[must_use]
    pub const fn invalidation_sequence(&self) -> u64 {
        self.invalidation_sequence
    }

    /// 判断指定资产是否已注册。
    #[must_use]
    pub fn contains_asset(&self, asset_id: u64) -> bool {
        self.nodes.contains_key(&asset_id)
    }

    /// 查询指定资产节点记录。
    #[must_use]
    pub fn asset_record(&self, asset_id: u64) -> Option<&HotReloadAssetRecord> {
        self.nodes.get(&asset_id)
    }

    /// 查询指定资产的当前世代号。
    #[must_use]
    pub fn asset_generation(&self, asset_id: u64) -> Option<u64> {
        self.nodes.get(&asset_id).map(|rec| rec.generation)
    }

    /// 查询指定资产直接依赖的上游资产列表（升序）。
    #[must_use]
    pub fn dependencies_of(&self, asset_id: u64) -> Option<Vec<u64>> {
        self.dependencies
            .get(&asset_id)
            .map(|set| set.iter().copied().collect())
    }

    /// 查询直接依赖指定资产的下游资产列表（升序）。
    #[must_use]
    pub fn dependents_of(&self, asset_id: u64) -> Option<Vec<u64>> {
        self.dependents
            .get(&asset_id)
            .map(|set| set.iter().copied().collect())
    }

    /// 注册新的资产节点（初始世代号为 `1`）。
    pub fn register_asset(&mut self, asset_id: u64) -> Result<(), HotReloadInvalidatorError> {
        if self.nodes.contains_key(&asset_id) {
            return Err(HotReloadInvalidatorError::DuplicateAsset { asset_id });
        }
        if self.nodes.len() >= self.config.max_nodes {
            return Err(HotReloadInvalidatorError::NodeCapacityExceeded {
                max_nodes: self.config.max_nodes,
            });
        }
        self.nodes.insert(
            asset_id,
            HotReloadAssetRecord {
                asset_id,
                generation: 1,
                invalidation_count: 0,
                last_invalidated_seq: None,
            },
        );
        self.dependencies.insert(asset_id, BTreeSet::new());
        self.dependents.insert(asset_id, BTreeSet::new());
        Ok(())
    }

    /// 幂等确保资产节点已存在；若为本次新注册则返回 `Ok(true)`，已存在则返回 `Ok(false)`。
    pub fn ensure_asset(&mut self, asset_id: u64) -> Result<bool, HotReloadInvalidatorError> {
        if self.nodes.contains_key(&asset_id) {
            return Ok(false);
        }
        self.register_asset(asset_id)?;
        Ok(true)
    }

    /// 注销资产节点并自动清理其全部入边与出边。
    pub fn unregister_asset(
        &mut self,
        asset_id: u64,
    ) -> Result<HotReloadAssetRecord, HotReloadInvalidatorError> {
        let Some(record) = self.nodes.remove(&asset_id) else {
            return Err(HotReloadInvalidatorError::AssetNotFound { asset_id });
        };

        if let Some(deps) = self.dependencies.remove(&asset_id) {
            for dep in deps {
                if let Some(rev) = self.dependents.get_mut(&dep)
                    && rev.remove(&asset_id)
                {
                    self.edge_count = self.edge_count.saturating_sub(1);
                }
            }
        }

        if let Some(revs) = self.dependents.remove(&asset_id) {
            for dependent in revs {
                if let Some(fwd) = self.dependencies.get_mut(&dependent)
                    && fwd.remove(&asset_id)
                {
                    self.edge_count = self.edge_count.saturating_sub(1);
                }
            }
        }

        Ok(record)
    }

    /// 注册有向依赖边：`dependent_asset_id` 依赖 `dependency_asset_id`。
    ///
    /// 当 `dependency_asset_id` 发生热重载变更时，将级联失效 `dependent_asset_id`。
    /// 若该边会引入自环或有向环，则返回确定性错误且不修改图状态。
    pub fn register_dependency(
        &mut self,
        dependent_asset_id: u64,
        dependency_asset_id: u64,
    ) -> Result<(), HotReloadInvalidatorError> {
        if !self.nodes.contains_key(&dependent_asset_id) {
            return Err(HotReloadInvalidatorError::AssetNotFound {
                asset_id: dependent_asset_id,
            });
        }
        if !self.nodes.contains_key(&dependency_asset_id) {
            return Err(HotReloadInvalidatorError::AssetNotFound {
                asset_id: dependency_asset_id,
            });
        }
        if dependent_asset_id == dependency_asset_id {
            return Err(HotReloadInvalidatorError::SelfDependency {
                asset_id: dependent_asset_id,
            });
        }
        if self
            .dependencies
            .get(&dependent_asset_id)
            .is_some_and(|deps| deps.contains(&dependency_asset_id))
        {
            return Err(HotReloadInvalidatorError::DuplicateDependency {
                dependent_asset_id,
                dependency_asset_id,
            });
        }
        if self.edge_count >= self.config.max_edges {
            return Err(HotReloadInvalidatorError::EdgeCapacityExceeded {
                max_edges: self.config.max_edges,
            });
        }

        // 若 dependency 已经直接或间接依赖 dependent，则新增 (dependent -> dependency) 会闭合成环。
        if let Some(path) = self.find_dependency_path(dependency_asset_id, dependent_asset_id) {
            let mut cycle_path = Vec::with_capacity(path.len().saturating_add(1));
            cycle_path.push(dependent_asset_id);
            cycle_path.extend(path);
            return Err(HotReloadInvalidatorError::CycleDetected {
                dependent_asset_id,
                dependency_asset_id,
                cycle_path,
            });
        }

        if let Some(deps) = self.dependencies.get_mut(&dependent_asset_id) {
            deps.insert(dependency_asset_id);
        }
        if let Some(revs) = self.dependents.get_mut(&dependency_asset_id) {
            revs.insert(dependent_asset_id);
        }
        self.edge_count = self.edge_count.saturating_add(1);
        Ok(())
    }

    /// 注销有向依赖边：`dependent_asset_id` 依赖 `dependency_asset_id`。
    pub fn unregister_dependency(
        &mut self,
        dependent_asset_id: u64,
        dependency_asset_id: u64,
    ) -> Result<(), HotReloadInvalidatorError> {
        if !self.nodes.contains_key(&dependent_asset_id) {
            return Err(HotReloadInvalidatorError::AssetNotFound {
                asset_id: dependent_asset_id,
            });
        }
        if !self.nodes.contains_key(&dependency_asset_id) {
            return Err(HotReloadInvalidatorError::AssetNotFound {
                asset_id: dependency_asset_id,
            });
        }
        let removed_fwd = self
            .dependencies
            .get_mut(&dependent_asset_id)
            .is_some_and(|deps| deps.remove(&dependency_asset_id));
        if !removed_fwd {
            return Err(HotReloadInvalidatorError::DependencyNotFound {
                dependent_asset_id,
                dependency_asset_id,
            });
        }
        if let Some(revs) = self.dependents.get_mut(&dependency_asset_id) {
            revs.remove(&dependent_asset_id);
        }
        self.edge_count = self.edge_count.saturating_sub(1);
        Ok(())
    }

    /// 只读预览给定变更根资产集合的拓扑级联失效计划（不递增世代号，不写入历史）。
    pub fn preview_invalidation(
        &self,
        changed_roots: &[u64],
    ) -> Result<HotReloadInvalidationPlan, HotReloadInvalidatorError> {
        let next_seq = self.invalidation_sequence.saturating_add(1);
        self.compute_invalidation_plan(changed_roots, next_seq)
    }

    /// 计算给定变更根资产集合的确定性级联失效计划，递增全部受影响资产世代号并记录失效历史。
    pub fn plan_and_apply_invalidation(
        &mut self,
        changed_roots: &[u64],
    ) -> Result<HotReloadInvalidationPlan, HotReloadInvalidatorError> {
        let next_seq = self.invalidation_sequence.saturating_add(1);
        let plan = self.compute_invalidation_plan(changed_roots, next_seq)?;

        for layer in &plan.layers {
            for entry in &layer.entries {
                if let Some(rec) = self.nodes.get_mut(&entry.asset_id) {
                    rec.generation = entry.new_generation;
                    rec.invalidation_count = rec.invalidation_count.saturating_add(1);
                    rec.last_invalidated_seq = Some(plan.sequence);
                }
            }
        }

        self.invalidation_sequence = plan.sequence;
        self.total_invalidated_asset_instances = self
            .total_invalidated_asset_instances
            .saturating_add(u64::from(plan.total_affected_assets));

        let layer_count = u32::try_from(plan.layers.len()).unwrap_or(u32::MAX);
        self.history.insert(
            plan.sequence,
            HotReloadInvalidationHistoryEntry {
                sequence: plan.sequence,
                root_assets: plan.root_assets.clone(),
                total_affected_assets: plan.total_affected_assets,
                layer_count,
                max_depth: plan.max_depth,
                plan_hash: plan.plan_hash,
            },
        );
        while self.history.len() > self.config.max_history_entries {
            if let Some(oldest_key) = self.history.keys().next().copied() {
                self.history.remove(&oldest_key);
            } else {
                break;
            }
        }

        Ok(plan)
    }

    /// 按计划序号升序返回当前保留的全部失效历史记录。
    #[must_use]
    pub fn invalidation_history(&self) -> Vec<&HotReloadInvalidationHistoryEntry> {
        self.history.values().collect()
    }

    /// 返回最近一次失效历史记录。
    #[must_use]
    pub fn latest_invalidation(&self) -> Option<&HotReloadInvalidationHistoryEntry> {
        self.history.values().next_back()
    }

    /// 查询单个资产节点的直接与传递依赖度统计信息。
    #[must_use]
    pub fn asset_degree_stats(&self, asset_id: u64) -> Option<AssetDependencyDegreeStats> {
        let rec = self.nodes.get(&asset_id)?;
        let in_degree = self
            .dependencies
            .get(&asset_id)
            .map_or(0, |s| u32::try_from(s.len()).unwrap_or(u32::MAX));
        let out_degree = self
            .dependents
            .get(&asset_id)
            .map_or(0, |s| u32::try_from(s.len()).unwrap_or(u32::MAX));
        let transitive_deps = self.collect_reachable(asset_id, &self.dependencies);
        let transitive_revs = self.collect_reachable(asset_id, &self.dependents);

        Some(AssetDependencyDegreeStats {
            asset_id,
            in_degree,
            out_degree,
            transitive_dependency_count: u32::try_from(transitive_deps.len()).unwrap_or(u32::MAX),
            transitive_dependent_count: u32::try_from(transitive_revs.len()).unwrap_or(u32::MAX),
            generation: rec.generation,
            invalidation_count: rec.invalidation_count,
        })
    }

    /// 计算全图拓扑与失效统计摘要。
    #[must_use]
    pub fn graph_stats(&self) -> HotReloadGraphStats {
        let mut root_node_count = 0_u32;
        let mut leaf_node_count = 0_u32;
        let mut isolated_node_count = 0_u32;
        let mut max_in_degree = 0_u32;
        let mut max_out_degree = 0_u32;

        for &asset_id in self.nodes.keys() {
            let in_deg = self
                .dependencies
                .get(&asset_id)
                .map_or(0, |s| u32::try_from(s.len()).unwrap_or(u32::MAX));
            let out_deg = self
                .dependents
                .get(&asset_id)
                .map_or(0, |s| u32::try_from(s.len()).unwrap_or(u32::MAX));
            if in_deg == 0 {
                root_node_count = root_node_count.saturating_add(1);
            }
            if out_deg == 0 {
                leaf_node_count = leaf_node_count.saturating_add(1);
            }
            if in_deg == 0 && out_deg == 0 {
                isolated_node_count = isolated_node_count.saturating_add(1);
            }
            if in_deg > max_in_degree {
                max_in_degree = in_deg;
            }
            if out_deg > max_out_degree {
                max_out_degree = out_deg;
            }
        }

        let max_dag_depth = self.compute_full_dag_max_depth();

        HotReloadGraphStats {
            node_count: u32::try_from(self.nodes.len()).unwrap_or(u32::MAX),
            edge_count: u32::try_from(self.edge_count).unwrap_or(u32::MAX),
            root_node_count,
            leaf_node_count,
            isolated_node_count,
            max_in_degree,
            max_out_degree,
            max_dag_depth,
            total_invalidation_runs: self.invalidation_sequence,
            total_invalidated_asset_instances: self.total_invalidated_asset_instances,
            retained_history_count: u32::try_from(self.history.len()).unwrap_or(u32::MAX),
        }
    }

    /// 计算域分离 BLAKE3 确定性状态哈希（不包含瞬态 `pie_snapshot`）。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_HOT_RELOAD_DEPENDENCY_GRAPH_INVALIDATOR_STATE_HASH_DOMAIN);
        hasher.update(&(self.config.max_nodes as u64).to_le_bytes());
        hasher.update(&(self.config.max_edges as u64).to_le_bytes());
        hasher.update(&(self.config.max_history_entries as u64).to_le_bytes());

        hasher.update(&(self.nodes.len() as u64).to_le_bytes());
        for rec in self.nodes.values() {
            hasher.update(&rec.asset_id.to_le_bytes());
            hasher.update(&rec.generation.to_le_bytes());
            hasher.update(&rec.invalidation_count.to_le_bytes());
            match rec.last_invalidated_seq {
                Some(seq) => {
                    hasher.update(&[1_u8]);
                    hasher.update(&seq.to_le_bytes());
                }
                None => {
                    hasher.update(&[0_u8]);
                }
            }
        }

        hasher.update(&(self.edge_count as u64).to_le_bytes());
        hasher.update(&(self.dependencies.len() as u64).to_le_bytes());
        for (&dependent_id, deps) in &self.dependencies {
            hasher.update(&dependent_id.to_le_bytes());
            hasher.update(&(deps.len() as u64).to_le_bytes());
            for &dep_id in deps {
                hasher.update(&dep_id.to_le_bytes());
            }
        }

        hasher.update(&self.invalidation_sequence.to_le_bytes());
        hasher.update(&self.total_invalidated_asset_instances.to_le_bytes());

        hasher.update(&(self.history.len() as u64).to_le_bytes());
        for item in self.history.values() {
            hasher.update(&item.sequence.to_le_bytes());
            hasher.update(&(item.root_assets.len() as u64).to_le_bytes());
            for &root_id in &item.root_assets {
                hasher.update(&root_id.to_le_bytes());
            }
            hasher.update(&item.total_affected_assets.to_le_bytes());
            hasher.update(&item.layer_count.to_le_bytes());
            hasher.update(&item.max_depth.to_le_bytes());
            hasher.update(&item.plan_hash);
        }

        *hasher.finalize().as_bytes()
    }

    /// 返回小写十六进制编码的 BLAKE3 状态哈希（64 字符）。
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        blake3::Hash::from_bytes(self.state_hash())
            .to_hex()
            .to_string()
    }

    /// 清空全部图状态与失效历史以实现 PIE 零残留重置（保留初始配置）。
    pub fn reset_for_pie(&mut self) {
        self.nodes.clear();
        self.dependencies.clear();
        self.dependents.clear();
        self.edge_count = 0;
        self.invalidation_sequence = 0;
        self.total_invalidated_asset_instances = 0;
        self.history.clear();
    }

    fn compute_invalidation_plan(
        &self,
        changed_roots: &[u64],
        sequence: u64,
    ) -> Result<HotReloadInvalidationPlan, HotReloadInvalidatorError> {
        if changed_roots.is_empty() {
            return Err(HotReloadInvalidatorError::EmptyRootSet);
        }

        let mut root_set = BTreeSet::new();
        for &id in changed_roots {
            root_set.insert(id);
        }
        for &id in &root_set {
            if !self.nodes.contains_key(&id) {
                return Err(HotReloadInvalidatorError::AssetNotFound { asset_id: id });
            }
        }

        // 1. 收集从根集合沿 dependents 边可达的全部受影响节点集合。
        let mut affected = BTreeSet::new();
        let mut frontier: BTreeSet<u64> = root_set.clone();
        while let Some(current) = frontier.pop_first() {
            if !affected.insert(current) {
                continue;
            }
            if let Some(revs) = self.dependents.get(&current) {
                for &next in revs {
                    if !affected.contains(&next) {
                        frontier.insert(next);
                    }
                }
            }
        }

        // 2. 在受影响子图内计算入度与直接受影响上游列表。
        let mut in_degree: BTreeMap<u64, u32> = BTreeMap::new();
        let mut direct_affected_deps: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut current_layer_nodes = BTreeSet::new();

        for &node_id in &affected {
            let mut deps_in_subgraph = Vec::new();
            if let Some(deps) = self.dependencies.get(&node_id) {
                for &dep in deps {
                    if affected.contains(&dep) {
                        deps_in_subgraph.push(dep);
                    }
                }
            }
            let deg = u32::try_from(deps_in_subgraph.len()).unwrap_or(u32::MAX);
            in_degree.insert(node_id, deg);
            direct_affected_deps.insert(node_id, deps_in_subgraph);
            if deg == 0 {
                current_layer_nodes.insert(node_id);
            }
        }

        // 3. Kahn 分层拓扑排序：同层使用 BTreeSet 严格按 asset_id 升序。
        let mut layers = Vec::new();
        let mut level = 0_u32;

        while !current_layer_nodes.is_empty() {
            let mut next_layer_nodes = BTreeSet::new();
            let mut entries = Vec::with_capacity(current_layer_nodes.len());

            for &asset_id in &current_layer_nodes {
                let prev_gen = self.nodes.get(&asset_id).map_or(0, |r| r.generation);
                let new_gen = prev_gen.saturating_add(1);
                let deps_vec = direct_affected_deps.remove(&asset_id).unwrap_or_default();
                entries.push(HotReloadInvalidationEntry {
                    asset_id,
                    level,
                    is_root: root_set.contains(&asset_id),
                    previous_generation: prev_gen,
                    new_generation: new_gen,
                    direct_affected_dependencies: deps_vec,
                });

                if let Some(revs) = self.dependents.get(&asset_id) {
                    for &down in revs {
                        if let Some(deg) = in_degree.get_mut(&down)
                            && *deg > 0
                        {
                            *deg -= 1;
                            if *deg == 0 {
                                next_layer_nodes.insert(down);
                            }
                        }
                    }
                }
            }

            layers.push(HotReloadTopologyLayer { level, entries });
            current_layer_nodes = next_layer_nodes;
            level = level.saturating_add(1);
        }

        let root_assets: Vec<u64> = root_set.into_iter().collect();
        let total_affected_assets = u32::try_from(affected.len()).unwrap_or(u32::MAX);
        let max_depth = layers.last().map_or(0, |l| l.level);
        let plan_hash = compute_plan_hash(
            sequence,
            &root_assets,
            &layers,
            total_affected_assets,
            max_depth,
        );

        Ok(HotReloadInvalidationPlan {
            sequence,
            root_assets,
            layers,
            total_affected_assets,
            max_depth,
            plan_hash,
        })
    }

    /// 沿 `dependencies` 方向确定性查找从 `start` 到 `target` 的最短路径（用于环路检测）。
    fn find_dependency_path(&self, start: u64, target: u64) -> Option<Vec<u64>> {
        let mut parent: BTreeMap<u64, u64> = BTreeMap::new();
        let mut visited: BTreeSet<u64> = BTreeSet::new();
        let mut current_level: BTreeSet<u64> = BTreeSet::new();
        visited.insert(start);
        current_level.insert(start);

        while !current_level.is_empty() {
            let mut next_level = BTreeSet::new();
            for &node in &current_level {
                if let Some(deps) = self.dependencies.get(&node) {
                    for &dep in deps {
                        if dep == target {
                            parent.insert(dep, node);
                            let mut path = vec![target];
                            let mut cursor = target;
                            while let Some(&prev) = parent.get(&cursor) {
                                path.push(prev);
                                if prev == start {
                                    break;
                                }
                                cursor = prev;
                            }
                            path.reverse();
                            return Some(path);
                        }
                        if visited.insert(dep) {
                            parent.insert(dep, node);
                            next_level.insert(dep);
                        }
                    }
                }
            }
            current_level = next_level;
        }

        None
    }

    /// 沿给定邻接表收集从 `start` 出发可达的全部节点（不含 `start` 本身）。
    fn collect_reachable(
        &self,
        start: u64,
        adjacency: &BTreeMap<u64, BTreeSet<u64>>,
    ) -> BTreeSet<u64> {
        let mut visited = BTreeSet::new();
        let mut frontier = BTreeSet::new();
        if let Some(neighbors) = adjacency.get(&start) {
            for &next in neighbors {
                frontier.insert(next);
            }
        }
        while let Some(node) = frontier.pop_first() {
            if !visited.insert(node) {
                continue;
            }
            if let Some(neighbors) = adjacency.get(&node) {
                for &next in neighbors {
                    if next != start && !visited.contains(&next) {
                        frontier.insert(next);
                    }
                }
            }
        }
        visited
    }

    fn compute_full_dag_max_depth(&self) -> u32 {
        if self.nodes.is_empty() {
            return 0;
        }
        let mut in_degree: BTreeMap<u64, u32> = BTreeMap::new();
        let mut current_layer = BTreeSet::new();
        for &node_id in self.nodes.keys() {
            let deg = self
                .dependencies
                .get(&node_id)
                .map_or(0, |s| u32::try_from(s.len()).unwrap_or(u32::MAX));
            in_degree.insert(node_id, deg);
            if deg == 0 {
                current_layer.insert(node_id);
            }
        }

        let mut max_level = 0_u32;
        let mut level = 0_u32;
        while !current_layer.is_empty() {
            max_level = level;
            let mut next_layer = BTreeSet::new();
            for &node_id in &current_layer {
                if let Some(revs) = self.dependents.get(&node_id) {
                    for &down in revs {
                        if let Some(deg) = in_degree.get_mut(&down)
                            && *deg > 0
                        {
                            *deg -= 1;
                            if *deg == 0 {
                                next_layer.insert(down);
                            }
                        }
                    }
                }
            }
            current_layer = next_layer;
            level = level.saturating_add(1);
        }
        max_level
    }
}

impl PieParticipant for AssetHotReloadDependencyGraphInvalidator {
    fn participant_name(&self) -> &'static str {
        "assets.asset_hot_reload_dependency_graph_invalidator"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(InvalidatorPieSnapshot {
            config: self.config,
            nodes: self.nodes.clone(),
            dependencies: self.dependencies.clone(),
            dependents: self.dependents.clone(),
            edge_count: self.edge_count,
            invalidation_sequence: self.invalidation_sequence,
            total_invalidated_asset_instances: self.total_invalidated_asset_instances,
            history: self.history.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.nodes = snapshot.nodes;
            self.dependencies = snapshot.dependencies;
            self.dependents = snapshot.dependents;
            self.edge_count = snapshot.edge_count;
            self.invalidation_sequence = snapshot.invalidation_sequence;
            self.total_invalidated_asset_instances = snapshot.total_invalidated_asset_instances;
            self.history = snapshot.history;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn compute_plan_hash(
    sequence: u64,
    root_assets: &[u64],
    layers: &[HotReloadTopologyLayer],
    total_affected_assets: u32,
    max_depth: u32,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ASSET_HOT_RELOAD_DEPENDENCY_GRAPH_PLAN_HASH_DOMAIN);
    hasher.update(&sequence.to_le_bytes());
    hasher.update(&(root_assets.len() as u64).to_le_bytes());
    for &root_id in root_assets {
        hasher.update(&root_id.to_le_bytes());
    }
    hasher.update(&total_affected_assets.to_le_bytes());
    hasher.update(&max_depth.to_le_bytes());
    hasher.update(&(layers.len() as u64).to_le_bytes());
    for layer in layers {
        hasher.update(&layer.level.to_le_bytes());
        hasher.update(&(layer.entries.len() as u64).to_le_bytes());
        for entry in &layer.entries {
            hasher.update(&entry.asset_id.to_le_bytes());
            hasher.update(&entry.level.to_le_bytes());
            hasher.update(&[u8::from(entry.is_root)]);
            hasher.update(&entry.previous_generation.to_le_bytes());
            hasher.update(&entry.new_generation.to_le_bytes());
            hasher.update(&(entry.direct_affected_dependencies.len() as u64).to_le_bytes());
            for &dep_id in &entry.direct_affected_dependencies {
                hasher.update(&dep_id.to_le_bytes());
            }
        }
    }
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_invalidator() -> AssetHotReloadDependencyGraphInvalidator {
        AssetHotReloadDependencyGraphInvalidator::new(HotReloadInvalidatorConfig {
            max_nodes: 64,
            max_edges: 128,
            max_history_entries: 4,
        })
        .expect("valid test config")
    }

    #[test]
    fn register_unregister_and_cycle_rejection_preserves_graph_integrity() {
        let mut inv = test_invalidator();
        for id in [10, 20, 30] {
            inv.register_asset(id).expect("register asset");
        }
        assert_eq!(
            inv.register_asset(10),
            Err(HotReloadInvalidatorError::DuplicateAsset { asset_id: 10 })
        );
        assert!(!inv.ensure_asset(10).expect("ensure existing"));
        assert!(inv.ensure_asset(40).expect("ensure new"));

        // 20 依赖 10，30 依赖 20
        inv.register_dependency(20, 10).expect("20 -> 10");
        inv.register_dependency(30, 20).expect("30 -> 20");
        assert_eq!(inv.edge_count(), 2);

        // 自环拒绝
        assert_eq!(
            inv.register_dependency(10, 10),
            Err(HotReloadInvalidatorError::SelfDependency { asset_id: 10 })
        );

        // 10 依赖 30 将形成 10 -> 30 -> 20 -> 10 闭环，必须拒绝且不改变状态哈希
        let hash_before = inv.state_hash();
        let err = inv
            .register_dependency(10, 30)
            .expect_err("cycle must be rejected");
        assert_eq!(
            err,
            HotReloadInvalidatorError::CycleDetected {
                dependent_asset_id: 10,
                dependency_asset_id: 30,
                cycle_path: vec![10, 30, 20, 10],
            }
        );
        assert_eq!(inv.state_hash(), hash_before);
        assert_eq!(inv.edge_count(), 2);

        // 注销中间节点 20 应自动清理入边与出边
        let removed = inv.unregister_asset(20).expect("unregister 20");
        assert_eq!(removed.asset_id, 20);
        assert_eq!(removed.generation, 1);
        assert_eq!(inv.edge_count(), 0);
        assert_eq!(inv.dependencies_of(30), Some(vec![]));
        assert_eq!(inv.dependents_of(10), Some(vec![]));
    }

    #[test]
    fn topological_layered_invalidation_orders_by_level_then_asset_id_and_increments_generations() {
        let mut inv = test_invalidator();
        // 构建菱形 + 独立分支：
        // 根 1 被 30 和 20 依赖；50 同时依赖 20 与 30；60 依赖 50；99 独立不受影响
        for id in [1, 20, 30, 50, 60, 99] {
            inv.register_asset(id).expect("register");
        }
        inv.register_dependency(30, 1).expect("30 -> 1");
        inv.register_dependency(20, 1).expect("20 -> 1");
        inv.register_dependency(50, 30).expect("50 -> 30");
        inv.register_dependency(50, 20).expect("50 -> 20");
        inv.register_dependency(60, 50).expect("60 -> 50");

        let preview = inv.preview_invalidation(&[1]).expect("preview");
        assert_eq!(inv.asset_generation(1), Some(1));
        assert_eq!(inv.invalidation_sequence(), 0);

        let plan = inv.plan_and_apply_invalidation(&[1]).expect("apply");
        assert_eq!(plan, preview);
        assert_eq!(plan.sequence, 1);
        assert_eq!(plan.root_assets, vec![1]);
        assert_eq!(plan.total_affected_assets, 5);
        assert_eq!(plan.max_depth, 3);
        assert_eq!(plan.layers.len(), 4);

        // Level 0: [1]
        assert_eq!(plan.layers[0].level, 0);
        assert_eq!(plan.layers[0].entries.len(), 1);
        assert_eq!(plan.layers[0].entries[0].asset_id, 1);
        assert!(plan.layers[0].entries[0].is_root);

        // Level 1: [20, 30]（严格按 asset_id 升序）
        assert_eq!(plan.layers[1].level, 1);
        let l1_ids: Vec<u64> = plan.layers[1].entries.iter().map(|e| e.asset_id).collect();
        assert_eq!(l1_ids, vec![20, 30]);

        // Level 2: [50]，直接受影响上游为 [20, 30]
        assert_eq!(plan.layers[2].level, 2);
        assert_eq!(plan.layers[2].entries[0].asset_id, 50);
        assert_eq!(
            plan.layers[2].entries[0].direct_affected_dependencies,
            vec![20, 30]
        );

        // Level 3: [60]
        assert_eq!(plan.layers[3].level, 3);
        assert_eq!(plan.layers[3].entries[0].asset_id, 60);
        assert_eq!(plan.flattened_reload_order(), vec![1, 20, 30, 50, 60]);
        assert_eq!(plan.plan_hash_hex().len(), 64);

        // 世代号校验：受影响资产递增至 2，独立节点 99 保持 1
        for id in [1, 20, 30, 50, 60] {
            assert_eq!(inv.asset_generation(id), Some(2));
        }
        assert_eq!(inv.asset_generation(99), Some(1));
    }

    #[test]
    fn multi_root_overlapping_invalidation_deduplicates_and_respects_inter_root_edges() {
        let mut inv = test_invalidator();
        // 10 <- 20 <- 30；同时将 30 与 10（以及重复的 10）作为变更根传入
        for id in [10, 20, 30] {
            inv.register_asset(id).expect("register");
        }
        inv.register_dependency(20, 10).expect("20 -> 10");
        inv.register_dependency(30, 20).expect("30 -> 20");

        let plan = inv
            .plan_and_apply_invalidation(&[30, 10, 10])
            .expect("multi root plan");
        assert_eq!(plan.root_assets, vec![10, 30]);
        assert_eq!(plan.total_affected_assets, 3);
        assert_eq!(plan.flattened_reload_order(), vec![10, 20, 30]);
        assert!(plan.layers[0].entries[0].is_root);
        assert!(!plan.layers[1].entries[0].is_root);
        assert!(plan.layers[2].entries[0].is_root);
    }

    #[test]
    fn history_fifo_eviction_and_degree_graph_statistics() {
        let mut inv = test_invalidator(); // max_history_entries = 4
        for id in [1, 2, 3, 4, 5] {
            inv.register_asset(id).expect("register");
        }
        // 2, 3 依赖 1；4 依赖 2；5 孤立
        inv.register_dependency(2, 1).expect("2 -> 1");
        inv.register_dependency(3, 1).expect("3 -> 1");
        inv.register_dependency(4, 2).expect("4 -> 2");

        for _ in 0..6 {
            inv.plan_and_apply_invalidation(&[1]).expect("invalidate 1");
        }

        // 仅保留最近 4 条历史（序号 3, 4, 5, 6）
        let seqs: Vec<u64> = inv
            .invalidation_history()
            .into_iter()
            .map(|h| h.sequence)
            .collect();
        assert_eq!(seqs, vec![3, 4, 5, 6]);
        assert_eq!(inv.latest_invalidation().map(|h| h.sequence), Some(6));

        let deg1 = inv.asset_degree_stats(1).expect("stats 1");
        assert_eq!(deg1.in_degree, 0);
        assert_eq!(deg1.out_degree, 2);
        assert_eq!(deg1.transitive_dependency_count, 0);
        assert_eq!(deg1.transitive_dependent_count, 3);
        assert_eq!(deg1.generation, 7);
        assert_eq!(deg1.invalidation_count, 6);

        let deg4 = inv.asset_degree_stats(4).expect("stats 4");
        assert_eq!(deg4.in_degree, 1);
        assert_eq!(deg4.out_degree, 0);
        assert_eq!(deg4.transitive_dependency_count, 2);
        assert_eq!(deg4.transitive_dependent_count, 0);

        let gstats = inv.graph_stats();
        assert_eq!(gstats.node_count, 5);
        assert_eq!(gstats.edge_count, 3);
        assert_eq!(gstats.root_node_count, 2); // 1, 5
        assert_eq!(gstats.leaf_node_count, 3); // 3, 4, 5
        assert_eq!(gstats.isolated_node_count, 1); // 5
        assert_eq!(gstats.max_in_degree, 1);
        assert_eq!(gstats.max_out_degree, 2);
        assert_eq!(gstats.max_dag_depth, 2);
        assert_eq!(gstats.total_invalidation_runs, 6);
        assert_eq!(gstats.total_invalidated_asset_instances, 24);
        assert_eq!(gstats.retained_history_count, 4);
    }

    #[test]
    fn permutation_invariance_and_pie_snapshot_zero_residue() {
        let cfg = HotReloadInvalidatorConfig::default();
        let mut inv_a = AssetHotReloadDependencyGraphInvalidator::new(cfg).expect("inv a");
        let mut inv_b = AssetHotReloadDependencyGraphInvalidator::new(cfg).expect("inv b");

        let nodes = [100_u64, 200, 300, 400];
        let edges = [(200_u64, 100_u64), (300, 100), (400, 200), (400, 300)];

        for id in nodes {
            inv_a.register_asset(id).expect("a node");
        }
        for id in nodes.into_iter().rev() {
            inv_b.register_asset(id).expect("b node");
        }
        for (dep_on, dep) in edges {
            inv_a.register_dependency(dep_on, dep).expect("a edge");
        }
        for (dep_on, dep) in edges.into_iter().rev() {
            inv_b.register_dependency(dep_on, dep).expect("b edge");
        }

        assert_eq!(inv_a.state_hash(), inv_b.state_hash());
        assert_eq!(inv_a.state_hash_hex(), inv_b.state_hash_hex());
        assert_eq!(inv_a.state_hash_hex().len(), 64);

        let plan_a = inv_a.plan_and_apply_invalidation(&[100]).expect("plan a");
        let plan_b = inv_b.plan_and_apply_invalidation(&[100]).expect("plan b");
        assert_eq!(plan_a, plan_b);
        assert_eq!(inv_a.state_hash(), inv_b.state_hash());

        // PIE 5 方法完整回滚校验
        let baseline_hash = PieParticipant::state_hash(&inv_a);
        assert_eq!(
            inv_a.participant_name(),
            "assets.asset_hot_reload_dependency_graph_invalidator"
        );
        inv_a.capture_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&inv_a), baseline_hash);

        inv_a.register_asset(500).expect("pie node");
        inv_a.register_dependency(500, 400).expect("pie edge");
        inv_a
            .plan_and_apply_invalidation(&[100])
            .expect("pie invalidate");
        assert_ne!(PieParticipant::state_hash(&inv_a), baseline_hash);

        inv_a.reset_pie_state();
        assert_eq!(inv_a.node_count(), 0);
        assert_eq!(inv_a.edge_count(), 0);
        assert_eq!(inv_a.invalidation_sequence(), 0);
        assert!(inv_a.invalidation_history().is_empty());

        inv_a.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&inv_a), baseline_hash);
        assert_eq!(inv_a.node_count(), 4);
        assert!(!inv_a.contains_asset(500));
        assert_eq!(inv_a.asset_generation(400), Some(2));
    }

    #[test]
    fn validation_and_capacity_error_guards() {
        assert_eq!(
            AssetHotReloadDependencyGraphInvalidator::new(HotReloadInvalidatorConfig {
                max_nodes: 0,
                max_edges: 1,
                max_history_entries: 1,
            }),
            Err(HotReloadInvalidatorError::ZeroMaxNodes)
        );
        assert_eq!(
            AssetHotReloadDependencyGraphInvalidator::new(HotReloadInvalidatorConfig {
                max_nodes: 1,
                max_edges: 0,
                max_history_entries: 1,
            }),
            Err(HotReloadInvalidatorError::ZeroMaxEdges)
        );
        assert_eq!(
            AssetHotReloadDependencyGraphInvalidator::new(HotReloadInvalidatorConfig {
                max_nodes: 1,
                max_edges: 1,
                max_history_entries: 0,
            }),
            Err(HotReloadInvalidatorError::ZeroMaxHistoryEntries)
        );

        let mut inv = AssetHotReloadDependencyGraphInvalidator::new(HotReloadInvalidatorConfig {
            max_nodes: 2,
            max_edges: 1,
            max_history_entries: 2,
        })
        .expect("tiny valid config");

        inv.register_asset(1).expect("node 1");
        inv.register_asset(2).expect("node 2");
        assert_eq!(
            inv.register_asset(3),
            Err(HotReloadInvalidatorError::NodeCapacityExceeded { max_nodes: 2 })
        );
        inv.register_dependency(2, 1).expect("edge 2->1");
        assert_eq!(
            inv.register_dependency(2, 1),
            Err(HotReloadInvalidatorError::DuplicateDependency {
                dependent_asset_id: 2,
                dependency_asset_id: 1,
            })
        );
        assert_eq!(
            inv.plan_and_apply_invalidation(&[]),
            Err(HotReloadInvalidatorError::EmptyRootSet)
        );
        assert_eq!(
            inv.plan_and_apply_invalidation(&[999]),
            Err(HotReloadInvalidatorError::AssetNotFound { asset_id: 999 })
        );
        assert_eq!(
            inv.unregister_dependency(1, 2),
            Err(HotReloadInvalidatorError::DependencyNotFound {
                dependent_asset_id: 1,
                dependency_asset_id: 2,
            })
        );
    }
}

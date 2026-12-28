//! Deterministic Verlet rope and articulated chain constraint solver.
//!
//! SSOT for soft-body rope and chain particle simulation in `unbound-engine-physics`:
//! manages pinned anchors, particle current/previous positions, distance and angular bend
//! constraints, length-overstretch rebound clamping, deterministic PBD/Gauss-Seidel relaxation,
//! domain-separated BLAKE3 state hashing, and zero-residue PIE snapshot/reset semantics.

use std::collections::BTreeMap;
use std::f32::consts::PI;
use std::fmt;

use glam::Vec3;
use serde::{Deserialize, Serialize};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

use crate::determinism::{det_acos, det_cos, det_sin, det_sqrt};

/// Domain separator for BLAKE3 state hashing of [`SoftBodyChainSolver`].
pub const SOFT_BODY_CHAIN_HASH_DOMAIN: &[u8] = b"unbound.physics.soft_body_chain.v1";

/// Default Verlet velocity damping factor (`0.0` = undamped, `1.0` = full stop).
pub const DEFAULT_CHAIN_DAMPING: f32 = 0.02;
/// Default gravitational acceleration vector in world space (m/s^2).
pub const DEFAULT_CHAIN_GRAVITY: [f32; 3] = [0.0, -9.81, 0.0];
/// Default number of deterministic PBD/Gauss-Seidel constraint projection passes per step.
pub const DEFAULT_CHAIN_SOLVER_ITERATIONS: u32 = 8;
/// Maximum allowed solver iterations per step to prevent unbounded CPU stalls.
pub const MAX_CHAIN_SOLVER_ITERATIONS: u32 = 256;
/// Default maximum particle speed clamp in m/s.
pub const DEFAULT_CHAIN_MAX_SPEED: f32 = 50.0;
/// Default maximum allowed stretch ratio before hard rebound clamping engages.
pub const DEFAULT_MAX_STRETCH_RATIO: f32 = 1.15;

const EPSILON_LEN_SQ: f32 = 1.0e-12;
const EPSILON_WEIGHT: f32 = 1.0e-12;
const MAX_FINITE_FORCE: f32 = 1.0e6;
const MAX_FINITE_INV_MASS: f32 = 1.0e6;

/// Stable deterministic identifier for a soft-body rope or chain instance.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct ChainId(pub u64);

impl ChainId {
    /// Creates a new [`ChainId`] from a raw `u64` value.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the underlying `u64` identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Explicit error enum returned by strict chain mutation and validation APIs.
#[derive(Debug, Clone, PartialEq)]
pub enum SoftBodyChainError {
    /// Target chain ID does not exist in the solver.
    ChainNotFound(ChainId),
    /// A chain with the same [`ChainId`] is already registered.
    DuplicateChainId(ChainId),
    /// Referenced node index exceeds the chain's node count.
    NodeIndexOutOfBounds {
        chain_id: ChainId,
        node_index: usize,
        node_count: usize,
    },
    /// Distance constraint references identical or invalid node endpoints.
    InvalidConstraintNodes {
        chain_id: ChainId,
        node_a: usize,
        node_b: usize,
    },
    /// Angle constraint references duplicate or invalid node indices.
    InvalidAngleConstraintNodes {
        chain_id: ChainId,
        node_a: usize,
        node_pivot: usize,
        node_b: usize,
    },
    /// Timestep `dt` was non-finite or `<= 0.0`.
    InvalidTimestep(f32),
    /// An input vector or scalar contained `NaN` or `+/-Inf`.
    NonFiniteInput { field: &'static str },
    /// A constraint rest length was negative or non-finite.
    InvalidRestLength(f32),
    /// An angle limit was outside `[0.0, PI]` or non-finite.
    InvalidAngleLimit(f32),
}

impl fmt::Display for SoftBodyChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChainNotFound(id) => write!(f, "soft-body chain {} not found", id.0),
            Self::DuplicateChainId(id) => write!(f, "soft-body chain {} already exists", id.0),
            Self::NodeIndexOutOfBounds {
                chain_id,
                node_index,
                node_count,
            } => write!(
                f,
                "node index {node_index} out of bounds for chain {} (len={node_count})",
                chain_id.0
            ),
            Self::InvalidConstraintNodes {
                chain_id,
                node_a,
                node_b,
            } => write!(
                f,
                "invalid distance constraint endpoints ({node_a}, {node_b}) in chain {}",
                chain_id.0
            ),
            Self::InvalidAngleConstraintNodes {
                chain_id,
                node_a,
                node_pivot,
                node_b,
            } => write!(
                f,
                "invalid angle constraint nodes ({node_a}, {node_pivot}, {node_b}) in chain {}",
                chain_id.0
            ),
            Self::InvalidTimestep(dt) => write!(f, "invalid timestep dt={dt} (must be finite > 0)"),
            Self::NonFiniteInput { field } => {
                write!(f, "non-finite floating-point input for field `{field}`")
            }
            Self::InvalidRestLength(len) => {
                write!(f, "invalid rest length {len} (must be finite >= 0)")
            }
            Self::InvalidAngleLimit(rad) => {
                write!(
                    f,
                    "invalid angle limit {rad} rad (must be finite in 0..=PI)"
                )
            }
        }
    }
}

impl std::error::Error for SoftBodyChainError {}

/// Single particle node in a Verlet soft-body chain.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ChainNode {
    /// Whether this node is fixed (pinned anchor) and immune to integration/projection.
    pub pinned: bool,
    /// Inverse mass (`1.0 / mass`, or `0.0` for infinite mass / pinned nodes).
    pub inv_mass: f32,
    /// Current world-space particle position.
    pub position: [f32; 3],
    /// Previous-step world-space particle position for Verlet velocity reconstruction.
    pub prev_position: [f32; 3],
}

impl Default for ChainNode {
    fn default() -> Self {
        Self {
            pinned: false,
            inv_mass: 1.0,
            position: [0.0, 0.0, 0.0],
            prev_position: [0.0, 0.0, 0.0],
        }
    }
}

impl ChainNode {
    /// Creates a dynamic node at `position` with finite positive `mass` (non-positive/non-finite
    /// mass safely yields `inv_mass = 0.0`).
    #[must_use]
    pub fn dynamic(position: [f32; 3], mass: f32) -> Self {
        let pos = sanitize_array3_silent(position);
        let inv_mass = if mass.is_finite() && mass > 0.0 {
            normalize_zero((1.0 / mass).clamp(0.0, MAX_FINITE_INV_MASS))
        } else {
            0.0
        };
        Self {
            pinned: false,
            inv_mass,
            position: pos,
            prev_position: pos,
        }
    }

    /// Creates a pinned (immovable) anchor node at `position`.
    #[must_use]
    pub fn pinned(position: [f32; 3]) -> Self {
        let pos = sanitize_array3_silent(position);
        Self {
            pinned: true,
            inv_mass: 0.0,
            position: pos,
            prev_position: pos,
        }
    }

    /// Creates a node with explicit `inv_mass` and `pinned` flag.
    #[must_use]
    pub fn from_inv_mass(position: [f32; 3], inv_mass: f32, pinned: bool) -> Self {
        let pos = sanitize_array3_silent(position);
        let clean_inv_mass = if pinned || !inv_mass.is_finite() || inv_mass <= 0.0 {
            0.0
        } else {
            normalize_zero(inv_mass.clamp(0.0, MAX_FINITE_INV_MASS))
        };
        Self {
            pinned,
            inv_mass: clean_inv_mass,
            position: pos,
            prev_position: pos,
        }
    }

    #[inline]
    fn effective_inv_mass(&self, sanitized: &mut u32) -> f32 {
        if self.pinned {
            return 0.0;
        }
        sanitize_non_negative(self.inv_mass, 0.0, sanitized).clamp(0.0, MAX_FINITE_INV_MASS)
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bool(self.pinned);
        hasher.write_f32(self.inv_mass);
        for c in self.position {
            hasher.write_f32(c);
        }
        for c in self.prev_position {
            hasher.write_f32(c);
        }
    }
}

/// Pairwise distance constraint between two particle nodes in the same chain.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DistanceConstraint {
    /// Index of the first node.
    pub node_a: usize,
    /// Index of the second node.
    pub node_b: usize,
    /// Target rest length between `node_a` and `node_b` (`>= 0.0`).
    pub rest_length: f32,
    /// PBD positional relaxation stiffness in `[0.0, 1.0]`.
    pub stiffness: f32,
    /// Optional per-constraint maximum stretch ratio (`>= 1.0`). When `Some(r)` and `rest_length > 0`,
    /// any separation beyond `rest_length * r` is immediately clamped back (rebound).
    pub max_stretch_ratio: Option<f32>,
}

impl DistanceConstraint {
    /// Creates a new stiff distance constraint with default rebound fallback.
    #[must_use]
    pub const fn new(node_a: usize, node_b: usize, rest_length: f32) -> Self {
        Self {
            node_a,
            node_b,
            rest_length,
            stiffness: 1.0,
            max_stretch_ratio: None,
        }
    }

    /// Sets the relaxation stiffness (clamped to `[0.0, 1.0]` during solving).
    #[must_use]
    pub const fn with_stiffness(mut self, stiffness: f32) -> Self {
        self.stiffness = stiffness;
        self
    }

    /// Sets an explicit maximum stretch ratio for hard overstretch rebound clamping.
    #[must_use]
    pub const fn with_max_stretch_ratio(mut self, ratio: f32) -> Self {
        self.max_stretch_ratio = Some(ratio);
        self
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.node_a as u64);
        hasher.write_u64(self.node_b as u64);
        hasher.write_f32(self.rest_length);
        hasher.write_f32(self.stiffness);
        match self.max_stretch_ratio {
            Some(ratio) => {
                hasher.write_bool(true);
                hasher.write_f32(ratio);
            }
            None => {
                hasher.write_bool(false);
            }
        }
    }
}

/// Angular bend-limit constraint across three consecutive nodes (`node_a -> node_pivot -> node_b`).
///
/// Limits the bend angle between segment `(node_pivot - node_a)` and `(node_b - node_pivot)`
/// to `max_bend_angle_rad` (`0.0` = completely straight, `PI` = unrestricted fold).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AngleLimitConstraint {
    /// Incoming node index.
    pub node_a: usize,
    /// Center pivot node index.
    pub node_pivot: usize,
    /// Outgoing node index.
    pub node_b: usize,
    /// Maximum allowed bend angle in radians (`[0.0, PI]`).
    pub max_bend_angle_rad: f32,
    /// Angular correction stiffness in `[0.0, 1.0]`.
    pub stiffness: f32,
}

impl AngleLimitConstraint {
    /// Creates a new angular bend-limit constraint with full stiffness (`1.0`).
    #[must_use]
    pub const fn new(
        node_a: usize,
        node_pivot: usize,
        node_b: usize,
        max_bend_angle_rad: f32,
    ) -> Self {
        Self {
            node_a,
            node_pivot,
            node_b,
            max_bend_angle_rad,
            stiffness: 1.0,
        }
    }

    /// Sets angular correction stiffness (clamped to `[0.0, 1.0]` during solving).
    #[must_use]
    pub const fn with_stiffness(mut self, stiffness: f32) -> Self {
        self.stiffness = stiffness;
        self
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.node_a as u64);
        hasher.write_u64(self.node_pivot as u64);
        hasher.write_u64(self.node_b as u64);
        hasher.write_f32(self.max_bend_angle_rad);
        hasher.write_f32(self.stiffness);
    }
}

/// Configuration parameters controlling Verlet integration and constraint relaxation.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SoftBodyChainConfig {
    /// Per-step velocity damping factor in `[0.0, 1.0]`.
    pub damping: f32,
    /// Constant world-space gravitational acceleration (m/s^2).
    pub gravity: [f32; 3],
    /// Number of deterministic PBD/Gauss-Seidel constraint passes per fixed step.
    pub solver_iterations: u32,
    /// Maximum allowed particle speed in m/s (`>= 0.0`).
    pub max_speed: f32,
    /// Chain-wide fallback maximum stretch ratio (`>= 1.0`) for overstretch rebound clamping.
    pub max_stretch_ratio: f32,
}

impl Default for SoftBodyChainConfig {
    fn default() -> Self {
        Self {
            damping: DEFAULT_CHAIN_DAMPING,
            gravity: DEFAULT_CHAIN_GRAVITY,
            solver_iterations: DEFAULT_CHAIN_SOLVER_ITERATIONS,
            max_speed: DEFAULT_CHAIN_MAX_SPEED,
            max_stretch_ratio: DEFAULT_MAX_STRETCH_RATIO,
        }
    }
}

impl SoftBodyChainConfig {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(self.damping);
        for g in self.gravity {
            hasher.write_f32(g);
        }
        hasher.write_u32(self.solver_iterations);
        hasher.write_f32(self.max_speed);
        hasher.write_f32(self.max_stretch_ratio);
    }
}

/// Complete deterministic state of a single soft-body rope or chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainState {
    /// Per-chain simulation configuration.
    pub config: SoftBodyChainConfig,
    /// Ordered particle nodes along the chain.
    pub nodes: Vec<ChainNode>,
    /// Ordered distance constraints solved sequentially each iteration.
    pub distance_constraints: Vec<DistanceConstraint>,
    /// Ordered angular bend-limit constraints solved sequentially each iteration.
    pub angle_constraints: Vec<AngleLimitConstraint>,
    /// Pending single-step uniform external force (cleared after each valid step).
    pub pending_force: [f32; 3],
    /// Pending single-step per-node impulses keyed deterministically by node index.
    pub pending_impulses: BTreeMap<usize, [f32; 3]>,
    /// Maximum absolute distance constraint error observed on the most recent step.
    pub last_max_stretch_error: f32,
    /// Number of overstretch rebound corrections applied on the most recent step.
    pub last_rebound_count: u32,
}

impl Default for ChainState {
    fn default() -> Self {
        Self::new(SoftBodyChainConfig::default())
    }
}

impl ChainState {
    /// Creates an empty chain with the given configuration.
    #[must_use]
    pub fn new(config: SoftBodyChainConfig) -> Self {
        Self {
            config,
            nodes: Vec::new(),
            distance_constraints: Vec::new(),
            angle_constraints: Vec::new(),
            pending_force: [0.0, 0.0, 0.0],
            pending_impulses: BTreeMap::new(),
            last_max_stretch_error: 0.0,
            last_rebound_count: 0,
        }
    }

    /// Builds a uniform linear rope between `start` and `end` with `segment_count` segments
    /// (`segment_count + 1` nodes).
    ///
    /// When `segment_count == 0`, returns a safe single-node chain at `start` with zero constraints.
    #[must_use]
    pub fn rope(
        start: [f32; 3],
        end: [f32; 3],
        segment_count: usize,
        node_mass: f32,
        pin_start: bool,
        pin_end: bool,
        config: SoftBodyChainConfig,
    ) -> Self {
        let s = Vec3::from_array(sanitize_array3_silent(start));
        let e = Vec3::from_array(sanitize_array3_silent(end));
        let mut chain = Self::new(config);

        if segment_count == 0 {
            let node = if pin_start || pin_end {
                ChainNode::pinned(s.to_array())
            } else {
                ChainNode::dynamic(s.to_array(), node_mass)
            };
            chain.nodes.push(node);
            return chain;
        }

        let inv_segments = 1.0 / (segment_count as f32);
        let seg_len = det_sqrt((e - s).length_squared()) * inv_segments;

        for idx in 0..=segment_count {
            let t = (idx as f32) * inv_segments;
            let pos = s + (e - s) * t;
            let is_pinned = (idx == 0 && pin_start) || (idx == segment_count && pin_end);
            let node = if is_pinned {
                ChainNode::pinned(pos.to_array())
            } else {
                ChainNode::dynamic(pos.to_array(), node_mass)
            };
            chain.nodes.push(node);
        }

        for idx in 0..segment_count {
            chain.distance_constraints.push(DistanceConstraint::new(
                idx,
                idx + 1,
                normalize_zero(seg_len),
            ));
        }

        chain
    }

    /// Computes the total polyline length across all registered distance constraints.
    #[must_use]
    pub fn current_constraint_length(&self) -> f32 {
        let mut total = 0.0_f32;
        for c in &self.distance_constraints {
            if let (Some(a), Some(b)) = (self.nodes.get(c.node_a), self.nodes.get(c.node_b)) {
                let pa = Vec3::from_array(a.position);
                let pb = Vec3::from_array(b.position);
                total += det_sqrt((pb - pa).length_squared());
            }
        }
        normalize_zero(total)
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        self.config.write_to_hasher(hasher);

        hasher.write_u64(self.nodes.len() as u64);
        for node in &self.nodes {
            node.write_to_hasher(hasher);
        }

        hasher.write_u64(self.distance_constraints.len() as u64);
        for c in &self.distance_constraints {
            c.write_to_hasher(hasher);
        }

        hasher.write_u64(self.angle_constraints.len() as u64);
        for a in &self.angle_constraints {
            a.write_to_hasher(hasher);
        }

        for f in self.pending_force {
            hasher.write_f32(f);
        }

        hasher.write_u64(self.pending_impulses.len() as u64);
        for (&node_idx, imp) in &self.pending_impulses {
            hasher.write_u64(node_idx as u64);
            for c in *imp {
                hasher.write_f32(c);
            }
        }

        hasher.write_f32(self.last_max_stretch_error);
        hasher.write_u32(self.last_rebound_count);
    }
}

/// Per-step telemetry report emitted by [`SoftBodyChainSolver::step`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SoftBodyChainStepReport {
    /// Monotonic step counter after executing this step.
    pub step_index: u64,
    /// Number of chains processed during this step.
    pub chains_stepped: usize,
    /// Total overstretch rebound corrections applied across all chains in this step.
    pub total_rebound_corrections: u32,
    /// Maximum absolute distance constraint error across all chains after relaxation.
    pub max_stretch_error: f32,
    /// Number of non-finite or out-of-range inputs sanitized during this step.
    pub sanitized_input_count: u32,
    /// Domain-separated BLAKE3 state hash of the solver after this step.
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq)]
struct SoftBodyChainPieSnapshot {
    default_config: SoftBodyChainConfig,
    chains: BTreeMap<ChainId, ChainState>,
    step_count: u64,
    total_sanitized_inputs: u64,
}

/// Deterministic multi-chain Verlet & PBD constraint solver.
///
/// Stores all chains in a [`BTreeMap`] keyed by [`ChainId`] for strictly ordered traversal,
/// provides domain-separated BLAKE3 [`Self::state_hash`], and implements [`PieParticipant`]
/// for zero-residue PIE rollback and reset.
#[derive(Debug, Clone)]
pub struct SoftBodyChainSolver {
    initial_default_config: SoftBodyChainConfig,
    default_config: SoftBodyChainConfig,
    initial_chains: BTreeMap<ChainId, ChainState>,
    chains: BTreeMap<ChainId, ChainState>,
    step_count: u64,
    total_sanitized_inputs: u64,
    pie_snapshot: Option<SoftBodyChainPieSnapshot>,
}

impl Default for SoftBodyChainSolver {
    fn default() -> Self {
        Self::new(SoftBodyChainConfig::default())
    }
}

impl SoftBodyChainSolver {
    /// Creates an empty solver with the given default chain configuration.
    #[must_use]
    pub fn new(default_config: SoftBodyChainConfig) -> Self {
        Self {
            initial_default_config: default_config,
            default_config,
            initial_chains: BTreeMap::new(),
            chains: BTreeMap::new(),
            step_count: 0,
            total_sanitized_inputs: 0,
            pie_snapshot: None,
        }
    }

    /// Creates a solver pre-populated with initial chains (recorded as the PIE reset baseline).
    #[must_use]
    pub fn with_chains(
        default_config: SoftBodyChainConfig,
        chains: impl IntoIterator<Item = (ChainId, ChainState)>,
    ) -> Self {
        let mut chain_map = BTreeMap::new();
        for (id, state) in chains {
            chain_map.insert(id, state);
        }
        Self {
            initial_default_config: default_config,
            default_config,
            initial_chains: chain_map.clone(),
            chains: chain_map,
            step_count: 0,
            total_sanitized_inputs: 0,
            pie_snapshot: None,
        }
    }

    /// Returns the solver's default configuration.
    #[must_use]
    pub const fn default_config(&self) -> &SoftBodyChainConfig {
        &self.default_config
    }

    /// Returns the deterministically ordered map of active chains.
    #[must_use]
    pub fn chains(&self) -> &BTreeMap<ChainId, ChainState> {
        &self.chains
    }

    /// Returns a read-only reference to a specific chain by [`ChainId`].
    #[must_use]
    pub fn chain(&self, id: ChainId) -> Option<&ChainState> {
        self.chains.get(&id)
    }

    /// Returns the number of registered chains.
    #[must_use]
    pub fn chain_count(&self) -> usize {
        self.chains.len()
    }

    /// Returns the total number of executed simulation steps.
    #[must_use]
    pub const fn step_count(&self) -> u64 {
        self.step_count
    }

    /// Returns the cumulative count of sanitized non-finite or invalid inputs.
    #[must_use]
    pub const fn total_sanitized_inputs(&self) -> u64 {
        self.total_sanitized_inputs
    }

    /// Registers a new chain with a unique [`ChainId`].
    pub fn insert_chain(
        &mut self,
        id: ChainId,
        chain: ChainState,
    ) -> Result<(), SoftBodyChainError> {
        if self.chains.contains_key(&id) {
            return Err(SoftBodyChainError::DuplicateChainId(id));
        }
        self.chains.insert(id, chain);
        Ok(())
    }

    /// Inserts or replaces a chain by [`ChainId`].
    pub fn upsert_chain(&mut self, id: ChainId, chain: ChainState) -> Option<ChainState> {
        self.chains.insert(id, chain)
    }

    /// Removes a chain by [`ChainId`].
    pub fn remove_chain(&mut self, id: ChainId) -> Option<ChainState> {
        self.chains.remove(&id)
    }

    /// Updates a node's anchor position and pinned state.
    ///
    /// Rejects non-finite coordinates without mutating chain state.
    pub fn set_node_anchor(
        &mut self,
        chain_id: ChainId,
        node_index: usize,
        position: [f32; 3],
        pinned: bool,
    ) -> Result<(), SoftBodyChainError> {
        validate_finite_vec3(position, "position")?;
        let chain = self
            .chains
            .get_mut(&chain_id)
            .ok_or(SoftBodyChainError::ChainNotFound(chain_id))?;
        let node_count = chain.nodes.len();
        let node =
            chain
                .nodes
                .get_mut(node_index)
                .ok_or(SoftBodyChainError::NodeIndexOutOfBounds {
                    chain_id,
                    node_index,
                    node_count,
                })?;
        let clean_pos = [
            normalize_zero(position[0]),
            normalize_zero(position[1]),
            normalize_zero(position[2]),
        ];
        node.pinned = pinned;
        node.position = clean_pos;
        node.prev_position = clean_pos;
        Ok(())
    }

    /// Appends a validated distance constraint to an existing chain.
    pub fn add_distance_constraint(
        &mut self,
        chain_id: ChainId,
        constraint: DistanceConstraint,
    ) -> Result<(), SoftBodyChainError> {
        if !constraint.rest_length.is_finite() || constraint.rest_length < 0.0 {
            return Err(SoftBodyChainError::InvalidRestLength(
                constraint.rest_length,
            ));
        }
        if !constraint.stiffness.is_finite() {
            return Err(SoftBodyChainError::NonFiniteInput { field: "stiffness" });
        }
        if let Some(ratio) = constraint.max_stretch_ratio
            && !ratio.is_finite()
        {
            return Err(SoftBodyChainError::NonFiniteInput {
                field: "max_stretch_ratio",
            });
        }
        let chain = self
            .chains
            .get_mut(&chain_id)
            .ok_or(SoftBodyChainError::ChainNotFound(chain_id))?;
        let n = chain.nodes.len();
        if constraint.node_a >= n
            || constraint.node_b >= n
            || constraint.node_a == constraint.node_b
        {
            return Err(SoftBodyChainError::InvalidConstraintNodes {
                chain_id,
                node_a: constraint.node_a,
                node_b: constraint.node_b,
            });
        }
        chain.distance_constraints.push(constraint);
        Ok(())
    }

    /// Appends a validated angular bend-limit constraint to an existing chain.
    pub fn add_angle_constraint(
        &mut self,
        chain_id: ChainId,
        constraint: AngleLimitConstraint,
    ) -> Result<(), SoftBodyChainError> {
        if !constraint.max_bend_angle_rad.is_finite()
            || constraint.max_bend_angle_rad < 0.0
            || constraint.max_bend_angle_rad > PI
        {
            return Err(SoftBodyChainError::InvalidAngleLimit(
                constraint.max_bend_angle_rad,
            ));
        }
        if !constraint.stiffness.is_finite() {
            return Err(SoftBodyChainError::NonFiniteInput { field: "stiffness" });
        }
        let chain = self
            .chains
            .get_mut(&chain_id)
            .ok_or(SoftBodyChainError::ChainNotFound(chain_id))?;
        let n = chain.nodes.len();
        if constraint.node_a >= n
            || constraint.node_pivot >= n
            || constraint.node_b >= n
            || constraint.node_a == constraint.node_pivot
            || constraint.node_b == constraint.node_pivot
            || constraint.node_a == constraint.node_b
        {
            return Err(SoftBodyChainError::InvalidAngleConstraintNodes {
                chain_id,
                node_a: constraint.node_a,
                node_pivot: constraint.node_pivot,
                node_b: constraint.node_b,
            });
        }
        chain.angle_constraints.push(constraint);
        Ok(())
    }

    /// Injects a single-step uniform external force (e.g. local wind gust) into a chain.
    pub fn apply_chain_force(
        &mut self,
        chain_id: ChainId,
        force: [f32; 3],
    ) -> Result<(), SoftBodyChainError> {
        validate_finite_vec3(force, "force")?;
        let chain = self
            .chains
            .get_mut(&chain_id)
            .ok_or(SoftBodyChainError::ChainNotFound(chain_id))?;
        for idx in 0..3 {
            let sum =
                (chain.pending_force[idx] + force[idx]).clamp(-MAX_FINITE_FORCE, MAX_FINITE_FORCE);
            chain.pending_force[idx] = normalize_zero(sum);
        }
        Ok(())
    }

    /// Injects a single-step velocity impulse into a specific node of a chain.
    pub fn apply_node_impulse(
        &mut self,
        chain_id: ChainId,
        node_index: usize,
        impulse: [f32; 3],
    ) -> Result<(), SoftBodyChainError> {
        validate_finite_vec3(impulse, "impulse")?;
        let chain = self
            .chains
            .get_mut(&chain_id)
            .ok_or(SoftBodyChainError::ChainNotFound(chain_id))?;
        let node_count = chain.nodes.len();
        if node_index >= node_count {
            return Err(SoftBodyChainError::NodeIndexOutOfBounds {
                chain_id,
                node_index,
                node_count,
            });
        }
        let entry = chain
            .pending_impulses
            .entry(node_index)
            .or_insert([0.0, 0.0, 0.0]);
        for idx in 0..3 {
            let sum = (entry[idx] + impulse[idx]).clamp(-MAX_FINITE_FORCE, MAX_FINITE_FORCE);
            entry[idx] = normalize_zero(sum);
        }
        Ok(())
    }

    /// Advances all chains by one fixed timestep `dt` with zero global wind.
    ///
    /// Invalid `dt` (`<= 0.0` or non-finite) is safely ignored without panicking.
    pub fn step(&mut self, dt: f32) -> SoftBodyChainStepReport {
        self.step_with_wind(dt, [0.0, 0.0, 0.0])
    }

    /// Strictly validates `dt` and `wind`, returning [`SoftBodyChainError`] on invalid input.
    pub fn step_checked(
        &mut self,
        dt: f32,
        wind_force: [f32; 3],
    ) -> Result<SoftBodyChainStepReport, SoftBodyChainError> {
        if !dt.is_finite() || dt <= 0.0 {
            return Err(SoftBodyChainError::InvalidTimestep(dt));
        }
        validate_finite_vec3(wind_force, "wind_force")?;
        Ok(self.step_with_wind(dt, wind_force))
    }

    /// Advances all chains in ascending [`ChainId`] order by one fixed timestep `dt`,
    /// applying an optional global `wind_force` vector.
    ///
    /// Never panics or divides by zero even on zero/negative/NaN `dt`, empty/single-node chains,
    /// zero rest lengths, or non-finite external forces.
    pub fn step_with_wind(&mut self, dt: f32, wind_force: [f32; 3]) -> SoftBodyChainStepReport {
        self.step_count = self.step_count.saturating_add(1);
        let mut sanitized = 0_u32;

        let global_wind = sanitize_vec3(wind_force, &mut sanitized).clamp(
            Vec3::splat(-MAX_FINITE_FORCE),
            Vec3::splat(MAX_FINITE_FORCE),
        );

        if !dt.is_finite() || dt <= 0.0 {
            sanitized = sanitized.saturating_add(1);
            for chain in self.chains.values_mut() {
                for node in &mut chain.nodes {
                    let pos = sanitize_vec3(node.position, &mut sanitized);
                    let prev = sanitize_vec3(node.prev_position, &mut sanitized);
                    node.position = normalize_vec3_array(pos);
                    node.prev_position = normalize_vec3_array(prev);
                }
            }
            self.total_sanitized_inputs = self
                .total_sanitized_inputs
                .saturating_add(u64::from(sanitized));
            let state_hash = self.state_hash();
            return SoftBodyChainStepReport {
                step_index: self.step_count,
                chains_stepped: 0,
                total_rebound_corrections: 0,
                max_stretch_error: 0.0,
                sanitized_input_count: sanitized,
                state_hash,
            };
        }

        let mut total_rebounds = 0_u32;
        let mut global_max_err = 0.0_f32;
        let mut chains_stepped = 0_usize;

        for chain in self.chains.values_mut() {
            let (rebounds, max_err) = step_single_chain(chain, dt, global_wind, &mut sanitized);
            total_rebounds = total_rebounds.saturating_add(rebounds);
            if max_err > global_max_err {
                global_max_err = max_err;
            }
            chains_stepped += 1;
        }

        self.total_sanitized_inputs = self
            .total_sanitized_inputs
            .saturating_add(u64::from(sanitized));
        let state_hash = self.state_hash();

        SoftBodyChainStepReport {
            step_index: self.step_count,
            chains_stepped,
            total_rebound_corrections: total_rebounds,
            max_stretch_error: normalize_zero(global_max_err),
            sanitized_input_count: sanitized,
            state_hash,
        }
    }

    /// Computes the domain-separated BLAKE3 state hash covering all chains, configs,
    /// particle positions/histories, pending forces/impulses, and constraints.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SOFT_BODY_CHAIN_HASH_DOMAIN);
        self.default_config.write_to_hasher(&mut hasher);
        hasher.write_u64(self.step_count);
        hasher.write_u64(self.total_sanitized_inputs);

        hasher.write_u64(self.chains.len() as u64);
        for (&chain_id, chain) in &self.chains {
            hasher.write_u64(chain_id.get());
            chain.write_to_hasher(&mut hasher);
        }

        hasher.finalize()
    }

    /// Returns the lowercase hexadecimal representation of [`Self::state_hash`].
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

impl PieParticipant for SoftBodyChainSolver {
    fn participant_name(&self) -> &'static str {
        "physics.soft_body_chain_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(SoftBodyChainPieSnapshot {
            default_config: self.default_config,
            chains: self.chains.clone(),
            step_count: self.step_count,
            total_sanitized_inputs: self.total_sanitized_inputs,
        });
    }

    fn reset_pie_state(&mut self) {
        self.default_config = self.initial_default_config;
        self.chains = self.initial_chains.clone();
        self.step_count = 0;
        self.total_sanitized_inputs = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.default_config = snapshot.default_config;
            self.chains = snapshot.chains;
            self.step_count = snapshot.step_count;
            self.total_sanitized_inputs = snapshot.total_sanitized_inputs;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn step_single_chain(
    chain: &mut ChainState,
    dt: f32,
    global_wind: Vec3,
    sanitized: &mut u32,
) -> (u32, f32) {
    let damping =
        sanitize_finite(chain.config.damping, DEFAULT_CHAIN_DAMPING, sanitized).clamp(0.0, 1.0);
    let gravity = sanitize_vec3(chain.config.gravity, sanitized).clamp(
        Vec3::splat(-MAX_FINITE_FORCE),
        Vec3::splat(MAX_FINITE_FORCE),
    );
    let max_speed =
        sanitize_non_negative(chain.config.max_speed, DEFAULT_CHAIN_MAX_SPEED, sanitized);
    let default_stretch_ratio = sanitize_finite(
        chain.config.max_stretch_ratio,
        DEFAULT_MAX_STRETCH_RATIO,
        sanitized,
    )
    .max(1.0);
    let iterations = chain
        .config
        .solver_iterations
        .min(MAX_CHAIN_SOLVER_ITERATIONS);

    let chain_force = sanitize_vec3(chain.pending_force, sanitized).clamp(
        Vec3::splat(-MAX_FINITE_FORCE),
        Vec3::splat(MAX_FINITE_FORCE),
    );
    let total_ext_force = (global_wind + chain_force).clamp(
        Vec3::splat(-MAX_FINITE_FORCE),
        Vec3::splat(MAX_FINITE_FORCE),
    );

    let inv_dt = 1.0 / dt;
    let vel_keep = 1.0 - damping;

    // 1. Verlet integration pass with velocity damping, impulses, and speed clamp.
    for (idx, node) in chain.nodes.iter_mut().enumerate() {
        let pos = sanitize_vec3(node.position, sanitized);
        let prev = sanitize_vec3(node.prev_position, sanitized);
        let inv_mass = node.effective_inv_mass(sanitized);

        if node.pinned || inv_mass <= 0.0 {
            let clean = normalize_vec3_array(pos);
            node.position = clean;
            node.prev_position = clean;
            continue;
        }

        let mut vel = (pos - prev) * (inv_dt * vel_keep);
        let accel = gravity + total_ext_force * inv_mass;
        vel += accel * dt;

        if let Some(&raw_imp) = chain.pending_impulses.get(&idx) {
            let imp = sanitize_vec3(raw_imp, sanitized).clamp(
                Vec3::splat(-MAX_FINITE_FORCE),
                Vec3::splat(MAX_FINITE_FORCE),
            );
            vel += imp * inv_mass;
        }

        let speed_sq = vel.length_squared();
        if !speed_sq.is_finite() {
            *sanitized = sanitized.saturating_add(1);
            vel = Vec3::ZERO;
        } else if speed_sq > max_speed * max_speed && speed_sq > EPSILON_LEN_SQ {
            vel *= max_speed / det_sqrt(speed_sq);
        }

        let next_pos = pos + vel * dt;
        node.prev_position = normalize_vec3_array(pos);
        node.position = normalize_vec3_array(next_pos);
    }

    // Clear single-step forces and impulses regardless of node count.
    chain.pending_force = [0.0, 0.0, 0.0];
    chain.pending_impulses.clear();

    // 2. Deterministic PBD / Gauss-Seidel constraint projection passes.
    let node_count = chain.nodes.len();
    let mut rebound_count = 0_u32;

    if node_count >= 2 && iterations > 0 {
        for _ in 0..iterations {
            for c_idx in 0..chain.distance_constraints.len() {
                let c = chain.distance_constraints[c_idx];
                if c.node_a >= node_count || c.node_b >= node_count || c.node_a == c.node_b {
                    *sanitized = sanitized.saturating_add(1);
                    continue;
                }
                let rest_len = sanitize_non_negative(c.rest_length, 0.0, sanitized);
                let stiffness = sanitize_finite(c.stiffness, 1.0, sanitized).clamp(0.0, 1.0);
                let max_ratio = match c.max_stretch_ratio {
                    Some(r) => sanitize_finite(r, default_stretch_ratio, sanitized).max(1.0),
                    None => default_stretch_ratio,
                };

                let rebounded = solve_distance_constraint(
                    &mut chain.nodes,
                    c.node_a,
                    c.node_b,
                    rest_len,
                    stiffness,
                    max_ratio,
                    sanitized,
                );
                if rebounded {
                    rebound_count = rebound_count.saturating_add(1);
                }
            }

            if node_count >= 3 {
                for a_idx in 0..chain.angle_constraints.len() {
                    let a = chain.angle_constraints[a_idx];
                    if a.node_a >= node_count
                        || a.node_pivot >= node_count
                        || a.node_b >= node_count
                        || a.node_a == a.node_pivot
                        || a.node_b == a.node_pivot
                        || a.node_a == a.node_b
                    {
                        *sanitized = sanitized.saturating_add(1);
                        continue;
                    }
                    let max_angle =
                        sanitize_finite(a.max_bend_angle_rad, PI, sanitized).clamp(0.0, PI);
                    let stiffness = sanitize_finite(a.stiffness, 1.0, sanitized).clamp(0.0, 1.0);
                    solve_angle_constraint(
                        &mut chain.nodes,
                        a.node_a,
                        a.node_pivot,
                        a.node_b,
                        max_angle,
                        stiffness,
                        sanitized,
                    );
                }
            }
        }
    }

    // 3. Measure residual maximum stretch error across valid distance constraints.
    let mut max_err = 0.0_f32;
    for c in &chain.distance_constraints {
        if c.node_a < node_count && c.node_b < node_count && c.node_a != c.node_b {
            let rest_len = if c.rest_length.is_finite() && c.rest_length >= 0.0 {
                c.rest_length
            } else {
                0.0
            };
            let pa = Vec3::from_array(chain.nodes[c.node_a].position);
            let pb = Vec3::from_array(chain.nodes[c.node_b].position);
            let dist = det_sqrt((pb - pa).length_squared());
            let err = (dist - rest_len).abs();
            if err.is_finite() && err > max_err {
                max_err = err;
            }
        }
    }

    chain.last_max_stretch_error = normalize_zero(max_err);
    chain.last_rebound_count = rebound_count;

    (rebound_count, chain.last_max_stretch_error)
}

fn solve_distance_constraint(
    nodes: &mut [ChainNode],
    idx_a: usize,
    idx_b: usize,
    rest_len: f32,
    stiffness: f32,
    max_stretch_ratio: f32,
    sanitized: &mut u32,
) -> bool {
    let w_a = nodes[idx_a].effective_inv_mass(sanitized);
    let w_b = nodes[idx_b].effective_inv_mass(sanitized);
    let w_sum = w_a + w_b;
    if w_sum <= EPSILON_WEIGHT {
        return false;
    }

    let mut pos_a = Vec3::from_array(nodes[idx_a].position);
    let mut pos_b = Vec3::from_array(nodes[idx_b].position);
    let delta = pos_b - pos_a;
    let dist_sq = delta.length_squared();
    let dist = det_sqrt(dist_sq);

    if rest_len <= 0.0 {
        // Zero rest length: pull coincident without dividing by zero.
        let corr = delta * stiffness;
        pos_a += corr * (w_a / w_sum);
        pos_b -= corr * (w_b / w_sum);
        nodes[idx_a].position = normalize_vec3_array(pos_a);
        nodes[idx_b].position = normalize_vec3_array(pos_b);
        return false;
    }

    let dir = if dist > 1.0e-6 {
        delta / dist
    } else {
        // Coincident nodes with positive rest length: deterministic separation axis (-Y).
        Vec3::NEG_Y
    };

    let diff = dist - rest_len;
    let corr = dir * (diff * stiffness);
    pos_a += corr * (w_a / w_sum);
    pos_b -= corr * (w_b / w_sum);

    // Hard overstretch rebound clamp if separation still exceeds rest_len * max_stretch_ratio.
    let mut rebounded = false;
    let max_allowed = rest_len * max_stretch_ratio;
    let post_delta = pos_b - pos_a;
    let post_dist = det_sqrt(post_delta.length_squared());
    if post_dist > max_allowed && post_dist > 1.0e-6 {
        let post_dir = post_delta / post_dist;
        let excess = post_dist - max_allowed;
        let rebound_corr = post_dir * excess;
        pos_a += rebound_corr * (w_a / w_sum);
        pos_b -= rebound_corr * (w_b / w_sum);
        rebounded = true;
    }

    nodes[idx_a].position = normalize_vec3_array(pos_a);
    nodes[idx_b].position = normalize_vec3_array(pos_b);
    rebounded
}

fn solve_angle_constraint(
    nodes: &mut [ChainNode],
    idx_a: usize,
    idx_pivot: usize,
    idx_b: usize,
    max_bend_angle_rad: f32,
    stiffness: f32,
    sanitized: &mut u32,
) {
    if stiffness <= 0.0 || max_bend_angle_rad >= PI {
        return;
    }

    let w_a = nodes[idx_a].effective_inv_mass(sanitized);
    let w_b = nodes[idx_b].effective_inv_mass(sanitized);
    let w_sum = w_a + w_b;
    if w_sum <= EPSILON_WEIGHT {
        return;
    }

    let pos_a = Vec3::from_array(nodes[idx_a].position);
    let pos_p = Vec3::from_array(nodes[idx_pivot].position);
    let pos_b = Vec3::from_array(nodes[idx_b].position);

    let v1 = pos_p - pos_a;
    let v2 = pos_b - pos_p;
    let len1_sq = v1.length_squared();
    let len2_sq = v2.length_squared();
    if len1_sq <= EPSILON_LEN_SQ || len2_sq <= EPSILON_LEN_SQ {
        return;
    }

    let len1 = det_sqrt(len1_sq);
    let len2 = det_sqrt(len2_sq);
    let u1 = v1 / len1;
    let u2 = v2 / len2;

    let cos_theta = u1.dot(u2).clamp(-1.0, 1.0);
    let theta = det_acos(cos_theta);
    if theta <= max_bend_angle_rad {
        return;
    }

    let excess = (theta - max_bend_angle_rad) * stiffness;
    let cross = u1.cross(u2);
    let cross_sq = cross.length_squared();
    let axis = if cross_sq > EPSILON_LEN_SQ {
        cross / det_sqrt(cross_sq)
    } else {
        // Degenerate 180-degree fold: pick deterministic perpendicular axis.
        let fallback = if u1.y.abs() < 0.9 { Vec3::Y } else { Vec3::X };
        let ortho = u1.cross(fallback);
        let ortho_sq = ortho.length_squared();
        if ortho_sq > EPSILON_LEN_SQ {
            ortho / det_sqrt(ortho_sq)
        } else {
            Vec3::Z
        }
    };

    // Rotate outgoing segment toward u1 (by -excess * w_b/w_sum) and incoming segment toward u2
    // (by +excess * w_a/w_sum) around the shared pivot.
    let rot_b = -excess * (w_b / w_sum);
    let rot_a = excess * (w_a / w_sum);

    if w_b > 0.0 {
        let new_v2 = rotate_vec3_around_unit_axis(v2, axis, rot_b);
        nodes[idx_b].position = normalize_vec3_array(pos_p + new_v2);
    }
    if w_a > 0.0 {
        let rev_v1 = pos_a - pos_p;
        let new_rev_v1 = rotate_vec3_around_unit_axis(rev_v1, axis, rot_a);
        nodes[idx_a].position = normalize_vec3_array(pos_p + new_rev_v1);
    }
}

#[inline]
fn rotate_vec3_around_unit_axis(v: Vec3, axis: Vec3, angle_rad: f32) -> Vec3 {
    let c = det_cos(angle_rad);
    let s = det_sin(angle_rad);
    v * c + axis.cross(v) * s + axis * (axis.dot(v) * (1.0 - c))
}

#[inline]
fn normalize_zero(value: f32) -> f32 {
    if value == 0.0 || !value.is_finite() {
        0.0
    } else {
        value
    }
}

#[inline]
fn normalize_vec3_array(v: Vec3) -> [f32; 3] {
    [
        normalize_zero(v.x),
        normalize_zero(v.y),
        normalize_zero(v.z),
    ]
}

#[inline]
fn sanitize_array3_silent(raw: [f32; 3]) -> [f32; 3] {
    [
        normalize_zero(raw[0]),
        normalize_zero(raw[1]),
        normalize_zero(raw[2]),
    ]
}

#[inline]
fn sanitize_finite(value: f32, fallback: f32, sanitized: &mut u32) -> f32 {
    if value.is_finite() {
        normalize_zero(value)
    } else {
        *sanitized = sanitized.saturating_add(1);
        fallback
    }
}

#[inline]
fn sanitize_non_negative(value: f32, fallback: f32, sanitized: &mut u32) -> f32 {
    if value.is_finite() && value >= 0.0 {
        normalize_zero(value)
    } else {
        *sanitized = sanitized.saturating_add(1);
        fallback
    }
}

#[inline]
fn sanitize_vec3(raw: [f32; 3], sanitized: &mut u32) -> Vec3 {
    Vec3::new(
        sanitize_finite(raw[0], 0.0, sanitized),
        sanitize_finite(raw[1], 0.0, sanitized),
        sanitize_finite(raw[2], 0.0, sanitized),
    )
}

#[inline]
fn validate_finite_vec3(v: [f32; 3], field: &'static str) -> Result<(), SoftBodyChainError> {
    if v[0].is_finite() && v[1].is_finite() && v[2].is_finite() {
        Ok(())
    } else {
        Err(SoftBodyChainError::NonFiniteInput { field })
    }
}

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};

use unbound_engine_core::math::Vec3;
use unbound_engine_core::{PieParticipant, canonical_f32_bits};

use crate::area_flags::NavAreaMask;

const REGISTRY_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::off_mesh_link::registry::v1";
const GRAPH_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::off_mesh_link::graph::v1";
const PLANNER_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::off_mesh_link::planner::v1";
const PATH_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::off_mesh_link::path::v1";

const COST_QUANTIZATION_SCALE: f64 = 10_000.0;
const GEOMETRY_EPSILON: f64 = 1.0e-4;

#[inline]
fn sanitize_f32(value: f32) -> f32 {
    if !value.is_finite() || value == 0.0 {
        0.0
    } else {
        value
    }
}

#[inline]
fn sanitize_non_negative_f32(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        0.0
    }
}

#[inline]
fn sanitize_positive_multiplier_f32(value: f32) -> f32 {
    if value.is_finite() && value > 0.0 {
        value
    } else {
        1.0
    }
}

#[inline]
fn sanitize_vec3(v: Vec3) -> Vec3 {
    Vec3::new(sanitize_f32(v.x), sanitize_f32(v.y), sanitize_f32(v.z))
}

#[inline]
fn quantize_cost(cost: f32) -> u64 {
    let clean = f64::from(sanitize_non_negative_f32(cost));
    let scaled = (clean * COST_QUANTIZATION_SCALE).round();
    if !scaled.is_finite() || scaled <= 0.0 {
        0
    } else if scaled >= (u64::MAX / 2) as f64 {
        u64::MAX / 2
    } else {
        scaled as u64
    }
}

#[inline]
fn hash_vec3(hasher: &mut blake3::Hasher, v: Vec3) {
    let clean = sanitize_vec3(v);
    hasher.update(&canonical_f32_bits(clean.x).to_le_bytes());
    hasher.update(&canonical_f32_bits(clean.y).to_le_bytes());
    hasher.update(&canonical_f32_bits(clean.z).to_le_bytes());
}

#[inline]
fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct OffMeshLinkId(u64);

impl OffMeshLinkId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for OffMeshLinkId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<OffMeshLinkId> for u64 {
    fn from(value: OffMeshLinkId) -> Self {
        value.0
    }
}

impl fmt::Display for OffMeshLinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OffMeshLinkId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NavLayerId(u32);

impl NavLayerId {
    pub const DEFAULT: Self = Self(0);

    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl From<u32> for NavLayerId {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl From<NavLayerId> for u32 {
    fn from(value: NavLayerId) -> Self {
        value.0
    }
}

impl fmt::Display for NavLayerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NavLayerId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NavIslandId(u32);

impl NavIslandId {
    pub const DEFAULT: Self = Self(0);

    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

impl From<u32> for NavIslandId {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

impl From<NavIslandId> for u32 {
    fn from(value: NavIslandId) -> Self {
        value.0
    }
}

impl fmt::Display for NavIslandId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NavIslandId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NavNodeId(u64);

impl NavNodeId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for NavNodeId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<NavNodeId> for u64 {
    fn from(value: NavNodeId) -> Self {
        value.0
    }
}

impl fmt::Display for NavNodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NavNodeId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OffMeshLinkError {
    DuplicateLink(OffMeshLinkId),
    LinkNotFound(OffMeshLinkId),
    DuplicateNode(NavNodeId),
    NodeNotFound(NavNodeId),
    InvalidPosition(Vec3),
    InvalidCost(f32),
    InvalidDuration(f32),
    SelfLoopLink(NavNodeId),
    NoPathFound { start: NavNodeId, goal: NavNodeId },
}

impl fmt::Display for OffMeshLinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DuplicateLink(id) => write!(f, "duplicate off-mesh link: {id}"),
            Self::LinkNotFound(id) => write!(f, "off-mesh link not found: {id}"),
            Self::DuplicateNode(id) => write!(f, "duplicate navigation node: {id}"),
            Self::NodeNotFound(id) => write!(f, "navigation node not found: {id}"),
            Self::InvalidPosition(pos) => {
                write!(
                    f,
                    "invalid non-finite position: ({}, {}, {})",
                    pos.x, pos.y, pos.z
                )
            }
            Self::InvalidCost(cost) => write!(f, "invalid traversal cost: {cost}"),
            Self::InvalidDuration(secs) => write!(f, "invalid traversal duration: {secs}"),
            Self::SelfLoopLink(node) => {
                write!(f, "off-mesh link cannot start and end at same node {node}")
            }
            Self::NoPathFound { start, goal } => {
                write!(f, "no navigable path from {start} to {goal}")
            }
        }
    }
}

impl std::error::Error for OffMeshLinkError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OffMeshLinkKind {
    Jump,
    Drop,
    Climb,
    Portal,
    Elevator,
    Door,
}

impl OffMeshLinkKind {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Jump => 1,
            Self::Drop => 2,
            Self::Climb => 3,
            Self::Portal => 4,
            Self::Elevator => 5,
            Self::Door => 6,
        }
    }

    #[must_use]
    pub const fn mask(self) -> OffMeshLinkKindMask {
        OffMeshLinkKindMask(1_u32 << (self.tag() - 1))
    }

    #[must_use]
    pub const fn default_handoff_tag(self) -> &'static str {
        match self {
            Self::Jump => "off_mesh.jump",
            Self::Drop => "off_mesh.drop",
            Self::Climb => "off_mesh.climb",
            Self::Portal => "off_mesh.portal",
            Self::Elevator => "off_mesh.elevator",
            Self::Door => "off_mesh.door",
        }
    }
}

impl fmt::Display for OffMeshLinkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Jump => write!(f, "Jump"),
            Self::Drop => write!(f, "Drop"),
            Self::Climb => write!(f, "Climb"),
            Self::Portal => write!(f, "Portal"),
            Self::Elevator => write!(f, "Elevator"),
            Self::Door => write!(f, "Door"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OffMeshLinkKindMask(u32);

impl OffMeshLinkKindMask {
    pub const NONE: Self = Self(0);
    pub const ALL: Self = Self(0b11_1111);

    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn single(kind: OffMeshLinkKind) -> Self {
        kind.mask()
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn contains(self, kind: OffMeshLinkKind) -> bool {
        (self.0 & kind.mask().0) != 0
    }

    #[must_use]
    pub const fn with_kind(self, kind: OffMeshLinkKind) -> Self {
        Self(self.0 | kind.mask().0)
    }

    #[must_use]
    pub const fn without_kind(self, kind: OffMeshLinkKind) -> Self {
        Self(self.0 & !kind.mask().0)
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl Default for OffMeshLinkKindMask {
    fn default() -> Self {
        Self::ALL
    }
}

impl BitOr for OffMeshLinkKindMask {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for OffMeshLinkKindMask {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for OffMeshLinkKindMask {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for OffMeshLinkKindMask {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Not for OffMeshLinkKindMask {
    type Output = Self;

    fn not(self) -> Self::Output {
        Self((!self.0) & Self::ALL.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum LinkDirection {
    OneWay,
    #[default]
    Bidirectional,
}

impl LinkDirection {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::OneWay => 1,
            Self::Bidirectional => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum LinkTraversalDirection {
    #[default]
    Forward,
    Reverse,
}

impl LinkTraversalDirection {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Forward => 1,
            Self::Reverse => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkTraversalCost {
    pub base_cost: f32,
    pub cost_multiplier: f32,
    pub estimated_duration_secs: f32,
}

impl Default for LinkTraversalCost {
    fn default() -> Self {
        Self {
            base_cost: 1.0,
            cost_multiplier: 1.0,
            estimated_duration_secs: 0.5,
        }
    }
}

impl LinkTraversalCost {
    #[must_use]
    pub fn new(base_cost: f32, cost_multiplier: f32, estimated_duration_secs: f32) -> Self {
        Self {
            base_cost: sanitize_non_negative_f32(base_cost),
            cost_multiplier: sanitize_positive_multiplier_f32(cost_multiplier),
            estimated_duration_secs: sanitize_non_negative_f32(estimated_duration_secs),
        }
    }

    pub fn try_new(
        base_cost: f32,
        cost_multiplier: f32,
        estimated_duration_secs: f32,
    ) -> Result<Self, OffMeshLinkError> {
        if !base_cost.is_finite() || base_cost < 0.0 {
            return Err(OffMeshLinkError::InvalidCost(base_cost));
        }
        if !cost_multiplier.is_finite() || cost_multiplier <= 0.0 {
            return Err(OffMeshLinkError::InvalidCost(cost_multiplier));
        }
        if !estimated_duration_secs.is_finite() || estimated_duration_secs < 0.0 {
            return Err(OffMeshLinkError::InvalidDuration(estimated_duration_secs));
        }
        Ok(Self {
            base_cost: sanitize_f32(base_cost),
            cost_multiplier: sanitize_f32(cost_multiplier),
            estimated_duration_secs: sanitize_f32(estimated_duration_secs),
        })
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        Self::new(
            self.base_cost,
            self.cost_multiplier,
            self.estimated_duration_secs,
        )
    }

    #[must_use]
    pub fn effective_cost(self) -> f32 {
        let clean = self.sanitized();
        sanitize_non_negative_f32(clean.base_cost * clean.cost_multiplier)
    }

    fn update_hash(self, hasher: &mut blake3::Hasher) {
        let clean = self.sanitized();
        hasher.update(&canonical_f32_bits(clean.base_cost).to_le_bytes());
        hasher.update(&canonical_f32_bits(clean.cost_multiplier).to_le_bytes());
        hasher.update(&canonical_f32_bits(clean.estimated_duration_secs).to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AgentLinkCapabilities {
    pub max_jump_height: f32,
    pub max_jump_distance: f32,
    pub max_safe_drop_height: f32,
    pub max_climb_height: f32,
    pub allowed_kinds: OffMeshLinkKindMask,
    pub allowed_areas: NavAreaMask,
}

impl Default for AgentLinkCapabilities {
    fn default() -> Self {
        Self {
            max_jump_height: 1.5,
            max_jump_distance: 3.5,
            max_safe_drop_height: 3.0,
            max_climb_height: 4.0,
            allowed_kinds: OffMeshLinkKindMask::ALL,
            allowed_areas: NavAreaMask::ALL,
        }
    }
}

impl AgentLinkCapabilities {
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            max_jump_height: sanitize_non_negative_f32(self.max_jump_height),
            max_jump_distance: sanitize_non_negative_f32(self.max_jump_distance),
            max_safe_drop_height: sanitize_non_negative_f32(self.max_safe_drop_height),
            max_climb_height: sanitize_non_negative_f32(self.max_climb_height),
            allowed_kinds: OffMeshLinkKindMask::from_bits(self.allowed_kinds.bits()),
            allowed_areas: self.allowed_areas,
        }
    }

    #[must_use]
    pub fn can_traverse_endpoints(
        &self,
        kind: OffMeshLinkKind,
        area_mask: NavAreaMask,
        enabled: bool,
        from_pos: Vec3,
        to_pos: Vec3,
    ) -> bool {
        if !enabled || !from_pos.is_finite() || !to_pos.is_finite() {
            return false;
        }
        let clean = self.sanitized();
        if !clean.allowed_kinds.contains(kind) {
            return false;
        }
        if area_mask.is_empty() || !clean.allowed_areas.intersects(area_mask) {
            return false;
        }

        let dx = f64::from(to_pos.x) - f64::from(from_pos.x);
        let dy = f64::from(to_pos.y) - f64::from(from_pos.y);
        let dz = f64::from(to_pos.z) - f64::from(from_pos.z);
        let horizontal_dist = (dx * dx + dz * dz).sqrt();

        match kind {
            OffMeshLinkKind::Jump => {
                let ascent_ok = dy <= f64::from(clean.max_jump_height) + GEOMETRY_EPSILON;
                let descent_ok =
                    (-dy).max(0.0) <= f64::from(clean.max_safe_drop_height) + GEOMETRY_EPSILON;
                let dist_ok =
                    horizontal_dist <= f64::from(clean.max_jump_distance) + GEOMETRY_EPSILON;
                ascent_ok && descent_ok && dist_ok
            }
            OffMeshLinkKind::Drop => {
                let not_upward = dy <= GEOMETRY_EPSILON;
                let drop_height = (-dy).max(0.0);
                let drop_ok =
                    drop_height <= f64::from(clean.max_safe_drop_height) + GEOMETRY_EPSILON;
                not_upward && drop_ok
            }
            OffMeshLinkKind::Climb => {
                dy.abs() <= f64::from(clean.max_climb_height) + GEOMETRY_EPSILON
            }
            OffMeshLinkKind::Portal | OffMeshLinkKind::Elevator | OffMeshLinkKind::Door => true,
        }
    }

    #[must_use]
    pub fn can_traverse_link(
        &self,
        link: &OffMeshLink,
        traversal_direction: LinkTraversalDirection,
    ) -> bool {
        match traversal_direction {
            LinkTraversalDirection::Forward => self.can_traverse_endpoints(
                link.kind,
                link.area_mask,
                link.enabled,
                link.start_pos,
                link.end_pos,
            ),
            LinkTraversalDirection::Reverse => {
                if link.direction != LinkDirection::Bidirectional {
                    return false;
                }
                self.can_traverse_endpoints(
                    link.kind,
                    link.area_mask,
                    link.enabled,
                    link.end_pos,
                    link.start_pos,
                )
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OffMeshLinkEndpoint {
    pub node: NavNodeId,
    pub layer: NavLayerId,
    pub position: Vec3,
}

impl OffMeshLinkEndpoint {
    #[must_use]
    pub fn new(node: NavNodeId, layer: NavLayerId, position: Vec3) -> Self {
        Self {
            node,
            layer,
            position: sanitize_vec3(position),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct OffMeshLink {
    pub id: OffMeshLinkId,
    pub start_node: NavNodeId,
    pub end_node: NavNodeId,
    pub start_layer: NavLayerId,
    pub end_layer: NavLayerId,
    pub start_pos: Vec3,
    pub end_pos: Vec3,
    pub kind: OffMeshLinkKind,
    pub direction: LinkDirection,
    pub cost: LinkTraversalCost,
    pub area_mask: NavAreaMask,
    pub enabled: bool,
    pub handoff_tag: String,
    pub revision: u64,
}

impl OffMeshLink {
    #[must_use]
    pub fn new(
        id: OffMeshLinkId,
        start: OffMeshLinkEndpoint,
        end: OffMeshLinkEndpoint,
        kind: OffMeshLinkKind,
        direction: LinkDirection,
    ) -> Self {
        Self {
            id,
            start_node: start.node,
            end_node: end.node,
            start_layer: start.layer,
            end_layer: end.layer,
            start_pos: sanitize_vec3(start.position),
            end_pos: sanitize_vec3(end.position),
            kind,
            direction,
            cost: LinkTraversalCost::default(),
            area_mask: NavAreaMask::DEFAULT,
            enabled: true,
            handoff_tag: kind.default_handoff_tag().to_owned(),
            revision: 0,
        }
    }

    #[must_use]
    pub fn with_cost(mut self, cost: LinkTraversalCost) -> Self {
        self.cost = cost.sanitized();
        self
    }

    #[must_use]
    pub const fn with_area_mask(mut self, area_mask: NavAreaMask) -> Self {
        self.area_mask = area_mask;
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub fn with_handoff_tag(mut self, tag: impl Into<String>) -> Self {
        let tag_str = tag.into();
        if tag_str.is_empty() {
            self.handoff_tag = self.kind.default_handoff_tag().to_owned();
        } else {
            self.handoff_tag = tag_str;
        }
        self
    }

    #[must_use]
    pub fn sanitized(mut self) -> Self {
        self.start_pos = sanitize_vec3(self.start_pos);
        self.end_pos = sanitize_vec3(self.end_pos);
        self.cost = self.cost.sanitized();
        if self.handoff_tag.is_empty() {
            self.handoff_tag = self.kind.default_handoff_tag().to_owned();
        }
        self
    }

    fn validate_strict(&self) -> Result<(), OffMeshLinkError> {
        if self.start_node == self.end_node {
            return Err(OffMeshLinkError::SelfLoopLink(self.start_node));
        }
        if !self.start_pos.is_finite() {
            return Err(OffMeshLinkError::InvalidPosition(self.start_pos));
        }
        if !self.end_pos.is_finite() {
            return Err(OffMeshLinkError::InvalidPosition(self.end_pos));
        }
        let _ = LinkTraversalCost::try_new(
            self.cost.base_cost,
            self.cost.cost_multiplier,
            self.cost.estimated_duration_secs,
        )?;
        Ok(())
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.id.raw().to_le_bytes());
        hasher.update(&self.start_node.raw().to_le_bytes());
        hasher.update(&self.end_node.raw().to_le_bytes());
        hasher.update(&self.start_layer.raw().to_le_bytes());
        hasher.update(&self.end_layer.raw().to_le_bytes());
        hash_vec3(hasher, self.start_pos);
        hash_vec3(hasher, self.end_pos);
        hasher.update(&[self.kind.tag(), self.direction.tag()]);
        self.cost.update_hash(hasher);
        hasher.update(&self.area_mask.bits().to_le_bytes());
        hasher.update(&[u8::from(self.enabled)]);
        hash_str(hasher, &self.handoff_tag);
        hasher.update(&self.revision.to_le_bytes());
    }
}

#[derive(Debug, Clone)]
struct OffMeshLinkRegistrySnapshot {
    links: BTreeMap<OffMeshLinkId, OffMeshLink>,
    revision: u64,
}

#[derive(Debug, Clone, Default)]
pub struct OffMeshLinkRegistry {
    links: BTreeMap<OffMeshLinkId, OffMeshLink>,
    revision: u64,
    pie_snapshot: Option<OffMeshLinkRegistrySnapshot>,
}

impl OffMeshLinkRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.links.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.links.is_empty()
    }

    #[must_use]
    pub fn enabled_count(&self) -> usize {
        self.links.values().filter(|link| link.enabled).count()
    }

    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    #[must_use]
    pub fn get(&self, id: OffMeshLinkId) -> Option<&OffMeshLink> {
        self.links.get(&id)
    }

    #[must_use]
    pub fn contains(&self, id: OffMeshLinkId) -> bool {
        self.links.contains_key(&id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &OffMeshLink> {
        self.links.values()
    }

    pub fn add(&mut self, link: OffMeshLink) -> Result<(), OffMeshLinkError> {
        if self.links.contains_key(&link.id) {
            return Err(OffMeshLinkError::DuplicateLink(link.id));
        }
        link.validate_strict()?;
        self.revision = self.revision.saturating_add(1);
        let mut clean = link.sanitized();
        clean.revision = self.revision;
        self.links.insert(clean.id, clean);
        Ok(())
    }

    pub fn update(&mut self, link: OffMeshLink) -> Result<(), OffMeshLinkError> {
        if !self.links.contains_key(&link.id) {
            return Err(OffMeshLinkError::LinkNotFound(link.id));
        }
        link.validate_strict()?;
        self.revision = self.revision.saturating_add(1);
        let mut clean = link.sanitized();
        clean.revision = self.revision;
        self.links.insert(clean.id, clean);
        Ok(())
    }

    pub fn upsert_sanitized(&mut self, link: OffMeshLink) -> Result<(), OffMeshLinkError> {
        if link.start_node == link.end_node {
            return Err(OffMeshLinkError::SelfLoopLink(link.start_node));
        }
        self.revision = self.revision.saturating_add(1);
        let mut clean = link.sanitized();
        clean.revision = self.revision;
        self.links.insert(clean.id, clean);
        Ok(())
    }

    pub fn remove(&mut self, id: OffMeshLinkId) -> Option<OffMeshLink> {
        let removed = self.links.remove(&id)?;
        self.revision = self.revision.saturating_add(1);
        Some(removed)
    }

    pub fn set_enabled(
        &mut self,
        id: OffMeshLinkId,
        enabled: bool,
    ) -> Result<bool, OffMeshLinkError> {
        let Some(existing) = self.links.get_mut(&id) else {
            return Err(OffMeshLinkError::LinkNotFound(id));
        };
        if existing.enabled == enabled {
            return Ok(false);
        }
        self.revision = self.revision.saturating_add(1);
        existing.enabled = enabled;
        existing.revision = self.revision;
        Ok(true)
    }

    pub fn set_cost(
        &mut self,
        id: OffMeshLinkId,
        cost: LinkTraversalCost,
    ) -> Result<bool, OffMeshLinkError> {
        let validated = LinkTraversalCost::try_new(
            cost.base_cost,
            cost.cost_multiplier,
            cost.estimated_duration_secs,
        )?;
        let Some(existing) = self.links.get_mut(&id) else {
            return Err(OffMeshLinkError::LinkNotFound(id));
        };
        if canonical_f32_bits(existing.cost.base_cost) == canonical_f32_bits(validated.base_cost)
            && canonical_f32_bits(existing.cost.cost_multiplier)
                == canonical_f32_bits(validated.cost_multiplier)
            && canonical_f32_bits(existing.cost.estimated_duration_secs)
                == canonical_f32_bits(validated.estimated_duration_secs)
        {
            return Ok(false);
        }
        self.revision = self.revision.saturating_add(1);
        existing.cost = validated;
        existing.revision = self.revision;
        Ok(true)
    }

    #[must_use]
    pub fn filter_for_agent(&self, capabilities: &AgentLinkCapabilities) -> Vec<&OffMeshLink> {
        self.links
            .values()
            .filter(|link| {
                capabilities.can_traverse_link(link, LinkTraversalDirection::Forward)
                    || capabilities.can_traverse_link(link, LinkTraversalDirection::Reverse)
            })
            .collect()
    }

    #[must_use]
    pub fn traversable_from_node(
        &self,
        node: NavNodeId,
        capabilities: &AgentLinkCapabilities,
    ) -> Vec<(OffMeshLinkId, NavNodeId, LinkTraversalDirection)> {
        let mut results = Vec::new();
        for link in self.links.values() {
            if link.start_node == node
                && capabilities.can_traverse_link(link, LinkTraversalDirection::Forward)
            {
                results.push((link.id, link.end_node, LinkTraversalDirection::Forward));
            }
            if link.end_node == node
                && capabilities.can_traverse_link(link, LinkTraversalDirection::Reverse)
            {
                results.push((link.id, link.start_node, LinkTraversalDirection::Reverse));
            }
        }
        results
    }

    pub fn reset(&mut self) {
        self.links.clear();
        self.revision = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(REGISTRY_HASH_DOMAIN);
        hasher.update(&self.revision.to_le_bytes());
        hasher.update(&(self.links.len() as u64).to_le_bytes());
        for link in self.links.values() {
            link.update_hash(&mut hasher);
        }
        *hasher.finalize().as_bytes()
    }
}

impl PieParticipant for OffMeshLinkRegistry {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::off_mesh_link::registry"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(OffMeshLinkRegistrySnapshot {
            links: self.links.clone(),
            revision: self.revision,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.links = saved.links;
            self.revision = saved.revision;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        OffMeshLinkRegistry::state_hash(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NavIslandNode {
    pub id: NavNodeId,
    pub layer: NavLayerId,
    pub island: NavIslandId,
    pub position: Vec3,
    pub area_mask: NavAreaMask,
}

impl NavIslandNode {
    #[must_use]
    pub fn new(id: NavNodeId, layer: NavLayerId, island: NavIslandId, position: Vec3) -> Self {
        Self {
            id,
            layer,
            island,
            position: sanitize_vec3(position),
            area_mask: NavAreaMask::DEFAULT,
        }
    }

    #[must_use]
    pub const fn with_area_mask(mut self, area_mask: NavAreaMask) -> Self {
        self.area_mask = area_mask;
        self
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.id.raw().to_le_bytes());
        hasher.update(&self.layer.raw().to_le_bytes());
        hasher.update(&self.island.raw().to_le_bytes());
        hash_vec3(hasher, self.position);
        hasher.update(&self.area_mask.bits().to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NavWalkEdge {
    pub from: NavNodeId,
    pub to: NavNodeId,
    pub cost: f32,
    pub estimated_duration_secs: f32,
    pub area_mask: NavAreaMask,
}

impl NavWalkEdge {
    #[must_use]
    pub fn new(from: NavNodeId, to: NavNodeId, cost: f32, estimated_duration_secs: f32) -> Self {
        Self {
            from,
            to,
            cost: sanitize_non_negative_f32(cost),
            estimated_duration_secs: sanitize_non_negative_f32(estimated_duration_secs),
            area_mask: NavAreaMask::DEFAULT,
        }
    }

    #[must_use]
    pub const fn with_area_mask(mut self, area_mask: NavAreaMask) -> Self {
        self.area_mask = area_mask;
        self
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.from.raw().to_le_bytes());
        hasher.update(&self.to.raw().to_le_bytes());
        hasher.update(&canonical_f32_bits(sanitize_non_negative_f32(self.cost)).to_le_bytes());
        hasher.update(
            &canonical_f32_bits(sanitize_non_negative_f32(self.estimated_duration_secs))
                .to_le_bytes(),
        );
        hasher.update(&self.area_mask.bits().to_le_bytes());
    }
}

#[derive(Debug, Clone, Default)]
pub struct NavIslandGraph {
    nodes: BTreeMap<NavNodeId, NavIslandNode>,
    walk_edges: BTreeMap<NavNodeId, BTreeMap<NavNodeId, NavWalkEdge>>,
}

impl NavIslandGraph {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    #[must_use]
    pub fn node(&self, id: NavNodeId) -> Option<&NavIslandNode> {
        self.nodes.get(&id)
    }

    pub fn nodes(&self) -> impl Iterator<Item = &NavIslandNode> {
        self.nodes.values()
    }

    #[must_use]
    pub fn layers(&self) -> BTreeSet<NavLayerId> {
        self.nodes.values().map(|node| node.layer).collect()
    }

    #[must_use]
    pub fn islands(&self) -> BTreeSet<NavIslandId> {
        self.nodes.values().map(|node| node.island).collect()
    }

    pub fn add_node(&mut self, node: NavIslandNode) -> Result<(), OffMeshLinkError> {
        if self.nodes.contains_key(&node.id) {
            return Err(OffMeshLinkError::DuplicateNode(node.id));
        }
        if !node.position.is_finite() {
            return Err(OffMeshLinkError::InvalidPosition(node.position));
        }
        self.nodes.insert(
            node.id,
            NavIslandNode {
                position: sanitize_vec3(node.position),
                ..node
            },
        );
        Ok(())
    }

    pub fn upsert_node_sanitized(&mut self, node: NavIslandNode) {
        self.nodes.insert(
            node.id,
            NavIslandNode {
                position: sanitize_vec3(node.position),
                ..node
            },
        );
    }

    pub fn remove_node(&mut self, id: NavNodeId) -> Option<NavIslandNode> {
        let removed = self.nodes.remove(&id)?;
        self.walk_edges.remove(&id);
        for edges in self.walk_edges.values_mut() {
            edges.remove(&id);
        }
        Some(removed)
    }

    pub fn add_walk_edge(
        &mut self,
        from: NavNodeId,
        to: NavNodeId,
        cost: f32,
        estimated_duration_secs: f32,
        area_mask: NavAreaMask,
        bidirectional: bool,
    ) -> Result<(), OffMeshLinkError> {
        if !self.nodes.contains_key(&from) {
            return Err(OffMeshLinkError::NodeNotFound(from));
        }
        if !self.nodes.contains_key(&to) {
            return Err(OffMeshLinkError::NodeNotFound(to));
        }
        if !cost.is_finite() || cost < 0.0 {
            return Err(OffMeshLinkError::InvalidCost(cost));
        }
        if !estimated_duration_secs.is_finite() || estimated_duration_secs < 0.0 {
            return Err(OffMeshLinkError::InvalidDuration(estimated_duration_secs));
        }
        let clean_cost = sanitize_f32(cost);
        let clean_duration = sanitize_f32(estimated_duration_secs);
        self.walk_edges.entry(from).or_default().insert(
            to,
            NavWalkEdge {
                from,
                to,
                cost: clean_cost,
                estimated_duration_secs: clean_duration,
                area_mask,
            },
        );
        if bidirectional && from != to {
            self.walk_edges.entry(to).or_default().insert(
                from,
                NavWalkEdge {
                    from: to,
                    to: from,
                    cost: clean_cost,
                    estimated_duration_secs: clean_duration,
                    area_mask,
                },
            );
        }
        Ok(())
    }

    pub fn add_walk_edge_auto_cost(
        &mut self,
        from: NavNodeId,
        to: NavNodeId,
        walk_speed_mps: f32,
        area_mask: NavAreaMask,
        bidirectional: bool,
    ) -> Result<(), OffMeshLinkError> {
        let from_node = self
            .nodes
            .get(&from)
            .copied()
            .ok_or(OffMeshLinkError::NodeNotFound(from))?;
        let to_node = self
            .nodes
            .get(&to)
            .copied()
            .ok_or(OffMeshLinkError::NodeNotFound(to))?;
        let distance = sanitize_non_negative_f32(from_node.position.distance(to_node.position));
        let speed = if walk_speed_mps.is_finite() && walk_speed_mps > 0.0 {
            walk_speed_mps
        } else {
            1.0
        };
        let duration = sanitize_non_negative_f32(distance / speed);
        self.add_walk_edge(from, to, distance, duration, area_mask, bidirectional)
    }

    pub fn remove_walk_edge(
        &mut self,
        from: NavNodeId,
        to: NavNodeId,
        bidirectional: bool,
    ) -> bool {
        let mut removed = false;
        if let Some(edges) = self.walk_edges.get_mut(&from) {
            removed |= edges.remove(&to).is_some();
        }
        if bidirectional && let Some(edges) = self.walk_edges.get_mut(&to) {
            removed |= edges.remove(&from).is_some();
        }
        removed
    }

    #[must_use]
    pub fn walk_neighbors(&self, from: NavNodeId) -> Vec<&NavWalkEdge> {
        self.walk_edges
            .get(&from)
            .map(|edges| edges.values().collect())
            .unwrap_or_default()
    }

    pub fn clear(&mut self) {
        self.nodes.clear();
        self.walk_edges.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(GRAPH_HASH_DOMAIN);
        hasher.update(&(self.nodes.len() as u64).to_le_bytes());
        for node in self.nodes.values() {
            node.update_hash(&mut hasher);
        }
        hasher.update(&(self.walk_edges.len() as u64).to_le_bytes());
        for (from, edges) in &self.walk_edges {
            hasher.update(&from.raw().to_le_bytes());
            hasher.update(&(edges.len() as u64).to_le_bytes());
            for edge in edges.values() {
                edge.update_hash(&mut hasher);
            }
        }
        *hasher.finalize().as_bytes()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct WalkSegment {
    pub from_node: NavNodeId,
    pub to_node: NavNodeId,
    pub layer: NavLayerId,
    pub island: NavIslandId,
    pub start_pos: Vec3,
    pub end_pos: Vec3,
    pub cost: f32,
    pub estimated_duration_secs: f32,
    pub area_mask: NavAreaMask,
}

impl WalkSegment {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&[1]);
        hasher.update(&self.from_node.raw().to_le_bytes());
        hasher.update(&self.to_node.raw().to_le_bytes());
        hasher.update(&self.layer.raw().to_le_bytes());
        hasher.update(&self.island.raw().to_le_bytes());
        hash_vec3(hasher, self.start_pos);
        hash_vec3(hasher, self.end_pos);
        hasher.update(&canonical_f32_bits(sanitize_non_negative_f32(self.cost)).to_le_bytes());
        hasher.update(
            &canonical_f32_bits(sanitize_non_negative_f32(self.estimated_duration_secs))
                .to_le_bytes(),
        );
        hasher.update(&self.area_mask.bits().to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct OffMeshLinkSegment {
    pub link_id: OffMeshLinkId,
    pub from_node: NavNodeId,
    pub to_node: NavNodeId,
    pub start_layer: NavLayerId,
    pub end_layer: NavLayerId,
    pub start_pos: Vec3,
    pub end_pos: Vec3,
    pub kind: OffMeshLinkKind,
    pub direction: LinkDirection,
    pub traversal_direction: LinkTraversalDirection,
    pub cost: f32,
    pub estimated_duration_secs: f32,
    pub handoff_tag: String,
}

impl OffMeshLinkSegment {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&[2]);
        hasher.update(&self.link_id.raw().to_le_bytes());
        hasher.update(&self.from_node.raw().to_le_bytes());
        hasher.update(&self.to_node.raw().to_le_bytes());
        hasher.update(&self.start_layer.raw().to_le_bytes());
        hasher.update(&self.end_layer.raw().to_le_bytes());
        hash_vec3(hasher, self.start_pos);
        hash_vec3(hasher, self.end_pos);
        hasher.update(&[
            self.kind.tag(),
            self.direction.tag(),
            self.traversal_direction.tag(),
        ]);
        hasher.update(&canonical_f32_bits(sanitize_non_negative_f32(self.cost)).to_le_bytes());
        hasher.update(
            &canonical_f32_bits(sanitize_non_negative_f32(self.estimated_duration_secs))
                .to_le_bytes(),
        );
        hash_str(hasher, &self.handoff_tag);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum StitchedNavSegment {
    Walk(WalkSegment),
    OffMeshLink(OffMeshLinkSegment),
}

impl StitchedNavSegment {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        match self {
            Self::Walk(seg) => seg.update_hash(hasher),
            Self::OffMeshLink(seg) => seg.update_hash(hasher),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StitchedNavPath {
    pub start_node: NavNodeId,
    pub goal_node: NavNodeId,
    pub segments: Vec<StitchedNavSegment>,
    pub total_cost: f32,
    pub total_estimated_duration_secs: f32,
    pub off_mesh_link_count: u32,
    pub expanded_nodes: u32,
    pub path_hash: [u8; 32],
}

impl StitchedNavPath {
    #[must_use]
    pub const fn path_hash(&self) -> [u8; 32] {
        self.path_hash
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    #[must_use]
    pub fn compute_hash(
        start_node: NavNodeId,
        goal_node: NavNodeId,
        segments: &[StitchedNavSegment],
        total_cost: f32,
        total_estimated_duration_secs: f32,
        off_mesh_link_count: u32,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PATH_HASH_DOMAIN);
        hasher.update(&start_node.raw().to_le_bytes());
        hasher.update(&goal_node.raw().to_le_bytes());
        hasher.update(&(segments.len() as u64).to_le_bytes());
        for segment in segments {
            segment.update_hash(&mut hasher);
        }
        hasher.update(&canonical_f32_bits(sanitize_non_negative_f32(total_cost)).to_le_bytes());
        hasher.update(
            &canonical_f32_bits(sanitize_non_negative_f32(total_estimated_duration_secs))
                .to_le_bytes(),
        );
        hasher.update(&off_mesh_link_count.to_le_bytes());
        *hasher.finalize().as_bytes()
    }
}

#[derive(Debug, Clone)]
enum CameFromEdge {
    Walk {
        from: NavNodeId,
        edge: NavWalkEdge,
    },
    OffMeshLink {
        from: NavNodeId,
        link_id: OffMeshLinkId,
        traversal_direction: LinkTraversalDirection,
    },
}

impl CameFromEdge {
    fn tie_break_key(&self) -> (NavNodeId, u8, u64) {
        match *self {
            Self::Walk { from, .. } => (from, 0, 0),
            Self::OffMeshLink { from, link_id, .. } => (from, 1, link_id.raw()),
        }
    }
}

#[derive(Debug, Clone)]
struct OffMeshLinkPlannerSnapshot {
    graph: NavIslandGraph,
    registry: OffMeshLinkRegistry,
    plan_count: u64,
}

#[derive(Debug, Clone, Default)]
pub struct OffMeshLinkPlanner {
    graph: NavIslandGraph,
    registry: OffMeshLinkRegistry,
    plan_count: u64,
    pie_snapshot: Option<OffMeshLinkPlannerSnapshot>,
}

impl OffMeshLinkPlanner {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn with_graph_and_registry(
        graph: NavIslandGraph,
        registry: OffMeshLinkRegistry,
    ) -> Self {
        Self {
            graph,
            registry,
            plan_count: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn graph(&self) -> &NavIslandGraph {
        &self.graph
    }

    pub fn graph_mut(&mut self) -> &mut NavIslandGraph {
        &mut self.graph
    }

    #[must_use]
    pub const fn registry(&self) -> &OffMeshLinkRegistry {
        &self.registry
    }

    pub fn registry_mut(&mut self) -> &mut OffMeshLinkRegistry {
        &mut self.registry
    }

    #[must_use]
    pub const fn plan_count(&self) -> u64 {
        self.plan_count
    }

    pub fn reset(&mut self) {
        self.graph.clear();
        self.registry.reset();
        self.plan_count = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PLANNER_HASH_DOMAIN);
        hasher.update(&self.graph.state_hash());
        hasher.update(&self.registry.state_hash());
        hasher.update(&self.plan_count.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    #[must_use]
    pub fn path_hash(&self, path: &StitchedNavPath) -> [u8; 32] {
        StitchedNavPath::compute_hash(
            path.start_node,
            path.goal_node,
            &path.segments,
            path.total_cost,
            path.total_estimated_duration_secs,
            path.off_mesh_link_count,
        )
    }

    pub fn plan_path(
        &mut self,
        start: NavNodeId,
        goal: NavNodeId,
        capabilities: &AgentLinkCapabilities,
    ) -> Result<StitchedNavPath, OffMeshLinkError> {
        let path = self.plan_path_readonly(start, goal, capabilities)?;
        self.plan_count = self.plan_count.saturating_add(1);
        Ok(path)
    }

    pub fn plan_path_readonly(
        &self,
        start: NavNodeId,
        goal: NavNodeId,
        capabilities: &AgentLinkCapabilities,
    ) -> Result<StitchedNavPath, OffMeshLinkError> {
        let start_node = self
            .graph
            .node(start)
            .ok_or(OffMeshLinkError::NodeNotFound(start))?;
        let goal_node = self
            .graph
            .node(goal)
            .ok_or(OffMeshLinkError::NodeNotFound(goal))?;

        let clean_caps = capabilities.sanitized();
        if !clean_caps.allowed_areas.intersects(start_node.area_mask)
            || !clean_caps.allowed_areas.intersects(goal_node.area_mask)
        {
            return Err(OffMeshLinkError::NoPathFound { start, goal });
        }

        if start == goal {
            let path_hash = StitchedNavPath::compute_hash(start, goal, &[], 0.0, 0.0, 0);
            return Ok(StitchedNavPath {
                start_node: start,
                goal_node: goal,
                segments: Vec::new(),
                total_cost: 0.0,
                total_estimated_duration_secs: 0.0,
                off_mesh_link_count: 0,
                expanded_nodes: 1,
                path_hash,
            });
        }

        // Strict deterministic Dijkstra / A* (h=0 for full admissibility across portals)
        // Priority queue tie-break order: total_cost -> link_count -> node_id.
        let mut best_scores: BTreeMap<NavNodeId, (u64, u32)> = BTreeMap::new();
        let mut came_from: BTreeMap<NavNodeId, CameFromEdge> = BTreeMap::new();
        let mut closed: BTreeSet<NavNodeId> = BTreeSet::new();
        let mut open: BinaryHeap<Reverse<(u64, u32, NavNodeId)>> = BinaryHeap::new();

        best_scores.insert(start, (0, 0));
        open.push(Reverse((0, 0, start)));

        let mut expanded_nodes = 0_u32;

        while let Some(Reverse((cur_cost, cur_links, current))) = open.pop() {
            if !closed.insert(current) {
                continue;
            }
            expanded_nodes = expanded_nodes.saturating_add(1);

            if current == goal {
                return self.reconstruct_path(start, goal, &came_from, expanded_nodes);
            }

            // 1. Expand walk edges in deterministic NavNodeId order.
            for edge in self.graph.walk_neighbors(current) {
                let next = edge.to;
                if closed.contains(&next) {
                    continue;
                }
                if edge.area_mask.is_empty() || !clean_caps.allowed_areas.intersects(edge.area_mask)
                {
                    continue;
                }
                let Some(next_node) = self.graph.node(next) else {
                    continue;
                };
                if next_node.area_mask.is_empty()
                    || !clean_caps.allowed_areas.intersects(next_node.area_mask)
                {
                    continue;
                }

                let step_cost = quantize_cost(edge.cost);
                let next_score = (cur_cost.saturating_add(step_cost), cur_links);
                let candidate_edge = CameFromEdge::Walk {
                    from: current,
                    edge: *edge,
                };
                Self::relax_neighbor(
                    next,
                    next_score,
                    candidate_edge,
                    &mut best_scores,
                    &mut came_from,
                    &mut open,
                );
            }

            // 2. Expand eligible off-mesh links in deterministic OffMeshLinkId order.
            for (link_id, next, traversal_direction) in
                self.registry.traversable_from_node(current, &clean_caps)
            {
                if closed.contains(&next) {
                    continue;
                }
                let Some(next_node) = self.graph.node(next) else {
                    continue;
                };
                if next_node.area_mask.is_empty()
                    || !clean_caps.allowed_areas.intersects(next_node.area_mask)
                {
                    continue;
                }
                let Some(link) = self.registry.get(link_id) else {
                    continue;
                };

                let step_cost = quantize_cost(link.cost.effective_cost());
                let next_score = (
                    cur_cost.saturating_add(step_cost),
                    cur_links.saturating_add(1),
                );
                let candidate_edge = CameFromEdge::OffMeshLink {
                    from: current,
                    link_id,
                    traversal_direction,
                };
                Self::relax_neighbor(
                    next,
                    next_score,
                    candidate_edge,
                    &mut best_scores,
                    &mut came_from,
                    &mut open,
                );
            }
        }

        Err(OffMeshLinkError::NoPathFound { start, goal })
    }

    fn relax_neighbor(
        next: NavNodeId,
        next_score: (u64, u32),
        candidate_edge: CameFromEdge,
        best_scores: &mut BTreeMap<NavNodeId, (u64, u32)>,
        came_from: &mut BTreeMap<NavNodeId, CameFromEdge>,
        open: &mut BinaryHeap<Reverse<(u64, u32, NavNodeId)>>,
    ) {
        let should_update = match best_scores.get(&next) {
            None => true,
            Some(&existing_score) => {
                if next_score < existing_score {
                    true
                } else if next_score == existing_score {
                    came_from.get(&next).is_none_or(|existing_edge| {
                        candidate_edge.tie_break_key() < existing_edge.tie_break_key()
                    })
                } else {
                    false
                }
            }
        };

        if should_update {
            best_scores.insert(next, next_score);
            came_from.insert(next, candidate_edge);
            open.push(Reverse((next_score.0, next_score.1, next)));
        }
    }

    fn reconstruct_path(
        &self,
        start: NavNodeId,
        goal: NavNodeId,
        came_from: &BTreeMap<NavNodeId, CameFromEdge>,
        expanded_nodes: u32,
    ) -> Result<StitchedNavPath, OffMeshLinkError> {
        let mut reversed_segments = Vec::new();
        let mut cursor = goal;
        let max_steps = self.graph.node_count().saturating_add(1);
        let mut steps = 0_usize;

        while cursor != start {
            steps += 1;
            if steps > max_steps {
                return Err(OffMeshLinkError::NoPathFound { start, goal });
            }
            let Some(edge) = came_from.get(&cursor) else {
                return Err(OffMeshLinkError::NoPathFound { start, goal });
            };

            match edge {
                CameFromEdge::Walk { from, edge } => {
                    let from_node = self
                        .graph
                        .node(*from)
                        .ok_or(OffMeshLinkError::NodeNotFound(*from))?;
                    let to_node = self
                        .graph
                        .node(cursor)
                        .ok_or(OffMeshLinkError::NodeNotFound(cursor))?;
                    reversed_segments.push(StitchedNavSegment::Walk(WalkSegment {
                        from_node: *from,
                        to_node: cursor,
                        layer: from_node.layer,
                        island: from_node.island,
                        start_pos: from_node.position,
                        end_pos: to_node.position,
                        cost: sanitize_non_negative_f32(edge.cost),
                        estimated_duration_secs: sanitize_non_negative_f32(
                            edge.estimated_duration_secs,
                        ),
                        area_mask: edge.area_mask,
                    }));
                    cursor = *from;
                }
                CameFromEdge::OffMeshLink {
                    from,
                    link_id,
                    traversal_direction,
                } => {
                    let link = self
                        .registry
                        .get(*link_id)
                        .ok_or(OffMeshLinkError::LinkNotFound(*link_id))?;
                    let (start_layer, end_layer, start_pos, end_pos) = match traversal_direction {
                        LinkTraversalDirection::Forward => (
                            link.start_layer,
                            link.end_layer,
                            link.start_pos,
                            link.end_pos,
                        ),
                        LinkTraversalDirection::Reverse => (
                            link.end_layer,
                            link.start_layer,
                            link.end_pos,
                            link.start_pos,
                        ),
                    };
                    reversed_segments.push(StitchedNavSegment::OffMeshLink(OffMeshLinkSegment {
                        link_id: link.id,
                        from_node: *from,
                        to_node: cursor,
                        start_layer,
                        end_layer,
                        start_pos,
                        end_pos,
                        kind: link.kind,
                        direction: link.direction,
                        traversal_direction: *traversal_direction,
                        cost: link.cost.effective_cost(),
                        estimated_duration_secs: sanitize_non_negative_f32(
                            link.cost.estimated_duration_secs,
                        ),
                        handoff_tag: link.handoff_tag.clone(),
                    }));
                    cursor = *from;
                }
            }
        }

        reversed_segments.reverse();

        let mut total_cost = 0.0_f64;
        let mut total_duration = 0.0_f64;
        let mut off_mesh_link_count = 0_u32;

        for segment in &reversed_segments {
            match segment {
                StitchedNavSegment::Walk(seg) => {
                    total_cost += f64::from(sanitize_non_negative_f32(seg.cost));
                    total_duration +=
                        f64::from(sanitize_non_negative_f32(seg.estimated_duration_secs));
                }
                StitchedNavSegment::OffMeshLink(seg) => {
                    total_cost += f64::from(sanitize_non_negative_f32(seg.cost));
                    total_duration +=
                        f64::from(sanitize_non_negative_f32(seg.estimated_duration_secs));
                    off_mesh_link_count = off_mesh_link_count.saturating_add(1);
                }
            }
        }

        let total_cost_f32 = sanitize_non_negative_f32(total_cost as f32);
        let total_duration_f32 = sanitize_non_negative_f32(total_duration as f32);
        let path_hash = StitchedNavPath::compute_hash(
            start,
            goal,
            &reversed_segments,
            total_cost_f32,
            total_duration_f32,
            off_mesh_link_count,
        );

        Ok(StitchedNavPath {
            start_node: start,
            goal_node: goal,
            segments: reversed_segments,
            total_cost: total_cost_f32,
            total_estimated_duration_secs: total_duration_f32,
            off_mesh_link_count,
            expanded_nodes,
            path_hash,
        })
    }
}

impl PieParticipant for OffMeshLinkPlanner {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::off_mesh_link::planner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(OffMeshLinkPlannerSnapshot {
            graph: self.graph.clone(),
            registry: self.registry.clone(),
            plan_count: self.plan_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.graph = saved.graph;
            self.registry = saved.registry;
            self.plan_count = saved.plan_count;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        OffMeshLinkPlanner::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_finite_and_negative_inputs_are_sanitized_or_rejected_without_panic() {
        assert!(matches!(
            LinkTraversalCost::try_new(f32::NAN, 1.0, 0.5),
            Err(OffMeshLinkError::InvalidCost(_))
        ));
        assert!(matches!(
            LinkTraversalCost::try_new(-1.0, 1.0, 0.5),
            Err(OffMeshLinkError::InvalidCost(_))
        ));
        assert!(matches!(
            LinkTraversalCost::try_new(1.0, 0.0, 0.5),
            Err(OffMeshLinkError::InvalidCost(_))
        ));
        assert!(matches!(
            LinkTraversalCost::try_new(1.0, 1.0, f32::INFINITY),
            Err(OffMeshLinkError::InvalidDuration(_))
        ));

        let sanitized_cost = LinkTraversalCost::new(f32::NAN, -3.0, f32::NEG_INFINITY);
        assert_eq!(sanitized_cost.base_cost, 0.0);
        assert_eq!(sanitized_cost.cost_multiplier, 1.0);
        assert_eq!(sanitized_cost.estimated_duration_secs, 0.0);
        assert_eq!(sanitized_cost.effective_cost(), 0.0);

        let caps = AgentLinkCapabilities {
            max_jump_height: f32::NAN,
            max_jump_distance: f32::INFINITY,
            max_safe_drop_height: -4.0,
            max_climb_height: f32::NEG_INFINITY,
            allowed_kinds: OffMeshLinkKindMask::ALL,
            allowed_areas: NavAreaMask::ALL,
        }
        .sanitized();
        assert_eq!(caps.max_jump_height, 0.0);
        assert_eq!(caps.max_jump_distance, 0.0);
        assert_eq!(caps.max_safe_drop_height, 0.0);
        assert_eq!(caps.max_climb_height, 0.0);

        let mut reg = OffMeshLinkRegistry::new();
        let self_loop = OffMeshLink::new(
            OffMeshLinkId::new(1),
            OffMeshLinkEndpoint::new(NavNodeId::new(7), NavLayerId::new(0), Vec3::ZERO),
            OffMeshLinkEndpoint::new(NavNodeId::new(7), NavLayerId::new(0), Vec3::X),
            OffMeshLinkKind::Door,
            LinkDirection::Bidirectional,
        );
        assert_eq!(
            reg.add(self_loop),
            Err(OffMeshLinkError::SelfLoopLink(NavNodeId::new(7)))
        );
    }

    #[test]
    fn registry_crud_filtering_and_pie_rollback_are_deterministic() {
        let mut reg = OffMeshLinkRegistry::new();
        let jump_high = OffMeshLink::new(
            OffMeshLinkId::new(20),
            OffMeshLinkEndpoint::new(
                NavNodeId::new(1),
                NavLayerId::new(0),
                Vec3::new(0.0, 0.0, 0.0),
            ),
            OffMeshLinkEndpoint::new(
                NavNodeId::new(2),
                NavLayerId::new(1),
                Vec3::new(1.0, 2.5, 0.0),
            ),
            OffMeshLinkKind::Jump,
            LinkDirection::OneWay,
        );
        let door_link = OffMeshLink::new(
            OffMeshLinkId::new(5),
            OffMeshLinkEndpoint::new(
                NavNodeId::new(2),
                NavLayerId::new(1),
                Vec3::new(1.0, 2.5, 0.0),
            ),
            OffMeshLinkEndpoint::new(
                NavNodeId::new(3),
                NavLayerId::new(1),
                Vec3::new(3.0, 2.5, 0.0),
            ),
            OffMeshLinkKind::Door,
            LinkDirection::Bidirectional,
        );

        assert!(reg.add(jump_high).is_ok());
        assert!(reg.add(door_link).is_ok());

        let ids: Vec<u64> = reg.iter().map(|l| l.id.raw()).collect();
        assert_eq!(ids, vec![5, 20]);

        let low_jump_agent = AgentLinkCapabilities {
            max_jump_height: 1.0,
            ..AgentLinkCapabilities::default()
        };
        let filtered: Vec<u64> = reg
            .filter_for_agent(&low_jump_agent)
            .into_iter()
            .map(|l| l.id.raw())
            .collect();
        assert_eq!(filtered, vec![5]);

        let pre_pie_hash = reg.state_hash();
        reg.capture_pie_snapshot();
        assert_eq!(reg.set_enabled(OffMeshLinkId::new(5), false), Ok(true));
        assert_eq!(reg.enabled_count(), 1);
        assert_ne!(reg.state_hash(), pre_pie_hash);

        reg.reset_pie_state();
        assert!(reg.is_empty());

        reg.restore_pie_snapshot();
        assert_eq!(reg.state_hash(), pre_pie_hash);
        assert_eq!(reg.enabled_count(), 2);
    }

    #[test]
    fn tie_break_prefers_lower_cost_then_fewer_links_then_lower_node_id() {
        let mut planner = OffMeshLinkPlanner::new();
        for (id, pos) in [
            (1, Vec3::new(0.0, 0.0, 0.0)),
            (2, Vec3::new(5.0, 0.0, 2.0)),
            (3, Vec3::new(5.0, 0.0, -2.0)),
            (4, Vec3::new(10.0, 0.0, 0.0)),
        ] {
            assert!(
                planner
                    .graph_mut()
                    .add_node(NavIslandNode::new(
                        NavNodeId::new(id),
                        NavLayerId::DEFAULT,
                        NavIslandId::DEFAULT,
                        pos,
                    ))
                    .is_ok()
            );
        }

        // Route A: 1 -> 2 -> 4 via pure walk, total cost = 10.0, link_count = 0
        assert!(
            planner
                .graph_mut()
                .add_walk_edge(
                    NavNodeId::new(1),
                    NavNodeId::new(2),
                    5.0,
                    1.0,
                    NavAreaMask::DEFAULT,
                    false,
                )
                .is_ok()
        );
        assert!(
            planner
                .graph_mut()
                .add_walk_edge(
                    NavNodeId::new(2),
                    NavNodeId::new(4),
                    5.0,
                    1.0,
                    NavAreaMask::DEFAULT,
                    false,
                )
                .is_ok()
        );

        // Route B: 1 -> 3 -> 4 via off-mesh link + walk, same total cost = 10.0, link_count = 1
        let link = OffMeshLink::new(
            OffMeshLinkId::new(1),
            OffMeshLinkEndpoint::new(
                NavNodeId::new(1),
                NavLayerId::DEFAULT,
                Vec3::new(0.0, 0.0, 0.0),
            ),
            OffMeshLinkEndpoint::new(
                NavNodeId::new(3),
                NavLayerId::DEFAULT,
                Vec3::new(5.0, 0.0, -2.0),
            ),
            OffMeshLinkKind::Door,
            LinkDirection::OneWay,
        )
        .with_cost(LinkTraversalCost::new(5.0, 1.0, 1.0));
        assert!(planner.registry_mut().add(link).is_ok());
        assert!(
            planner
                .graph_mut()
                .add_walk_edge(
                    NavNodeId::new(3),
                    NavNodeId::new(4),
                    5.0,
                    1.0,
                    NavAreaMask::DEFAULT,
                    false,
                )
                .is_ok()
        );

        let path = planner
            .plan_path(
                NavNodeId::new(1),
                NavNodeId::new(4),
                &AgentLinkCapabilities::default(),
            )
            .unwrap_or_else(|err| panic!("plan_path failed: {err}"));
        assert_eq!(path.off_mesh_link_count, 0);
        assert_eq!(path.segments.len(), 2);
        assert!(matches!(
            &path.segments[0],
            StitchedNavSegment::Walk(seg) if seg.to_node == NavNodeId::new(2)
        ));
    }
}

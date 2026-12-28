use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};

use unbound_engine_core::{Blake3Hasher, PieParticipant, Vec3};

use crate::command::{MAX_LPF_CUTOFF_HZ, MIN_LPF_CUTOFF_HZ};

pub const MAX_APERTURE_BPS: u16 = 10_000;
pub const DEFAULT_MAX_PORTAL_HOPS: u8 = 8;
pub const MAX_ALLOWED_PORTAL_HOPS: u8 = 32;
pub const PORTAL_DISTANCE_UNIT_SCALE: f32 = 1_000.0;
pub const MAX_SAFE_COORDINATE_METERS: f32 = 1_000_000.0;
pub const MAX_PORTAL_ATTENUATION_MDB: u32 = 96_000;
pub const DEFAULT_CLOSED_PORTAL_TRANSMISSION_LOSS_MDB: u32 = 24_000;
pub const DEFAULT_OPEN_PORTAL_DIFFRACTION_LOSS_MDB: u32 = 1_500;
pub const DEFAULT_TRANSMISSION_LOSS_COST_MM_PER_DB: u32 = 500;
pub const DEFAULT_DIFFRACTION_BEND_COST_MM: u32 = 2_000;
pub const DEFAULT_DIFFRACTION_BEND_LOSS_MDB: u32 = 3_000;
pub const DEFAULT_DISTANCE_ATTENUATION_MDB_PER_METER: u32 = 150;
pub const DEFAULT_MAX_PROPAGATION_COST_UNITS: u64 = 1_000_000_000;
pub const DEFAULT_PORTAL_LPF_MIN_HZ: u32 = 800;
pub const DEFAULT_PORTAL_LPF_MAX_HZ: u32 = 20_000;

const ACOUSTIC_PORTAL_GRAPH_HASH_DOMAIN: &[u8] =
    b"unbound-engine-audio::acoustic_portal::graph::v1";
const ACOUSTIC_PORTAL_TOPOLOGY_HASH_DOMAIN: &[u8] =
    b"unbound-engine-audio::acoustic_portal::topology::v1";
const ACOUSTIC_PORTAL_SOLUTION_HASH_DOMAIN: &[u8] =
    b"unbound-engine-audio::acoustic_portal::solution::v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcousticRoomId(pub u64);

impl AcousticRoomId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcousticPortalId(pub u64);

impl AcousticPortalId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AcousticPortalDirection {
    Bidirectional,
    OneWay,
}

impl AcousticPortalDirection {
    #[must_use]
    pub const fn tag(self) -> u32 {
        match self {
            Self::Bidirectional => 0,
            Self::OneWay => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AcousticRoomEnvironment {
    Indoor,
    Outdoor,
    SemiOpen,
}

impl AcousticRoomEnvironment {
    #[must_use]
    pub const fn tag(self) -> u32 {
        match self {
            Self::Indoor => 0,
            Self::Outdoor => 1,
            Self::SemiOpen => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcousticRoomSpec {
    pub id: AcousticRoomId,
    pub environment: AcousticRoomEnvironment,
    pub center_mm: [i64; 3],
    pub absorption_bps: u16,
    pub base_transmission_loss_mdb: u32,
}

impl AcousticRoomSpec {
    #[must_use]
    pub fn from_vec3(
        id: AcousticRoomId,
        environment: AcousticRoomEnvironment,
        center: Vec3,
        absorption_bps: u16,
        base_transmission_loss_mdb: u32,
    ) -> Self {
        Self {
            id,
            environment,
            center_mm: quantize_vec3_to_mm(center),
            absorption_bps: absorption_bps.min(MAX_APERTURE_BPS),
            base_transmission_loss_mdb: base_transmission_loss_mdb.min(MAX_PORTAL_ATTENUATION_MDB),
        }
    }

    #[must_use]
    pub const fn sanitized(mut self) -> Self {
        self.center_mm = sanitize_mm_coords(self.center_mm);
        if self.absorption_bps > MAX_APERTURE_BPS {
            self.absorption_bps = MAX_APERTURE_BPS;
        }
        if self.base_transmission_loss_mdb > MAX_PORTAL_ATTENUATION_MDB {
            self.base_transmission_loss_mdb = MAX_PORTAL_ATTENUATION_MDB;
        }
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcousticPortalSpec {
    pub id: AcousticPortalId,
    pub room_a: AcousticRoomId,
    pub room_b: AcousticRoomId,
    pub direction: AcousticPortalDirection,
    pub position_mm: [i64; 3],
    pub aperture_bps: u16,
    pub closed_transmission_loss_mdb: u32,
    pub open_diffraction_loss_mdb: u32,
    pub block_when_closed: bool,
}

impl AcousticPortalSpec {
    #[must_use]
    pub fn from_vec3(
        id: AcousticPortalId,
        room_a: AcousticRoomId,
        room_b: AcousticRoomId,
        direction: AcousticPortalDirection,
        position: Vec3,
        aperture_bps: u16,
    ) -> Self {
        Self {
            id,
            room_a,
            room_b,
            direction,
            position_mm: quantize_vec3_to_mm(position),
            aperture_bps: aperture_bps.min(MAX_APERTURE_BPS),
            closed_transmission_loss_mdb: DEFAULT_CLOSED_PORTAL_TRANSMISSION_LOSS_MDB,
            open_diffraction_loss_mdb: DEFAULT_OPEN_PORTAL_DIFFRACTION_LOSS_MDB,
            block_when_closed: false,
        }
    }

    #[must_use]
    pub const fn with_transmission_losses(
        mut self,
        open_diffraction_loss_mdb: u32,
        closed_transmission_loss_mdb: u32,
    ) -> Self {
        self.open_diffraction_loss_mdb = if open_diffraction_loss_mdb > MAX_PORTAL_ATTENUATION_MDB {
            MAX_PORTAL_ATTENUATION_MDB
        } else {
            open_diffraction_loss_mdb
        };
        self.closed_transmission_loss_mdb =
            if closed_transmission_loss_mdb > MAX_PORTAL_ATTENUATION_MDB {
                MAX_PORTAL_ATTENUATION_MDB
            } else {
                closed_transmission_loss_mdb
            };
        self
    }

    #[must_use]
    pub const fn with_block_when_closed(mut self, block_when_closed: bool) -> Self {
        self.block_when_closed = block_when_closed;
        self
    }

    #[must_use]
    pub const fn sanitized(mut self) -> Self {
        self.position_mm = sanitize_mm_coords(self.position_mm);
        if self.aperture_bps > MAX_APERTURE_BPS {
            self.aperture_bps = MAX_APERTURE_BPS;
        }
        if self.closed_transmission_loss_mdb > MAX_PORTAL_ATTENUATION_MDB {
            self.closed_transmission_loss_mdb = MAX_PORTAL_ATTENUATION_MDB;
        }
        if self.open_diffraction_loss_mdb > MAX_PORTAL_ATTENUATION_MDB {
            self.open_diffraction_loss_mdb = MAX_PORTAL_ATTENUATION_MDB;
        }
        self
    }

    #[must_use]
    pub const fn is_passable(&self) -> bool {
        !(self.block_when_closed && self.aperture_bps == 0)
    }

    #[must_use]
    pub const fn effective_transmission_loss_mdb(&self) -> u32 {
        let open = self.open_diffraction_loss_mdb as u64;
        let closed = self.closed_transmission_loss_mdb as u64;
        let aperture = if self.aperture_bps > MAX_APERTURE_BPS {
            MAX_APERTURE_BPS as u64
        } else {
            self.aperture_bps as u64
        };
        let closed_weight = (MAX_APERTURE_BPS as u64) - aperture;
        let interpolated =
            (open * aperture + closed * closed_weight + (MAX_APERTURE_BPS as u64 / 2))
                / (MAX_APERTURE_BPS as u64);
        if interpolated > MAX_PORTAL_ATTENUATION_MDB as u64 {
            MAX_PORTAL_ATTENUATION_MDB
        } else {
            interpolated as u32
        }
    }

    #[must_use]
    pub const fn destination_from(&self, origin: AcousticRoomId) -> Option<AcousticRoomId> {
        if self.room_a.0 == origin.0 && self.room_b.0 != origin.0 {
            Some(self.room_b)
        } else if matches!(self.direction, AcousticPortalDirection::Bidirectional)
            && self.room_b.0 == origin.0
            && self.room_a.0 != origin.0
        {
            Some(self.room_a)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcousticPortalConfig {
    pub max_hops: u8,
    pub max_cost_units: u64,
    pub transmission_loss_cost_mm_per_db: u32,
    pub diffraction_bend_cost_mm: u32,
    pub diffraction_bend_loss_mdb: u32,
    pub distance_attenuation_mdb_per_meter: u32,
    pub diffraction_lpf_min_hz: u32,
    pub diffraction_lpf_max_hz: u32,
    pub disconnected_attenuation_mdb: u32,
}

impl Default for AcousticPortalConfig {
    fn default() -> Self {
        Self {
            max_hops: DEFAULT_MAX_PORTAL_HOPS,
            max_cost_units: DEFAULT_MAX_PROPAGATION_COST_UNITS,
            transmission_loss_cost_mm_per_db: DEFAULT_TRANSMISSION_LOSS_COST_MM_PER_DB,
            diffraction_bend_cost_mm: DEFAULT_DIFFRACTION_BEND_COST_MM,
            diffraction_bend_loss_mdb: DEFAULT_DIFFRACTION_BEND_LOSS_MDB,
            distance_attenuation_mdb_per_meter: DEFAULT_DISTANCE_ATTENUATION_MDB_PER_METER,
            diffraction_lpf_min_hz: DEFAULT_PORTAL_LPF_MIN_HZ,
            diffraction_lpf_max_hz: DEFAULT_PORTAL_LPF_MAX_HZ,
            disconnected_attenuation_mdb: MAX_PORTAL_ATTENUATION_MDB,
        }
    }
}

impl AcousticPortalConfig {
    #[must_use]
    pub const fn sanitized(mut self) -> Self {
        if self.max_hops > MAX_ALLOWED_PORTAL_HOPS {
            self.max_hops = MAX_ALLOWED_PORTAL_HOPS;
        }
        let min_bound = MIN_LPF_CUTOFF_HZ as u32;
        let max_bound = MAX_LPF_CUTOFF_HZ as u32;
        if self.diffraction_lpf_min_hz < min_bound {
            self.diffraction_lpf_min_hz = min_bound;
        }
        if self.diffraction_lpf_min_hz > max_bound {
            self.diffraction_lpf_min_hz = max_bound;
        }
        if self.diffraction_lpf_max_hz < self.diffraction_lpf_min_hz {
            self.diffraction_lpf_max_hz = self.diffraction_lpf_min_hz;
        }
        if self.diffraction_lpf_max_hz > max_bound {
            self.diffraction_lpf_max_hz = max_bound;
        }
        if self.disconnected_attenuation_mdb > MAX_PORTAL_ATTENUATION_MDB {
            self.disconnected_attenuation_mdb = MAX_PORTAL_ATTENUATION_MDB;
        }
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AcousticPropagationQuery {
    pub source_room: AcousticRoomId,
    pub source_position_mm: [i64; 3],
    pub listener_room: AcousticRoomId,
    pub listener_position_mm: [i64; 3],
}

impl AcousticPropagationQuery {
    #[must_use]
    pub fn from_vec3(
        source_room: AcousticRoomId,
        source_position: Vec3,
        listener_room: AcousticRoomId,
        listener_position: Vec3,
    ) -> Self {
        Self {
            source_room,
            source_position_mm: quantize_vec3_to_mm(source_position),
            listener_room,
            listener_position_mm: quantize_vec3_to_mm(listener_position),
        }
    }

    #[must_use]
    pub const fn sanitized(mut self) -> Self {
        self.source_position_mm = sanitize_mm_coords(self.source_position_mm);
        self.listener_position_mm = sanitize_mm_coords(self.listener_position_mm);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AcousticPropagationStatus {
    DirectSameRoom,
    Propagated,
    Unreachable,
}

impl AcousticPropagationStatus {
    #[must_use]
    pub const fn tag(self) -> u32 {
        match self {
            Self::DirectSameRoom => 0,
            Self::Propagated => 1,
            Self::Unreachable => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AcousticPropagationSolution {
    pub status: AcousticPropagationStatus,
    pub cost_units: u64,
    pub path_length_mm: u64,
    pub hop_count: u8,
    pub traversed_rooms: Vec<AcousticRoomId>,
    pub traversed_portals: Vec<AcousticPortalId>,
    pub total_attenuation_mdb: u32,
    pub total_attenuation_db: f32,
    pub transmission_gain: f32,
    pub diffraction_lpf_hz: f32,
    pub virtual_source_direction: Vec3,
    pub virtual_source_position_mm: [i64; 3],
    pub solution_hash: [u8; 32],
}

impl AcousticPropagationSolution {
    fn finalized(mut self) -> Self {
        self.solution_hash = self.compute_solution_hash();
        self
    }

    #[must_use]
    pub fn compute_solution_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(ACOUSTIC_PORTAL_SOLUTION_HASH_DOMAIN);
        hasher.write_u32(self.status.tag());
        hasher.write_u64(self.cost_units);
        hasher.write_u64(self.path_length_mm);
        hasher.write_u32(u32::from(self.hop_count));
        hasher.write_u64(self.traversed_rooms.len() as u64);
        for room in &self.traversed_rooms {
            hasher.write_u64(room.0);
        }
        hasher.write_u64(self.traversed_portals.len() as u64);
        for portal in &self.traversed_portals {
            hasher.write_u64(portal.0);
        }
        hasher.write_u32(self.total_attenuation_mdb);
        hasher.write_f32(self.total_attenuation_db);
        hasher.write_f32(self.transmission_gain);
        hasher.write_f32(self.diffraction_lpf_hz);
        hasher.write_vec3(self.virtual_source_direction);
        for coord in self.virtual_source_position_mm {
            hasher.write_i64(coord);
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AcousticPortalCacheStats {
    pub current_tick: u64,
    pub cached_entries: usize,
    pub dirty_room_count: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub recomputations: u64,
}

#[derive(Debug, Clone, PartialEq)]
struct CachedPropagationEntry {
    tick: u64,
    solution: AcousticPropagationSolution,
}

#[derive(Debug, Clone)]
struct AcousticPortalPieSnapshot {
    config: AcousticPortalConfig,
    rooms: BTreeMap<AcousticRoomId, AcousticRoomSpec>,
    portals: BTreeMap<AcousticPortalId, AcousticPortalSpec>,
    current_tick: u64,
    dirty_rooms: BTreeSet<AcousticRoomId>,
    graph_dirty_all: bool,
    path_cache: BTreeMap<AcousticPropagationQuery, CachedPropagationEntry>,
    cache_hits: u64,
    cache_misses: u64,
    recomputations: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SearchNode {
    Room(AcousticRoomId),
    Listener,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DijkstraEntry {
    cost_units: u64,
    hop_count: u8,
    last_portal_id: AcousticPortalId,
    node: SearchNode,
    portal_path: Vec<AcousticPortalId>,
    room_path: Vec<AcousticRoomId>,
    path_length_mm: u64,
    total_attenuation_mdb: u32,
    diffraction_bend_bps_sum: u64,
    last_position_mm: [i64; 3],
    prev_position_mm: Option<[i64; 3]>,
}

#[derive(Debug, Clone)]
pub struct AcousticPortalGraph {
    config: AcousticPortalConfig,
    rooms: BTreeMap<AcousticRoomId, AcousticRoomSpec>,
    portals: BTreeMap<AcousticPortalId, AcousticPortalSpec>,
    current_tick: u64,
    dirty_rooms: BTreeSet<AcousticRoomId>,
    graph_dirty_all: bool,
    path_cache: BTreeMap<AcousticPropagationQuery, CachedPropagationEntry>,
    cache_hits: u64,
    cache_misses: u64,
    recomputations: u64,
    pie_snapshot: Option<AcousticPortalPieSnapshot>,
}

impl Default for AcousticPortalGraph {
    fn default() -> Self {
        Self::new(AcousticPortalConfig::default())
    }
}

impl AcousticPortalGraph {
    #[must_use]
    pub fn new(config: AcousticPortalConfig) -> Self {
        Self {
            config: config.sanitized(),
            rooms: BTreeMap::new(),
            portals: BTreeMap::new(),
            current_tick: 0,
            dirty_rooms: BTreeSet::new(),
            graph_dirty_all: false,
            path_cache: BTreeMap::new(),
            cache_hits: 0,
            cache_misses: 0,
            recomputations: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> AcousticPortalConfig {
        self.config
    }

    pub fn set_config(&mut self, config: AcousticPortalConfig) {
        let sanitized = config.sanitized();
        if self.config != sanitized {
            self.config = sanitized;
            self.graph_dirty_all = true;
        }
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    pub fn begin_tick(&mut self, tick: u64) {
        if tick != self.current_tick {
            self.current_tick = tick;
            self.path_cache.clear();
            self.dirty_rooms.clear();
            self.graph_dirty_all = false;
        }
    }

    #[must_use]
    pub fn room_count(&self) -> usize {
        self.rooms.len()
    }

    #[must_use]
    pub fn portal_count(&self) -> usize {
        self.portals.len()
    }

    #[must_use]
    pub fn room(&self, id: AcousticRoomId) -> Option<&AcousticRoomSpec> {
        self.rooms.get(&id)
    }

    #[must_use]
    pub fn portal(&self, id: AcousticPortalId) -> Option<&AcousticPortalSpec> {
        self.portals.get(&id)
    }

    #[must_use]
    pub fn dirty_rooms(&self) -> &BTreeSet<AcousticRoomId> {
        &self.dirty_rooms
    }

    #[must_use]
    pub fn cache_stats(&self) -> AcousticPortalCacheStats {
        AcousticPortalCacheStats {
            current_tick: self.current_tick,
            cached_entries: self.path_cache.len(),
            dirty_room_count: self.dirty_rooms.len(),
            cache_hits: self.cache_hits,
            cache_misses: self.cache_misses,
            recomputations: self.recomputations,
        }
    }

    pub fn register_room(&mut self, spec: AcousticRoomSpec) -> Option<AcousticRoomSpec> {
        let sanitized = spec.sanitized();
        let prev = self.rooms.insert(sanitized.id, sanitized);
        if prev != Some(sanitized) {
            self.dirty_rooms.insert(sanitized.id);
        }
        prev
    }

    pub fn remove_room(&mut self, id: AcousticRoomId) -> Option<AcousticRoomSpec> {
        let removed = self.rooms.remove(&id);
        if removed.is_some() {
            self.dirty_rooms.insert(id);
            let affected_portals: Vec<AcousticPortalId> = self
                .portals
                .values()
                .filter(|portal| portal.room_a == id || portal.room_b == id)
                .map(|portal| portal.id)
                .collect();
            for portal_id in affected_portals {
                if let Some(portal) = self.portals.remove(&portal_id) {
                    self.dirty_rooms.insert(portal.room_a);
                    self.dirty_rooms.insert(portal.room_b);
                }
            }
            self.graph_dirty_all = true;
        }
        removed
    }

    pub fn register_portal(&mut self, spec: AcousticPortalSpec) -> Option<AcousticPortalSpec> {
        let sanitized = spec.sanitized();
        let prev = self.portals.insert(sanitized.id, sanitized);
        if prev != Some(sanitized) {
            self.dirty_rooms.insert(sanitized.room_a);
            self.dirty_rooms.insert(sanitized.room_b);
            if let Some(old) = prev {
                self.dirty_rooms.insert(old.room_a);
                self.dirty_rooms.insert(old.room_b);
            }
        }
        prev
    }

    pub fn remove_portal(&mut self, id: AcousticPortalId) -> Option<AcousticPortalSpec> {
        let removed = self.portals.remove(&id);
        if let Some(portal) = removed {
            self.dirty_rooms.insert(portal.room_a);
            self.dirty_rooms.insert(portal.room_b);
        }
        removed
    }

    pub fn set_portal_aperture(&mut self, id: AcousticPortalId, aperture_bps: u16) -> bool {
        let clamped = aperture_bps.min(MAX_APERTURE_BPS);
        if let Some(portal) = self.portals.get_mut(&id) {
            if portal.aperture_bps != clamped {
                portal.aperture_bps = clamped;
                let room_a = portal.room_a;
                let room_b = portal.room_b;
                self.dirty_rooms.insert(room_a);
                self.dirty_rooms.insert(room_b);
            }
            true
        } else {
            false
        }
    }

    pub fn set_portal_transmission_losses(
        &mut self,
        id: AcousticPortalId,
        open_diffraction_loss_mdb: u32,
        closed_transmission_loss_mdb: u32,
    ) -> bool {
        let clamped_open = open_diffraction_loss_mdb.min(MAX_PORTAL_ATTENUATION_MDB);
        let clamped_closed = closed_transmission_loss_mdb.min(MAX_PORTAL_ATTENUATION_MDB);
        if let Some(portal) = self.portals.get_mut(&id) {
            if portal.open_diffraction_loss_mdb != clamped_open
                || portal.closed_transmission_loss_mdb != clamped_closed
            {
                portal.open_diffraction_loss_mdb = clamped_open;
                portal.closed_transmission_loss_mdb = clamped_closed;
                let room_a = portal.room_a;
                let room_b = portal.room_b;
                self.dirty_rooms.insert(room_a);
                self.dirty_rooms.insert(room_b);
            }
            true
        } else {
            false
        }
    }

    pub fn mark_room_dirty(&mut self, room_id: AcousticRoomId) {
        self.dirty_rooms.insert(room_id);
    }

    pub fn flush_dirty_rooms(&mut self) -> usize {
        if self.graph_dirty_all {
            let count = self.path_cache.len();
            self.path_cache.clear();
            self.dirty_rooms.clear();
            self.graph_dirty_all = false;
            return count;
        }
        if self.dirty_rooms.is_empty() {
            return 0;
        }
        let affected_rooms = self.collect_affected_rooms();
        let before = self.path_cache.len();
        self.path_cache.retain(|query, entry| {
            if entry.tick != self.current_tick {
                return false;
            }
            if affected_rooms.contains(&query.source_room)
                || affected_rooms.contains(&query.listener_room)
            {
                return false;
            }
            !entry
                .solution
                .traversed_rooms
                .iter()
                .any(|room| affected_rooms.contains(room))
        });
        self.dirty_rooms.clear();
        before.saturating_sub(self.path_cache.len())
    }

    #[must_use]
    pub fn solve(&mut self, query: AcousticPropagationQuery) -> AcousticPropagationSolution {
        let sanitized = query.sanitized();
        let _ = self.flush_dirty_rooms();
        if let Some(entry) = self.path_cache.get(&sanitized)
            && entry.tick == self.current_tick
        {
            self.cache_hits = self.cache_hits.saturating_add(1);
            return entry.solution.clone();
        }
        self.cache_misses = self.cache_misses.saturating_add(1);
        self.recomputations = self.recomputations.saturating_add(1);
        let solution = self.solve_uncached(sanitized);
        self.path_cache.insert(
            sanitized,
            CachedPropagationEntry {
                tick: self.current_tick,
                solution: solution.clone(),
            },
        );
        solution
    }

    #[must_use]
    pub fn solve_uncached(&self, query: AcousticPropagationQuery) -> AcousticPropagationSolution {
        let query = query.sanitized();
        let Some(source_room_spec) = self.rooms.get(&query.source_room) else {
            return self.unreachable_solution(query.source_position_mm);
        };
        if !self.rooms.contains_key(&query.listener_room) {
            return self.unreachable_solution(query.source_position_mm);
        }

        if query.source_room == query.listener_room {
            let dist_mm = integer_distance_mm(query.source_position_mm, query.listener_position_mm);
            let dist_loss_mdb = compute_distance_attenuation_mdb(
                dist_mm,
                self.config.distance_attenuation_mdb_per_meter,
            );
            let room_loss_mdb = source_room_spec
                .base_transmission_loss_mdb
                .saturating_add(u32::from(source_room_spec.absorption_bps) / 10);
            let total_attenuation_mdb = dist_loss_mdb
                .saturating_add(room_loss_mdb)
                .min(MAX_PORTAL_ATTENUATION_MDB);
            let lpf_hz = self.config.diffraction_lpf_max_hz as f32;
            let direction =
                safe_unit_direction_mm(query.listener_position_mm, query.source_position_mm);
            return AcousticPropagationSolution {
                status: AcousticPropagationStatus::DirectSameRoom,
                cost_units: dist_mm,
                path_length_mm: dist_mm,
                hop_count: 0,
                traversed_rooms: vec![query.source_room],
                traversed_portals: Vec::new(),
                total_attenuation_mdb,
                total_attenuation_db: total_attenuation_mdb as f32 / 1_000.0,
                transmission_gain: attenuation_mdb_to_linear_gain(total_attenuation_mdb),
                diffraction_lpf_hz: lpf_hz,
                virtual_source_direction: direction,
                virtual_source_position_mm: query.source_position_mm,
                solution_hash: [0u8; 32],
            }
            .finalized();
        }

        if self.config.max_hops == 0 {
            return self.unreachable_solution(query.source_position_mm);
        }

        let mut adjacency: BTreeMap<AcousticRoomId, Vec<&AcousticPortalSpec>> = BTreeMap::new();
        for portal in self.portals.values() {
            if !portal.is_passable() {
                continue;
            }
            if !self.rooms.contains_key(&portal.room_a) || !self.rooms.contains_key(&portal.room_b)
            {
                continue;
            }
            if portal.room_a == portal.room_b {
                continue;
            }
            adjacency.entry(portal.room_a).or_default().push(portal);
            if matches!(portal.direction, AcousticPortalDirection::Bidirectional) {
                adjacency.entry(portal.room_b).or_default().push(portal);
            }
        }

        let mut heap: BinaryHeap<Reverse<DijkstraEntry>> = BinaryHeap::new();
        let mut best_room_state: BTreeMap<(AcousticRoomId, u8), (u64, AcousticPortalId)> =
            BTreeMap::new();

        let initial_attenuation = source_room_spec
            .base_transmission_loss_mdb
            .saturating_add(u32::from(source_room_spec.absorption_bps) / 10)
            .min(MAX_PORTAL_ATTENUATION_MDB);

        heap.push(Reverse(DijkstraEntry {
            cost_units: 0,
            hop_count: 0,
            last_portal_id: AcousticPortalId(0),
            node: SearchNode::Room(query.source_room),
            portal_path: Vec::new(),
            room_path: vec![query.source_room],
            path_length_mm: 0,
            total_attenuation_mdb: initial_attenuation,
            diffraction_bend_bps_sum: 0,
            last_position_mm: query.source_position_mm,
            prev_position_mm: None,
        }));
        best_room_state.insert((query.source_room, 0), (0, AcousticPortalId(0)));

        while let Some(Reverse(entry)) = heap.pop() {
            if entry.cost_units > self.config.max_cost_units {
                break;
            }

            match entry.node {
                SearchNode::Listener => {
                    let final_lpf_hz = self.compute_diffraction_lpf_hz(
                        entry.total_attenuation_mdb,
                        entry.hop_count,
                        entry.diffraction_bend_bps_sum,
                    );
                    let virtual_pos_mm = entry.last_position_mm;
                    let direction =
                        safe_unit_direction_mm(query.listener_position_mm, virtual_pos_mm);
                    return AcousticPropagationSolution {
                        status: AcousticPropagationStatus::Propagated,
                        cost_units: entry.cost_units,
                        path_length_mm: entry.path_length_mm,
                        hop_count: entry.hop_count,
                        traversed_rooms: entry.room_path,
                        traversed_portals: entry.portal_path,
                        total_attenuation_mdb: entry.total_attenuation_mdb,
                        total_attenuation_db: entry.total_attenuation_mdb as f32 / 1_000.0,
                        transmission_gain: attenuation_mdb_to_linear_gain(
                            entry.total_attenuation_mdb,
                        ),
                        diffraction_lpf_hz: final_lpf_hz,
                        virtual_source_direction: direction,
                        virtual_source_position_mm: virtual_pos_mm,
                        solution_hash: [0u8; 32],
                    }
                    .finalized();
                }
                SearchNode::Room(room_id) => {
                    if let Some(&(best_cost, best_portal)) =
                        best_room_state.get(&(room_id, entry.hop_count))
                        && (entry.cost_units, entry.last_portal_id) > (best_cost, best_portal)
                    {
                        continue;
                    }

                    if room_id == query.listener_room {
                        let tail_dist_mm =
                            integer_distance_mm(entry.last_position_mm, query.listener_position_mm);
                        let tail_bend_bps = entry.prev_position_mm.map_or(0, |prev_pos| {
                            diffraction_bend_bps(
                                prev_pos,
                                entry.last_position_mm,
                                query.listener_position_mm,
                            )
                        });
                        let tail_bend_cost = (u64::from(tail_bend_bps)
                            * u64::from(self.config.diffraction_bend_cost_mm))
                            / u64::from(MAX_APERTURE_BPS);
                        let tail_bend_loss = ((u64::from(tail_bend_bps)
                            * u64::from(self.config.diffraction_bend_loss_mdb))
                            / u64::from(MAX_APERTURE_BPS))
                            as u32;
                        let tail_dist_loss = compute_distance_attenuation_mdb(
                            tail_dist_mm,
                            self.config.distance_attenuation_mdb_per_meter,
                        );
                        let final_cost = entry
                            .cost_units
                            .saturating_add(tail_dist_mm)
                            .saturating_add(tail_bend_cost);
                        if final_cost <= self.config.max_cost_units {
                            let final_attenuation = entry
                                .total_attenuation_mdb
                                .saturating_add(tail_dist_loss)
                                .saturating_add(tail_bend_loss)
                                .min(MAX_PORTAL_ATTENUATION_MDB);
                            heap.push(Reverse(DijkstraEntry {
                                cost_units: final_cost,
                                hop_count: entry.hop_count,
                                last_portal_id: entry.last_portal_id,
                                node: SearchNode::Listener,
                                portal_path: entry.portal_path,
                                room_path: entry.room_path,
                                path_length_mm: entry.path_length_mm.saturating_add(tail_dist_mm),
                                total_attenuation_mdb: final_attenuation,
                                diffraction_bend_bps_sum: entry
                                    .diffraction_bend_bps_sum
                                    .saturating_add(u64::from(tail_bend_bps)),
                                last_position_mm: entry.last_position_mm,
                                prev_position_mm: entry.prev_position_mm,
                            }));
                        }
                        continue;
                    }

                    if entry.hop_count >= self.config.max_hops {
                        continue;
                    }

                    let Some(portals) = adjacency.get(&room_id) else {
                        continue;
                    };
                    for &portal in portals {
                        let Some(next_room) = portal.destination_from(room_id) else {
                            continue;
                        };
                        if entry.room_path.contains(&next_room) {
                            continue;
                        }
                        let Some(next_room_spec) = self.rooms.get(&next_room) else {
                            continue;
                        };

                        let seg_dist_mm =
                            integer_distance_mm(entry.last_position_mm, portal.position_mm);
                        let portal_loss_mdb = portal.effective_transmission_loss_mdb();
                        let portal_cost_mm = (u64::from(portal_loss_mdb)
                            * u64::from(self.config.transmission_loss_cost_mm_per_db))
                            / 1_000;
                        let bend_bps = entry.prev_position_mm.map_or(0, |prev_pos| {
                            diffraction_bend_bps(
                                prev_pos,
                                entry.last_position_mm,
                                portal.position_mm,
                            )
                        });
                        let bend_cost_mm = (u64::from(bend_bps)
                            * u64::from(self.config.diffraction_bend_cost_mm))
                            / u64::from(MAX_APERTURE_BPS);
                        let bend_loss_mdb = ((u64::from(bend_bps)
                            * u64::from(self.config.diffraction_bend_loss_mdb))
                            / u64::from(MAX_APERTURE_BPS))
                            as u32;
                        let dist_loss_mdb = compute_distance_attenuation_mdb(
                            seg_dist_mm,
                            self.config.distance_attenuation_mdb_per_meter,
                        );
                        let next_room_loss_mdb = next_room_spec
                            .base_transmission_loss_mdb
                            .saturating_add(u32::from(next_room_spec.absorption_bps) / 10);

                        let next_cost = entry
                            .cost_units
                            .saturating_add(seg_dist_mm)
                            .saturating_add(portal_cost_mm)
                            .saturating_add(bend_cost_mm);
                        if next_cost > self.config.max_cost_units {
                            continue;
                        }
                        let next_hops = entry.hop_count.saturating_add(1);
                        let candidate_key = (next_cost, portal.id);
                        if let Some(&existing_key) = best_room_state.get(&(next_room, next_hops))
                            && candidate_key >= existing_key
                        {
                            continue;
                        }
                        best_room_state.insert((next_room, next_hops), candidate_key);

                        let next_attenuation = entry
                            .total_attenuation_mdb
                            .saturating_add(dist_loss_mdb)
                            .saturating_add(portal_loss_mdb)
                            .saturating_add(bend_loss_mdb)
                            .saturating_add(next_room_loss_mdb)
                            .min(MAX_PORTAL_ATTENUATION_MDB);

                        let mut next_portals = entry.portal_path.clone();
                        next_portals.push(portal.id);
                        let mut next_rooms = entry.room_path.clone();
                        next_rooms.push(next_room);

                        heap.push(Reverse(DijkstraEntry {
                            cost_units: next_cost,
                            hop_count: next_hops,
                            last_portal_id: portal.id,
                            node: SearchNode::Room(next_room),
                            portal_path: next_portals,
                            room_path: next_rooms,
                            path_length_mm: entry.path_length_mm.saturating_add(seg_dist_mm),
                            total_attenuation_mdb: next_attenuation,
                            diffraction_bend_bps_sum: entry
                                .diffraction_bend_bps_sum
                                .saturating_add(u64::from(bend_bps)),
                            last_position_mm: portal.position_mm,
                            prev_position_mm: Some(entry.last_position_mm),
                        }));
                    }
                }
            }
        }

        self.unreachable_solution(query.source_position_mm)
    }

    #[must_use]
    pub fn topology_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(ACOUSTIC_PORTAL_TOPOLOGY_HASH_DOMAIN);
        self.hash_config(&mut hasher);
        self.hash_topology(&mut hasher);
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(ACOUSTIC_PORTAL_GRAPH_HASH_DOMAIN);
        self.hash_config(&mut hasher);
        hasher.write_u64(self.current_tick);
        hasher.write_bool(self.graph_dirty_all);
        self.hash_topology(&mut hasher);

        hasher.write_u64(self.dirty_rooms.len() as u64);
        for room_id in &self.dirty_rooms {
            hasher.write_u64(room_id.0);
        }

        hasher.write_u64(self.path_cache.len() as u64);
        for (query, entry) in &self.path_cache {
            hasher.write_u64(query.source_room.0);
            for c in query.source_position_mm {
                hasher.write_i64(c);
            }
            hasher.write_u64(query.listener_room.0);
            for c in query.listener_position_mm {
                hasher.write_i64(c);
            }
            hasher.write_u64(entry.tick);
            hasher.write_bytes(&entry.solution.solution_hash);
        }

        hasher.write_u64(self.cache_hits);
        hasher.write_u64(self.cache_misses);
        hasher.write_u64(self.recomputations);
        hasher.finalize()
    }

    fn hash_config(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(u32::from(self.config.max_hops));
        hasher.write_u64(self.config.max_cost_units);
        hasher.write_u32(self.config.transmission_loss_cost_mm_per_db);
        hasher.write_u32(self.config.diffraction_bend_cost_mm);
        hasher.write_u32(self.config.diffraction_bend_loss_mdb);
        hasher.write_u32(self.config.distance_attenuation_mdb_per_meter);
        hasher.write_u32(self.config.diffraction_lpf_min_hz);
        hasher.write_u32(self.config.diffraction_lpf_max_hz);
        hasher.write_u32(self.config.disconnected_attenuation_mdb);
    }

    fn hash_topology(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.rooms.len() as u64);
        for room in self.rooms.values() {
            hasher.write_u64(room.id.0);
            hasher.write_u32(room.environment.tag());
            for c in room.center_mm {
                hasher.write_i64(c);
            }
            hasher.write_u32(u32::from(room.absorption_bps));
            hasher.write_u32(room.base_transmission_loss_mdb);
        }

        hasher.write_u64(self.portals.len() as u64);
        for portal in self.portals.values() {
            hasher.write_u64(portal.id.0);
            hasher.write_u64(portal.room_a.0);
            hasher.write_u64(portal.room_b.0);
            hasher.write_u32(portal.direction.tag());
            for c in portal.position_mm {
                hasher.write_i64(c);
            }
            hasher.write_u32(u32::from(portal.aperture_bps));
            hasher.write_u32(portal.closed_transmission_loss_mdb);
            hasher.write_u32(portal.open_diffraction_loss_mdb);
            hasher.write_bool(portal.block_when_closed);
        }
    }

    fn collect_affected_rooms(&self) -> BTreeSet<AcousticRoomId> {
        let mut adjacency: BTreeMap<AcousticRoomId, Vec<AcousticRoomId>> = BTreeMap::new();
        for portal in self.portals.values() {
            adjacency
                .entry(portal.room_a)
                .or_default()
                .push(portal.room_b);
            adjacency
                .entry(portal.room_b)
                .or_default()
                .push(portal.room_a);
        }

        let mut affected = BTreeSet::new();
        let mut queue: VecDeque<(AcousticRoomId, u8)> = VecDeque::new();
        for &room in &self.dirty_rooms {
            if affected.insert(room) {
                queue.push_back((room, 0));
            }
        }
        while let Some((room, depth)) = queue.pop_front() {
            if depth >= self.config.max_hops {
                continue;
            }
            if let Some(neighbors) = adjacency.get(&room) {
                for &neighbor in neighbors {
                    if affected.insert(neighbor) {
                        queue.push_back((neighbor, depth.saturating_add(1)));
                    }
                }
            }
        }
        affected
    }

    fn unreachable_solution(&self, source_position_mm: [i64; 3]) -> AcousticPropagationSolution {
        let attenuation_mdb = self.config.disconnected_attenuation_mdb;
        AcousticPropagationSolution {
            status: AcousticPropagationStatus::Unreachable,
            cost_units: u64::MAX,
            path_length_mm: 0,
            hop_count: 0,
            traversed_rooms: Vec::new(),
            traversed_portals: Vec::new(),
            total_attenuation_mdb: attenuation_mdb,
            total_attenuation_db: attenuation_mdb as f32 / 1_000.0,
            transmission_gain: 0.0,
            diffraction_lpf_hz: self.config.diffraction_lpf_min_hz as f32,
            virtual_source_direction: Vec3::ZERO,
            virtual_source_position_mm: source_position_mm,
            solution_hash: [0u8; 32],
        }
        .finalized()
    }

    fn compute_diffraction_lpf_hz(
        &self,
        total_attenuation_mdb: u32,
        hop_count: u8,
        diffraction_bend_bps_sum: u64,
    ) -> f32 {
        let attenuation_factor = ((u64::from(total_attenuation_mdb) * u64::from(MAX_APERTURE_BPS))
            / 48_000)
            .min(u64::from(MAX_APERTURE_BPS));
        let hop_factor = (u64::from(hop_count) * 750).min(4_000);
        let bend_factor = (diffraction_bend_bps_sum / 4).min(3_000);
        let combined_bps = attenuation_factor
            .saturating_add(hop_factor)
            .saturating_add(bend_factor)
            .min(u64::from(MAX_APERTURE_BPS));

        let min_hz = u64::from(self.config.diffraction_lpf_min_hz);
        let max_hz = u64::from(self.config.diffraction_lpf_max_hz);
        let span = max_hz.saturating_sub(min_hz);
        let cutoff_hz = max_hz.saturating_sub(
            (span * combined_bps + u64::from(MAX_APERTURE_BPS) / 2) / u64::from(MAX_APERTURE_BPS),
        );
        (cutoff_hz as f32).clamp(MIN_LPF_CUTOFF_HZ, MAX_LPF_CUTOFF_HZ)
    }
}

impl PieParticipant for AcousticPortalGraph {
    fn participant_name(&self) -> &'static str {
        "acoustic_portal_graph"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(AcousticPortalPieSnapshot {
            config: self.config,
            rooms: self.rooms.clone(),
            portals: self.portals.clone(),
            current_tick: self.current_tick,
            dirty_rooms: self.dirty_rooms.clone(),
            graph_dirty_all: self.graph_dirty_all,
            path_cache: self.path_cache.clone(),
            cache_hits: self.cache_hits,
            cache_misses: self.cache_misses,
            recomputations: self.recomputations,
        });
    }

    fn reset_pie_state(&mut self) {
        self.current_tick = 0;
        self.dirty_rooms.clear();
        self.graph_dirty_all = false;
        self.path_cache.clear();
        self.cache_hits = 0;
        self.cache_misses = 0;
        self.recomputations = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.rooms = snapshot.rooms;
            self.portals = snapshot.portals;
            self.current_tick = snapshot.current_tick;
            self.dirty_rooms = snapshot.dirty_rooms;
            self.graph_dirty_all = snapshot.graph_dirty_all;
            self.path_cache = snapshot.path_cache;
            self.cache_hits = snapshot.cache_hits;
            self.cache_misses = snapshot.cache_misses;
            self.recomputations = snapshot.recomputations;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[must_use]
pub fn quantize_vec3_to_mm(position: Vec3) -> [i64; 3] {
    [
        quantize_scalar_to_mm(position.x),
        quantize_scalar_to_mm(position.y),
        quantize_scalar_to_mm(position.z),
    ]
}

#[must_use]
pub fn quantize_scalar_to_mm(value: f32) -> i64 {
    if !value.is_finite() {
        return 0;
    }
    let clamped = value.clamp(-MAX_SAFE_COORDINATE_METERS, MAX_SAFE_COORDINATE_METERS);
    let scaled = f64::from(clamped) * f64::from(PORTAL_DISTANCE_UNIT_SCALE);
    let rounded = if scaled >= 0.0 {
        (scaled + 0.5) as i64
    } else {
        (scaled - 0.5) as i64
    };
    let limit_mm = (MAX_SAFE_COORDINATE_METERS as i64) * 1_000;
    rounded.clamp(-limit_mm, limit_mm)
}

#[must_use]
pub const fn sanitize_mm_coords(coords: [i64; 3]) -> [i64; 3] {
    let limit_mm = (MAX_SAFE_COORDINATE_METERS as i64) * 1_000;
    [
        clamp_i64(coords[0], -limit_mm, limit_mm),
        clamp_i64(coords[1], -limit_mm, limit_mm),
        clamp_i64(coords[2], -limit_mm, limit_mm),
    ]
}

const fn clamp_i64(value: i64, min: i64, max: i64) -> i64 {
    if value < min {
        min
    } else if value > max {
        max
    } else {
        value
    }
}

#[must_use]
pub const fn integer_distance_mm(a: [i64; 3], b: [i64; 3]) -> u64 {
    let dx = (a[0] as i128 - b[0] as i128).unsigned_abs();
    let dy = (a[1] as i128 - b[1] as i128).unsigned_abs();
    let dz = (a[2] as i128 - b[2] as i128).unsigned_abs();
    let sum_sq = dx
        .saturating_mul(dx)
        .saturating_add(dy.saturating_mul(dy))
        .saturating_add(dz.saturating_mul(dz));
    let root = isqrt_u128(sum_sq);
    if root > u64::MAX as u128 {
        u64::MAX
    } else {
        root as u64
    }
}

const fn isqrt_u128(value: u128) -> u128 {
    if value <= 1 {
        return value;
    }
    let shift = (128 - value.leading_zeros()).div_ceil(2);
    let mut x = 1u128 << shift;
    loop {
        let next = (x + value / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

#[must_use]
pub const fn compute_distance_attenuation_mdb(distance_mm: u64, mdb_per_meter: u32) -> u32 {
    let loss = distance_mm.saturating_mul(mdb_per_meter as u64) / 1_000;
    if loss > MAX_PORTAL_ATTENUATION_MDB as u64 {
        MAX_PORTAL_ATTENUATION_MDB
    } else {
        loss as u32
    }
}

#[must_use]
pub const fn diffraction_bend_bps(prev_mm: [i64; 3], pivot_mm: [i64; 3], next_mm: [i64; 3]) -> u16 {
    let v1x = pivot_mm[0] as i128 - prev_mm[0] as i128;
    let v1y = pivot_mm[1] as i128 - prev_mm[1] as i128;
    let v1z = pivot_mm[2] as i128 - prev_mm[2] as i128;

    let v2x = next_mm[0] as i128 - pivot_mm[0] as i128;
    let v2y = next_mm[1] as i128 - pivot_mm[1] as i128;
    let v2z = next_mm[2] as i128 - pivot_mm[2] as i128;

    let len1 = isqrt_u128(
        v1x.unsigned_abs()
            .saturating_mul(v1x.unsigned_abs())
            .saturating_add(v1y.unsigned_abs().saturating_mul(v1y.unsigned_abs()))
            .saturating_add(v1z.unsigned_abs().saturating_mul(v1z.unsigned_abs())),
    );
    let len2 = isqrt_u128(
        v2x.unsigned_abs()
            .saturating_mul(v2x.unsigned_abs())
            .saturating_add(v2y.unsigned_abs().saturating_mul(v2y.unsigned_abs()))
            .saturating_add(v2z.unsigned_abs().saturating_mul(v2z.unsigned_abs())),
    );
    let denom = len1.saturating_mul(len2);
    if denom == 0 {
        return 0;
    }

    let dot = v1x
        .saturating_mul(v2x)
        .saturating_add(v1y.saturating_mul(v2y))
        .saturating_add(v1z.saturating_mul(v2z));
    let denom_i = if denom > i128::MAX as u128 {
        i128::MAX
    } else {
        denom as i128
    };
    let clamped_dot = if dot > denom_i {
        denom_i
    } else if dot < -denom_i {
        -denom_i
    } else {
        dot
    };
    let one_minus_cos_num = (denom_i - clamped_dot).unsigned_abs();
    let bend = (one_minus_cos_num.saturating_mul(MAX_APERTURE_BPS as u128)) / (2 * denom);
    if bend > MAX_APERTURE_BPS as u128 {
        MAX_APERTURE_BPS
    } else {
        bend as u16
    }
}

#[must_use]
pub fn safe_unit_direction_mm(from_mm: [i64; 3], to_mm: [i64; 3]) -> Vec3 {
    let dx = (to_mm[0] as i128 - from_mm[0] as i128) as f64;
    let dy = (to_mm[1] as i128 - from_mm[1] as i128) as f64;
    let dz = (to_mm[2] as i128 - from_mm[2] as i128) as f64;
    let len_sq = dx * dx + dy * dy + dz * dz;
    if !len_sq.is_finite() || len_sq <= 0.0 {
        return Vec3::ZERO;
    }
    let len = len_sq.sqrt();
    if !len.is_finite() || len <= 0.0 {
        return Vec3::ZERO;
    }
    let x = (dx / len) as f32;
    let y = (dy / len) as f32;
    let z = (dz / len) as f32;
    if x.is_finite() && y.is_finite() && z.is_finite() {
        Vec3::new(x, y, z)
    } else {
        Vec3::ZERO
    }
}

#[must_use]
pub fn attenuation_mdb_to_linear_gain(attenuation_mdb: u32) -> f32 {
    if attenuation_mdb == 0 {
        return 1.0;
    }
    if attenuation_mdb >= MAX_PORTAL_ATTENUATION_MDB {
        return 0.0;
    }
    let db = f64::from(attenuation_mdb) / 1_000.0;
    let gain = 10.0_f64.powf(-db / 20.0) as f32;
    if gain.is_finite() {
        gain.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AcousticPortalConfig, AcousticPortalDirection, AcousticPortalGraph, AcousticPortalId,
        AcousticPortalSpec, AcousticPropagationQuery, AcousticPropagationStatus,
        AcousticRoomEnvironment, AcousticRoomId, AcousticRoomSpec, MAX_APERTURE_BPS,
        diffraction_bend_bps, integer_distance_mm, quantize_vec3_to_mm,
    };
    use unbound_engine_core::{PieParticipant, Vec3};

    #[test]
    fn quantize_and_integer_distance_handle_nan_inf_safely() {
        let q = quantize_vec3_to_mm(Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY));
        assert_eq!(q, [0, 0, 0]);
        assert_eq!(integer_distance_mm([0, 0, 0], [3_000, 4_000, 0]), 5_000);
        assert_eq!(
            diffraction_bend_bps([0, 0, 0], [1_000, 0, 0], [2_000, 0, 0]),
            0
        );
        assert_eq!(
            diffraction_bend_bps([0, 0, 0], [1_000, 0, 0], [1_000, 1_000, 0]),
            5_000
        );
        assert_eq!(
            diffraction_bend_bps([0, 0, 0], [1_000, 0, 0], [0, 0, 0]),
            MAX_APERTURE_BPS
        );
    }

    #[test]
    fn dijkstra_tie_breaks_by_cost_hop_and_portal_id() {
        let mut graph = AcousticPortalGraph::default();
        let r1 = AcousticRoomId::new(1);
        let r2 = AcousticRoomId::new(2);
        graph.register_room(AcousticRoomSpec::from_vec3(
            r1,
            AcousticRoomEnvironment::Indoor,
            Vec3::new(0.0, 0.0, 0.0),
            0,
            0,
        ));
        graph.register_room(AcousticRoomSpec::from_vec3(
            r2,
            AcousticRoomEnvironment::Indoor,
            Vec3::new(10.0, 0.0, 0.0),
            0,
            0,
        ));
        graph.register_portal(AcousticPortalSpec::from_vec3(
            AcousticPortalId::new(20),
            r1,
            r2,
            AcousticPortalDirection::Bidirectional,
            Vec3::new(5.0, 2.0, 0.0),
            MAX_APERTURE_BPS,
        ));
        graph.register_portal(AcousticPortalSpec::from_vec3(
            AcousticPortalId::new(10),
            r1,
            r2,
            AcousticPortalDirection::Bidirectional,
            Vec3::new(5.0, -2.0, 0.0),
            MAX_APERTURE_BPS,
        ));

        let query = AcousticPropagationQuery::from_vec3(
            r1,
            Vec3::new(0.0, 0.0, 0.0),
            r2,
            Vec3::new(10.0, 0.0, 0.0),
        );
        let solution = graph.solve(query);
        assert_eq!(solution.status, AcousticPropagationStatus::Propagated);
        assert_eq!(solution.hop_count, 1);
        assert_eq!(solution.traversed_portals, vec![AcousticPortalId::new(10)]);
    }

    #[test]
    fn one_way_portal_and_closed_portal_degrade_safely() {
        let mut graph = AcousticPortalGraph::default();
        let r1 = AcousticRoomId::new(1);
        let r2 = AcousticRoomId::new(2);
        graph.register_room(AcousticRoomSpec::from_vec3(
            r1,
            AcousticRoomEnvironment::Indoor,
            Vec3::ZERO,
            0,
            0,
        ));
        graph.register_room(AcousticRoomSpec::from_vec3(
            r2,
            AcousticRoomEnvironment::Outdoor,
            Vec3::new(10.0, 0.0, 0.0),
            0,
            0,
        ));
        graph.register_portal(
            AcousticPortalSpec::from_vec3(
                AcousticPortalId::new(7),
                r1,
                r2,
                AcousticPortalDirection::OneWay,
                Vec3::new(5.0, 0.0, 0.0),
                MAX_APERTURE_BPS,
            )
            .with_block_when_closed(true),
        );

        let forward = graph.solve(AcousticPropagationQuery::from_vec3(
            r1,
            Vec3::ZERO,
            r2,
            Vec3::new(10.0, 0.0, 0.0),
        ));
        assert_eq!(forward.status, AcousticPropagationStatus::Propagated);

        let reverse = graph.solve(AcousticPropagationQuery::from_vec3(
            r2,
            Vec3::new(10.0, 0.0, 0.0),
            r1,
            Vec3::ZERO,
        ));
        assert_eq!(reverse.status, AcousticPropagationStatus::Unreachable);

        assert!(graph.set_portal_aperture(AcousticPortalId::new(7), 0));
        let blocked = graph.solve(AcousticPropagationQuery::from_vec3(
            r1,
            Vec3::ZERO,
            r2,
            Vec3::new(10.0, 0.0, 0.0),
        ));
        assert_eq!(blocked.status, AcousticPropagationStatus::Unreachable);
        assert_eq!(blocked.transmission_gain, 0.0);
    }

    #[test]
    fn cycle_and_hop_limit_prevent_infinite_loop() {
        let config = AcousticPortalConfig {
            max_hops: 2,
            ..AcousticPortalConfig::default()
        };
        let mut graph = AcousticPortalGraph::new(config);
        for id in 1..=4 {
            graph.register_room(AcousticRoomSpec::from_vec3(
                AcousticRoomId::new(id),
                AcousticRoomEnvironment::Indoor,
                Vec3::new(id as f32 * 5.0, 0.0, 0.0),
                0,
                0,
            ));
        }
        graph.register_portal(AcousticPortalSpec::from_vec3(
            AcousticPortalId::new(1),
            AcousticRoomId::new(1),
            AcousticRoomId::new(2),
            AcousticPortalDirection::Bidirectional,
            Vec3::new(7.5, 0.0, 0.0),
            MAX_APERTURE_BPS,
        ));
        graph.register_portal(AcousticPortalSpec::from_vec3(
            AcousticPortalId::new(2),
            AcousticRoomId::new(2),
            AcousticRoomId::new(3),
            AcousticPortalDirection::Bidirectional,
            Vec3::new(12.5, 0.0, 0.0),
            MAX_APERTURE_BPS,
        ));
        graph.register_portal(AcousticPortalSpec::from_vec3(
            AcousticPortalId::new(3),
            AcousticRoomId::new(3),
            AcousticRoomId::new(1),
            AcousticPortalDirection::Bidirectional,
            Vec3::new(10.0, 4.0, 0.0),
            MAX_APERTURE_BPS,
        ));
        graph.register_portal(AcousticPortalSpec::from_vec3(
            AcousticPortalId::new(4),
            AcousticRoomId::new(3),
            AcousticRoomId::new(4),
            AcousticPortalDirection::Bidirectional,
            Vec3::new(17.5, 0.0, 0.0),
            MAX_APERTURE_BPS,
        ));

        let reachable_two_hops = graph.solve(AcousticPropagationQuery::from_vec3(
            AcousticRoomId::new(1),
            Vec3::new(5.0, 0.0, 0.0),
            AcousticRoomId::new(4),
            Vec3::new(20.0, 0.0, 0.0),
        ));
        assert_eq!(
            reachable_two_hops.status,
            AcousticPropagationStatus::Propagated
        );
        assert_eq!(reachable_two_hops.hop_count, 2);

        graph.set_config(AcousticPortalConfig {
            max_hops: 1,
            ..AcousticPortalConfig::default()
        });
        let blocked_by_hops = graph.solve(AcousticPropagationQuery::from_vec3(
            AcousticRoomId::new(1),
            Vec3::new(5.0, 0.0, 0.0),
            AcousticRoomId::new(4),
            Vec3::new(20.0, 0.0, 0.0),
        ));
        assert_eq!(
            blocked_by_hops.status,
            AcousticPropagationStatus::Unreachable
        );
    }

    #[test]
    fn pie_participant_roundtrip_restores_exact_state_hash() {
        let mut graph = AcousticPortalGraph::default();
        let r1 = AcousticRoomId::new(1);
        let r2 = AcousticRoomId::new(2);
        let p1 = AcousticPortalId::new(100);
        graph.register_room(AcousticRoomSpec::from_vec3(
            r1,
            AcousticRoomEnvironment::Indoor,
            Vec3::ZERO,
            500,
            0,
        ));
        graph.register_room(AcousticRoomSpec::from_vec3(
            r2,
            AcousticRoomEnvironment::Indoor,
            Vec3::new(8.0, 0.0, 0.0),
            500,
            0,
        ));
        graph.register_portal(AcousticPortalSpec::from_vec3(
            p1,
            r1,
            r2,
            AcousticPortalDirection::Bidirectional,
            Vec3::new(4.0, 0.0, 0.0),
            8_000,
        ));

        let before_hash = PieParticipant::state_hash(&graph);
        graph.capture_pie_snapshot();

        graph.begin_tick(5);
        assert!(graph.set_portal_aperture(p1, 1_000));
        let _ = graph.solve(AcousticPropagationQuery::from_vec3(
            r1,
            Vec3::ZERO,
            r2,
            Vec3::new(8.0, 0.0, 0.0),
        ));
        assert_ne!(PieParticipant::state_hash(&graph), before_hash);

        graph.reset_pie_state();
        graph.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&graph), before_hash);
        assert_eq!(graph.portal(p1).map(|p| p.aperture_bps), Some(8_000));
        assert_eq!(graph.cache_stats().cached_entries, 0);
    }
}

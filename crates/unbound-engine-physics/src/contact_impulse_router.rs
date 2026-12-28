use crate::materials::PhysicsMaterialId;
use glam::Vec3;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use unbound_engine_core::{Blake3Hasher, Entity, PieParticipant, hash_to_hex};

pub const IMPULSE_QUANTIZATION_SCALE: f64 = 1_000_000.0;
pub const SPEED_QUANTIZATION_SCALE: f64 = 1_000_000.0;
pub const DEFAULT_MAX_EVENTS_PER_TICK: usize = 256;

const CONTACT_BATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-physics:e1-contact-impulse-router:batch-events:v1";
const ROUTER_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-physics:e1-contact-impulse-router:router-state:v1";
const CUMULATIVE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-physics:e1-contact-impulse-router:cumulative-stream:v1";

const NORMAL_EPSILON_SQ: f32 = 1.0e-12;
const MAX_FINITE_SCALAR: f32 = 1.0e9;

#[must_use]
fn canonical_zero_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

#[must_use]
fn sanitize_non_negative_f32(value: f32) -> (f32, bool) {
    if !value.is_finite() || value < 0.0 {
        (0.0, true)
    } else if value > MAX_FINITE_SCALAR {
        (MAX_FINITE_SCALAR, true)
    } else {
        (canonical_zero_f32(value), false)
    }
}

#[must_use]
fn sanitize_vec3_finite(value: Vec3) -> (Vec3, bool) {
    let mut sanitized = false;
    let x = if value.x.is_finite() {
        canonical_zero_f32(value.x)
    } else {
        sanitized = true;
        0.0
    };
    let y = if value.y.is_finite() {
        canonical_zero_f32(value.y)
    } else {
        sanitized = true;
        0.0
    };
    let z = if value.z.is_finite() {
        canonical_zero_f32(value.z)
    } else {
        sanitized = true;
        0.0
    };
    (Vec3::new(x, y, z), sanitized)
}

#[must_use]
fn sanitize_normal(value: Vec3) -> (Vec3, bool) {
    let (clean, had_non_finite) = sanitize_vec3_finite(value);
    let len_sq = clean.length_squared();
    if !len_sq.is_finite() || len_sq <= NORMAL_EPSILON_SQ {
        return (Vec3::Y, true);
    }
    let inv_len = 1.0 / len_sq.sqrt();
    let unit = clean * inv_len;
    if unit.is_finite() {
        (
            Vec3::new(
                canonical_zero_f32(unit.x),
                canonical_zero_f32(unit.y),
                canonical_zero_f32(unit.z),
            ),
            had_non_finite,
        )
    } else {
        (Vec3::Y, true)
    }
}

#[must_use]
pub fn quantize_impulse(impulse: f32) -> u64 {
    if !impulse.is_finite() || impulse <= 0.0 {
        return 0;
    }
    let scaled = f64::from(impulse) * IMPULSE_QUANTIZATION_SCALE;
    if !scaled.is_finite() || scaled >= (u64::MAX as f64) {
        u64::MAX
    } else {
        scaled.round() as u64
    }
}

#[must_use]
pub fn quantize_speed(speed: f32) -> u64 {
    if !speed.is_finite() || speed <= 0.0 {
        return 0;
    }
    let scaled = f64::from(speed) * SPEED_QUANTIZATION_SCALE;
    if !scaled.is_finite() || scaled >= (u64::MAX as f64) {
        u64::MAX
    } else {
        scaled.round() as u64
    }
}

#[must_use]
fn quantize_signed_coord(value: f32) -> i64 {
    if !value.is_finite() {
        return 0;
    }
    let scaled = f64::from(value) * 1000.0;
    if !scaled.is_finite() {
        0
    } else {
        scaled.clamp(i64::MIN as f64, i64::MAX as f64).round() as i64
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct ContactPairKey {
    entity_a: u64,
    entity_b: u64,
}

impl ContactPairKey {
    #[must_use]
    pub const fn new(a: u64, b: u64) -> Self {
        if a <= b {
            Self {
                entity_a: a,
                entity_b: b,
            }
        } else {
            Self {
                entity_a: b,
                entity_b: a,
            }
        }
    }

    #[must_use]
    pub fn from_entities(a: Entity, b: Entity) -> Self {
        Self::new(a.to_bits().get(), b.to_bits().get())
    }

    #[must_use]
    pub const fn entity_a(self) -> u64 {
        self.entity_a
    }

    #[must_use]
    pub const fn entity_b(self) -> u64 {
        self.entity_b
    }

    #[must_use]
    pub const fn as_tuple(self) -> (u64, u64) {
        (self.entity_a, self.entity_b)
    }

    #[must_use]
    pub const fn is_self_contact(self) -> bool {
        self.entity_a == self.entity_b
    }

    fn write_to_hasher(self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.entity_a);
        hasher.write_u64(self.entity_b);
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct MaterialPairKey {
    material_a: PhysicsMaterialId,
    material_b: PhysicsMaterialId,
}

impl MaterialPairKey {
    #[must_use]
    pub const fn new(a: PhysicsMaterialId, b: PhysicsMaterialId) -> Self {
        if a.raw() <= b.raw() {
            Self {
                material_a: a,
                material_b: b,
            }
        } else {
            Self {
                material_a: b,
                material_b: a,
            }
        }
    }

    #[must_use]
    pub const fn material_a(self) -> PhysicsMaterialId {
        self.material_a
    }

    #[must_use]
    pub const fn material_b(self) -> PhysicsMaterialId {
        self.material_b
    }

    fn write_to_hasher(self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.material_a.raw());
        hasher.write_u32(self.material_b.raw());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ContactPhase {
    Enter,
    Stay,
    Exit,
}

impl ContactPhase {
    #[must_use]
    pub const fn discriminant(self) -> u8 {
        match self {
            Self::Enter => 1,
            Self::Stay => 2,
            Self::Exit => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ContactMotionKind {
    Impact,
    Scrape,
    Roll,
}

impl ContactMotionKind {
    #[must_use]
    pub const fn discriminant(self) -> u8 {
        match self {
            Self::Impact => 1,
            Self::Scrape => 2,
            Self::Roll => 3,
        }
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ContactSeverity {
    #[default]
    Minor,
    Moderate,
    Heavy,
    Critical,
}

impl ContactSeverity {
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Minor => 1,
            Self::Moderate => 2,
            Self::Heavy => 3,
            Self::Critical => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MaterialPairRule {
    pub enabled: bool,
    pub min_impact_impulse: f32,
    pub min_scrape_speed: f32,
    pub min_roll_speed: f32,
    pub moderate_impulse_threshold: f32,
    pub heavy_impulse_threshold: f32,
    pub critical_impulse_threshold: f32,
    pub cooldown_ticks_override: Option<u64>,
    pub emit_exit_events: bool,
    pub route_tag: u32,
}

impl Default for MaterialPairRule {
    fn default() -> Self {
        Self {
            enabled: true,
            min_impact_impulse: 1.0,
            min_scrape_speed: 0.5,
            min_roll_speed: 0.25,
            moderate_impulse_threshold: 5.0,
            heavy_impulse_threshold: 15.0,
            critical_impulse_threshold: 40.0,
            cooldown_ticks_override: None,
            emit_exit_events: true,
            route_tag: 0,
        }
    }
}

impl MaterialPairRule {
    #[must_use]
    pub fn sanitized(self) -> Self {
        let (min_impact_impulse, _) = sanitize_non_negative_f32(self.min_impact_impulse);
        let (min_scrape_speed, _) = sanitize_non_negative_f32(self.min_scrape_speed);
        let (min_roll_speed, _) = sanitize_non_negative_f32(self.min_roll_speed);
        let (moderate_raw, _) = sanitize_non_negative_f32(self.moderate_impulse_threshold);
        let (heavy_raw, _) = sanitize_non_negative_f32(self.heavy_impulse_threshold);
        let (critical_raw, _) = sanitize_non_negative_f32(self.critical_impulse_threshold);

        let moderate_impulse_threshold = moderate_raw.max(min_impact_impulse);
        let heavy_impulse_threshold = heavy_raw.max(moderate_impulse_threshold);
        let critical_impulse_threshold = critical_raw.max(heavy_impulse_threshold);

        Self {
            enabled: self.enabled,
            min_impact_impulse,
            min_scrape_speed,
            min_roll_speed,
            moderate_impulse_threshold,
            heavy_impulse_threshold,
            critical_impulse_threshold,
            cooldown_ticks_override: self.cooldown_ticks_override,
            emit_exit_events: self.emit_exit_events,
            route_tag: self.route_tag,
        }
    }

    #[must_use]
    pub fn classify_motion(
        &self,
        normal_impulse: f32,
        tangent_slip_speed: f32,
        roll_speed: f32,
    ) -> Option<ContactMotionKind> {
        let meets_impact = normal_impulse > 0.0 && normal_impulse >= self.min_impact_impulse;
        if meets_impact {
            return Some(ContactMotionKind::Impact);
        }
        let meets_scrape = tangent_slip_speed > 0.0 && tangent_slip_speed >= self.min_scrape_speed;
        if meets_scrape {
            return Some(ContactMotionKind::Scrape);
        }
        let meets_roll = roll_speed > 0.0 && roll_speed >= self.min_roll_speed;
        if meets_roll {
            return Some(ContactMotionKind::Roll);
        }
        None
    }

    #[must_use]
    pub fn classify_severity(
        &self,
        motion_kind: ContactMotionKind,
        normal_impulse: f32,
        tangent_slip_speed: f32,
        roll_speed: f32,
    ) -> ContactSeverity {
        let intensity = match motion_kind {
            ContactMotionKind::Impact => normal_impulse,
            ContactMotionKind::Scrape => normal_impulse.max(tangent_slip_speed),
            ContactMotionKind::Roll => normal_impulse.max(roll_speed),
        };
        if intensity >= self.critical_impulse_threshold && self.critical_impulse_threshold > 0.0 {
            ContactSeverity::Critical
        } else if intensity >= self.heavy_impulse_threshold && self.heavy_impulse_threshold > 0.0 {
            ContactSeverity::Heavy
        } else if intensity >= self.moderate_impulse_threshold
            && self.moderate_impulse_threshold > 0.0
        {
            ContactSeverity::Moderate
        } else {
            ContactSeverity::Minor
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bool(self.enabled);
        hasher.write_f32(self.min_impact_impulse);
        hasher.write_f32(self.min_scrape_speed);
        hasher.write_f32(self.min_roll_speed);
        hasher.write_f32(self.moderate_impulse_threshold);
        hasher.write_f32(self.heavy_impulse_threshold);
        hasher.write_f32(self.critical_impulse_threshold);
        hasher.write_bool(self.cooldown_ticks_override.is_some());
        hasher.write_u64(self.cooldown_ticks_override.unwrap_or(0));
        hasher.write_bool(self.emit_exit_events);
        hasher.write_u32(self.route_tag);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ContactImpulseRouterConfig {
    pub default_rule: MaterialPairRule,
    pub cooldown_ticks: u64,
    pub max_events_per_tick: usize,
    pub ignore_self_contacts: bool,
}

impl Default for ContactImpulseRouterConfig {
    fn default() -> Self {
        Self {
            default_rule: MaterialPairRule::default(),
            cooldown_ticks: 0,
            max_events_per_tick: DEFAULT_MAX_EVENTS_PER_TICK,
            ignore_self_contacts: true,
        }
    }
}

impl ContactImpulseRouterConfig {
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            default_rule: self.default_rule.sanitized(),
            cooldown_ticks: self.cooldown_ticks,
            max_events_per_tick: self.max_events_per_tick,
            ignore_self_contacts: self.ignore_self_contacts,
        }
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        self.default_rule.write_to_hasher(hasher);
        hasher.write_u64(self.cooldown_ticks);
        hasher.write_u64(self.max_events_per_tick as u64);
        hasher.write_bool(self.ignore_self_contacts);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RawContactSample {
    pub entity_a: u64,
    pub entity_b: u64,
    pub material_a: PhysicsMaterialId,
    pub material_b: PhysicsMaterialId,
    pub normal_impulse: f32,
    pub tangent_slip_speed: f32,
    pub roll_speed: f32,
    pub contact_point: Vec3,
    pub contact_normal: Vec3,
}

impl RawContactSample {
    #[must_use]
    pub const fn new(
        entity_a: u64,
        entity_b: u64,
        material_a: PhysicsMaterialId,
        material_b: PhysicsMaterialId,
    ) -> Self {
        Self {
            entity_a,
            entity_b,
            material_a,
            material_b,
            normal_impulse: 0.0,
            tangent_slip_speed: 0.0,
            roll_speed: 0.0,
            contact_point: Vec3::ZERO,
            contact_normal: Vec3::Y,
        }
    }

    #[must_use]
    pub fn from_entities(
        entity_a: Entity,
        entity_b: Entity,
        material_a: PhysicsMaterialId,
        material_b: PhysicsMaterialId,
    ) -> Self {
        Self::new(
            entity_a.to_bits().get(),
            entity_b.to_bits().get(),
            material_a,
            material_b,
        )
    }

    #[must_use]
    pub const fn with_normal_impulse(mut self, normal_impulse: f32) -> Self {
        self.normal_impulse = normal_impulse;
        self
    }

    #[must_use]
    pub const fn with_tangent_slip_speed(mut self, tangent_slip_speed: f32) -> Self {
        self.tangent_slip_speed = tangent_slip_speed;
        self
    }

    #[must_use]
    pub const fn with_roll_speed(mut self, roll_speed: f32) -> Self {
        self.roll_speed = roll_speed;
        self
    }

    #[must_use]
    pub const fn with_contact_point(mut self, contact_point: Vec3) -> Self {
        self.contact_point = contact_point;
        self
    }

    #[must_use]
    pub const fn with_contact_normal(mut self, contact_normal: Vec3) -> Self {
        self.contact_normal = contact_normal;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RoutedContactEvent {
    pub tick: u64,
    pub pair_key: ContactPairKey,
    pub material_pair: MaterialPairKey,
    pub phase: ContactPhase,
    pub motion_kind: ContactMotionKind,
    pub severity: ContactSeverity,
    pub severity_rank: u8,
    pub normal_impulse: f32,
    pub impulse_quantized: u64,
    pub tangent_slip_speed: f32,
    pub slip_speed_quantized: u64,
    pub roll_speed: f32,
    pub roll_speed_quantized: u64,
    pub contact_point: Vec3,
    pub contact_normal: Vec3,
    pub route_tag: u32,
}

impl RoutedContactEvent {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick);
        self.pair_key.write_to_hasher(hasher);
        self.material_pair.write_to_hasher(hasher);
        hasher.write_bytes(&[self.phase.discriminant()]);
        hasher.write_bytes(&[self.motion_kind.discriminant()]);
        hasher.write_bytes(&[self.severity.rank()]);
        hasher.write_bytes(&[self.severity_rank]);
        hasher.write_f32(self.normal_impulse);
        hasher.write_u64(self.impulse_quantized);
        hasher.write_f32(self.tangent_slip_speed);
        hasher.write_u64(self.slip_speed_quantized);
        hasher.write_f32(self.roll_speed);
        hasher.write_u64(self.roll_speed_quantized);
        hasher.write_vec3(self.contact_point);
        hasher.write_vec3(self.contact_normal);
        hasher.write_u32(self.route_tag);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContactTickReport {
    pub tick: u64,
    pub events: Vec<RoutedContactEvent>,
    pub active_pair_count: usize,
    pub sanitized_sample_count: usize,
    pub ignored_self_contact_count: usize,
    pub filtered_by_material_rule_count: usize,
    pub filtered_by_threshold_count: usize,
    pub suppressed_by_cooldown_count: usize,
    pub dropped_by_budget_count: usize,
    pub batch_digest: [u8; 32],
    pub state_hash: [u8; 32],
}

impl ContactTickReport {
    #[must_use]
    pub fn batch_digest_hex(&self) -> String {
        hash_to_hex(&self.batch_digest)
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
struct ActiveContactRecord {
    material_pair: MaterialPairKey,
    entered_tick: u64,
    last_seen_tick: u64,
    last_motion_kind: ContactMotionKind,
    contact_point: Vec3,
    contact_normal: Vec3,
    route_tag: u32,
}

impl ActiveContactRecord {
    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        self.material_pair.write_to_hasher(hasher);
        hasher.write_u64(self.entered_tick);
        hasher.write_u64(self.last_seen_tick);
        hasher.write_bytes(&[self.last_motion_kind.discriminant()]);
        hasher.write_vec3(self.contact_point);
        hasher.write_vec3(self.contact_normal);
        hasher.write_u32(self.route_tag);
    }
}

#[derive(Debug, Clone, Copy)]
struct SanitizedSample {
    material_pair: MaterialPairKey,
    normal_impulse: f32,
    impulse_quantized: u64,
    tangent_slip_speed: f32,
    slip_speed_quantized: u64,
    roll_speed: f32,
    roll_speed_quantized: u64,
    contact_point: Vec3,
    contact_normal: Vec3,
    tie_key: (u64, u64, u64, MaterialPairKey, [i64; 3], [i64; 3]),
}

impl SanitizedSample {
    fn from_raw(raw: &RawContactSample) -> (ContactPairKey, Self, bool) {
        let swapped = raw.entity_a > raw.entity_b;
        let pair_key = ContactPairKey::new(raw.entity_a, raw.entity_b);
        let material_pair = MaterialPairKey::new(raw.material_a, raw.material_b);

        let (normal_impulse, imp_san) = sanitize_non_negative_f32(raw.normal_impulse);
        let (tangent_slip_speed, slip_san) = sanitize_non_negative_f32(raw.tangent_slip_speed);
        let (roll_speed, roll_san) = sanitize_non_negative_f32(raw.roll_speed);
        let (contact_point, pt_san) = sanitize_vec3_finite(raw.contact_point);
        let oriented_normal = if swapped {
            -raw.contact_normal
        } else {
            raw.contact_normal
        };
        let (contact_normal, norm_san) = sanitize_normal(oriented_normal);

        let impulse_quantized = quantize_impulse(normal_impulse);
        let slip_speed_quantized = quantize_speed(tangent_slip_speed);
        let roll_speed_quantized = quantize_speed(roll_speed);

        let point_q = [
            quantize_signed_coord(contact_point.x),
            quantize_signed_coord(contact_point.y),
            quantize_signed_coord(contact_point.z),
        ];
        let normal_q = [
            quantize_signed_coord(contact_normal.x),
            quantize_signed_coord(contact_normal.y),
            quantize_signed_coord(contact_normal.z),
        ];

        let sanitized = Self {
            material_pair,
            normal_impulse,
            impulse_quantized,
            tangent_slip_speed,
            slip_speed_quantized,
            roll_speed,
            roll_speed_quantized,
            contact_point,
            contact_normal,
            tie_key: (
                impulse_quantized,
                slip_speed_quantized,
                roll_speed_quantized,
                material_pair,
                point_q,
                normal_q,
            ),
        };
        let had_sanitization = imp_san || slip_san || roll_san || pt_san || norm_san;
        (pair_key, sanitized, had_sanitization)
    }

    fn merge(&mut self, incoming: Self) {
        if incoming.impulse_quantized > self.impulse_quantized {
            self.normal_impulse = incoming.normal_impulse;
            self.impulse_quantized = incoming.impulse_quantized;
        }
        if incoming.slip_speed_quantized > self.slip_speed_quantized {
            self.tangent_slip_speed = incoming.tangent_slip_speed;
            self.slip_speed_quantized = incoming.slip_speed_quantized;
        }
        if incoming.roll_speed_quantized > self.roll_speed_quantized {
            self.roll_speed = incoming.roll_speed;
            self.roll_speed_quantized = incoming.roll_speed_quantized;
        }
        if incoming.tie_key > self.tie_key {
            self.material_pair = incoming.material_pair;
            self.contact_point = incoming.contact_point;
            self.contact_normal = incoming.contact_normal;
            self.tie_key = incoming.tie_key;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct RouterPieSnapshot {
    config: ContactImpulseRouterConfig,
    material_rules: BTreeMap<MaterialPairKey, MaterialPairRule>,
    active_contacts: BTreeMap<ContactPairKey, ActiveContactRecord>,
    cooldown_until_tick: BTreeMap<ContactPairKey, u64>,
    pending_events: Vec<RoutedContactEvent>,
    current_tick: u64,
    last_batch_digest: [u8; 32],
    cumulative_digest: [u8; 32],
    total_emitted_events: u64,
    total_dropped_by_budget: u64,
    total_suppressed_by_cooldown: u64,
    total_sanitized_samples: u64,
}

#[derive(Debug, Clone)]
pub struct ContactImpulseRouter {
    initial_config: ContactImpulseRouterConfig,
    config: ContactImpulseRouterConfig,
    material_rules: BTreeMap<MaterialPairKey, MaterialPairRule>,
    active_contacts: BTreeMap<ContactPairKey, ActiveContactRecord>,
    cooldown_until_tick: BTreeMap<ContactPairKey, u64>,
    pending_events: Vec<RoutedContactEvent>,
    current_tick: u64,
    last_batch_digest: [u8; 32],
    cumulative_digest: [u8; 32],
    total_emitted_events: u64,
    total_dropped_by_budget: u64,
    total_suppressed_by_cooldown: u64,
    total_sanitized_samples: u64,
    pie_snapshot: Option<RouterPieSnapshot>,
}

impl Default for ContactImpulseRouter {
    fn default() -> Self {
        Self::new(ContactImpulseRouterConfig::default())
    }
}

impl ContactImpulseRouter {
    #[must_use]
    pub fn new(config: ContactImpulseRouterConfig) -> Self {
        let sanitized_config = config.sanitized();
        Self {
            initial_config: sanitized_config,
            config: sanitized_config,
            material_rules: BTreeMap::new(),
            active_contacts: BTreeMap::new(),
            cooldown_until_tick: BTreeMap::new(),
            pending_events: Vec::new(),
            current_tick: 0,
            last_batch_digest: digest_routed_contact_events(&[]),
            cumulative_digest: initial_cumulative_digest(),
            total_emitted_events: 0,
            total_dropped_by_budget: 0,
            total_suppressed_by_cooldown: 0,
            total_sanitized_samples: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> ContactImpulseRouterConfig {
        self.config
    }

    pub fn set_config(&mut self, config: ContactImpulseRouterConfig) {
        self.config = config.sanitized();
    }

    pub fn set_material_pair_rule(
        &mut self,
        material_a: PhysicsMaterialId,
        material_b: PhysicsMaterialId,
        rule: MaterialPairRule,
    ) -> Option<MaterialPairRule> {
        let key = MaterialPairKey::new(material_a, material_b);
        self.material_rules.insert(key, rule.sanitized())
    }

    pub fn remove_material_pair_rule(
        &mut self,
        material_a: PhysicsMaterialId,
        material_b: PhysicsMaterialId,
    ) -> Option<MaterialPairRule> {
        let key = MaterialPairKey::new(material_a, material_b);
        self.material_rules.remove(&key)
    }

    #[must_use]
    pub fn rule_for_materials(
        &self,
        material_a: PhysicsMaterialId,
        material_b: PhysicsMaterialId,
    ) -> MaterialPairRule {
        let key = MaterialPairKey::new(material_a, material_b);
        self.material_rules
            .get(&key)
            .copied()
            .unwrap_or(self.config.default_rule)
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub fn active_contact_count(&self) -> usize {
        self.active_contacts.len()
    }

    #[must_use]
    pub fn is_pair_active(&self, pair: ContactPairKey) -> bool {
        self.active_contacts.contains_key(&pair)
    }

    #[must_use]
    pub fn active_cooldown_count(&self) -> usize {
        self.cooldown_until_tick.len()
    }

    #[must_use]
    pub fn cooldown_until(&self, pair: ContactPairKey) -> Option<u64> {
        self.cooldown_until_tick.get(&pair).copied()
    }

    #[must_use]
    pub fn pending_events(&self) -> &[RoutedContactEvent] {
        &self.pending_events
    }

    pub fn drain_pending_events(&mut self) -> Vec<RoutedContactEvent> {
        std::mem::take(&mut self.pending_events)
    }

    #[must_use]
    pub const fn last_batch_digest(&self) -> [u8; 32] {
        self.last_batch_digest
    }

    #[must_use]
    pub const fn cumulative_digest(&self) -> [u8; 32] {
        self.cumulative_digest
    }

    #[must_use]
    pub const fn total_emitted_events(&self) -> u64 {
        self.total_emitted_events
    }

    #[must_use]
    pub const fn total_dropped_by_budget(&self) -> u64 {
        self.total_dropped_by_budget
    }

    #[must_use]
    pub const fn total_suppressed_by_cooldown(&self) -> u64 {
        self.total_suppressed_by_cooldown
    }

    #[must_use]
    pub const fn total_sanitized_samples(&self) -> u64 {
        self.total_sanitized_samples
    }

    pub fn process_tick(&mut self, samples: &[RawContactSample]) -> ContactTickReport {
        self.current_tick = self.current_tick.saturating_add(1);
        let tick = self.current_tick;

        let mut normalized: BTreeMap<ContactPairKey, SanitizedSample> = BTreeMap::new();
        let mut sanitized_sample_count = 0usize;
        let mut ignored_self_contact_count = 0usize;

        for raw in samples {
            let (pair_key, sample, had_sanitization) = SanitizedSample::from_raw(raw);
            if had_sanitization {
                sanitized_sample_count += 1;
            }
            if self.config.ignore_self_contacts && pair_key.is_self_contact() {
                ignored_self_contact_count += 1;
                continue;
            }
            normalized
                .entry(pair_key)
                .and_modify(|existing| existing.merge(sample))
                .or_insert(sample);
        }

        let mut candidates: Vec<RoutedContactEvent> = Vec::new();
        let mut filtered_by_material_rule_count = 0usize;
        let mut filtered_by_threshold_count = 0usize;
        let mut suppressed_by_cooldown_count = 0usize;

        let exited_keys: Vec<ContactPairKey> = self
            .active_contacts
            .keys()
            .copied()
            .filter(|key| !normalized.contains_key(key))
            .collect();

        for pair_key in exited_keys {
            if let Some(prev) = self.active_contacts.remove(&pair_key) {
                let rule = self.rule_for_key(prev.material_pair);
                if rule.enabled && rule.emit_exit_events {
                    let severity = ContactSeverity::Minor;
                    candidates.push(RoutedContactEvent {
                        tick,
                        pair_key,
                        material_pair: prev.material_pair,
                        phase: ContactPhase::Exit,
                        motion_kind: prev.last_motion_kind,
                        severity,
                        severity_rank: severity.rank(),
                        normal_impulse: 0.0,
                        impulse_quantized: 0,
                        tangent_slip_speed: 0.0,
                        slip_speed_quantized: 0,
                        roll_speed: 0.0,
                        roll_speed_quantized: 0,
                        contact_point: prev.contact_point,
                        contact_normal: prev.contact_normal,
                        route_tag: rule.route_tag,
                    });
                }
            }
        }

        for (pair_key, sample) in &normalized {
            let rule = self.rule_for_key(sample.material_pair);
            let existing = self.active_contacts.get(pair_key).copied();
            let phase = if existing.is_some() {
                ContactPhase::Stay
            } else {
                ContactPhase::Enter
            };

            let classified_motion = rule.classify_motion(
                sample.normal_impulse,
                sample.tangent_slip_speed,
                sample.roll_speed,
            );
            let remembered_motion = classified_motion
                .or_else(|| existing.map(|rec| rec.last_motion_kind))
                .unwrap_or(ContactMotionKind::Impact);

            self.active_contacts.insert(
                *pair_key,
                ActiveContactRecord {
                    material_pair: sample.material_pair,
                    entered_tick: existing.map_or(tick, |rec| rec.entered_tick),
                    last_seen_tick: tick,
                    last_motion_kind: remembered_motion,
                    contact_point: sample.contact_point,
                    contact_normal: sample.contact_normal,
                    route_tag: rule.route_tag,
                },
            );

            if !rule.enabled {
                filtered_by_material_rule_count += 1;
                continue;
            }

            let Some(motion_kind) = classified_motion else {
                filtered_by_threshold_count += 1;
                continue;
            };

            if self
                .cooldown_until_tick
                .get(pair_key)
                .is_some_and(|&until| tick < until)
            {
                suppressed_by_cooldown_count += 1;
                continue;
            }

            let severity = rule.classify_severity(
                motion_kind,
                sample.normal_impulse,
                sample.tangent_slip_speed,
                sample.roll_speed,
            );

            candidates.push(RoutedContactEvent {
                tick,
                pair_key: *pair_key,
                material_pair: sample.material_pair,
                phase,
                motion_kind,
                severity,
                severity_rank: severity.rank(),
                normal_impulse: sample.normal_impulse,
                impulse_quantized: sample.impulse_quantized,
                tangent_slip_speed: sample.tangent_slip_speed,
                slip_speed_quantized: sample.slip_speed_quantized,
                roll_speed: sample.roll_speed,
                roll_speed_quantized: sample.roll_speed_quantized,
                contact_point: sample.contact_point,
                contact_normal: sample.contact_normal,
                route_tag: rule.route_tag,
            });
        }

        candidates.sort_by(|a, b| {
            b.severity_rank
                .cmp(&a.severity_rank)
                .then_with(|| b.impulse_quantized.cmp(&a.impulse_quantized))
                .then_with(|| a.pair_key.cmp(&b.pair_key))
                .then_with(|| a.phase.discriminant().cmp(&b.phase.discriminant()))
                .then_with(|| {
                    a.motion_kind
                        .discriminant()
                        .cmp(&b.motion_kind.discriminant())
                })
        });

        let dropped_by_budget_count = if candidates.len() > self.config.max_events_per_tick {
            let dropped = candidates.len() - self.config.max_events_per_tick;
            candidates.truncate(self.config.max_events_per_tick);
            dropped
        } else {
            0
        };

        for event in &candidates {
            if event.phase != ContactPhase::Exit {
                let rule = self.rule_for_key(event.material_pair);
                let cooldown = rule
                    .cooldown_ticks_override
                    .unwrap_or(self.config.cooldown_ticks);
                if cooldown > 0 {
                    self.cooldown_until_tick
                        .insert(event.pair_key, tick.saturating_add(cooldown));
                }
            }
        }

        self.cooldown_until_tick
            .retain(|pair_key, until| *until > tick || self.active_contacts.contains_key(pair_key));

        let batch_digest = digest_routed_contact_events(&candidates);
        self.pending_events = candidates.clone();
        self.last_batch_digest = batch_digest;
        self.cumulative_digest = chain_cumulative_digest(
            &self.cumulative_digest,
            tick,
            &batch_digest,
            dropped_by_budget_count as u64,
        );
        self.total_emitted_events = self
            .total_emitted_events
            .saturating_add(candidates.len() as u64);
        self.total_dropped_by_budget = self
            .total_dropped_by_budget
            .saturating_add(dropped_by_budget_count as u64);
        self.total_suppressed_by_cooldown = self
            .total_suppressed_by_cooldown
            .saturating_add(suppressed_by_cooldown_count as u64);
        self.total_sanitized_samples = self
            .total_sanitized_samples
            .saturating_add(sanitized_sample_count as u64);

        let state_hash = self.compute_state_hash();

        ContactTickReport {
            tick,
            events: candidates,
            active_pair_count: self.active_contacts.len(),
            sanitized_sample_count,
            ignored_self_contact_count,
            filtered_by_material_rule_count,
            filtered_by_threshold_count,
            suppressed_by_cooldown_count,
            dropped_by_budget_count,
            batch_digest,
            state_hash,
        }
    }

    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(ROUTER_STATE_DIGEST_DOMAIN);
        self.config.write_to_hasher(&mut hasher);
        hasher.write_u64(self.current_tick);
        hasher.write_bytes(&self.last_batch_digest);
        hasher.write_bytes(&self.cumulative_digest);
        hasher.write_u64(self.total_emitted_events);
        hasher.write_u64(self.total_dropped_by_budget);
        hasher.write_u64(self.total_suppressed_by_cooldown);
        hasher.write_u64(self.total_sanitized_samples);

        hasher.write_u64(self.material_rules.len() as u64);
        for (key, rule) in &self.material_rules {
            key.write_to_hasher(&mut hasher);
            rule.write_to_hasher(&mut hasher);
        }

        hasher.write_u64(self.active_contacts.len() as u64);
        for (pair_key, record) in &self.active_contacts {
            pair_key.write_to_hasher(&mut hasher);
            record.write_to_hasher(&mut hasher);
        }

        hasher.write_u64(self.cooldown_until_tick.len() as u64);
        for (pair_key, &until) in &self.cooldown_until_tick {
            pair_key.write_to_hasher(&mut hasher);
            hasher.write_u64(until);
        }

        hasher.write_u64(self.pending_events.len() as u64);
        for event in &self.pending_events {
            event.write_to_hasher(&mut hasher);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.compute_state_hash())
    }

    #[must_use]
    fn rule_for_key(&self, key: MaterialPairKey) -> MaterialPairRule {
        self.material_rules
            .get(&key)
            .copied()
            .unwrap_or(self.config.default_rule)
    }
}

impl PieParticipant for ContactImpulseRouter {
    fn participant_name(&self) -> &'static str {
        "physics.contact_impulse_router"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(RouterPieSnapshot {
            config: self.config,
            material_rules: self.material_rules.clone(),
            active_contacts: self.active_contacts.clone(),
            cooldown_until_tick: self.cooldown_until_tick.clone(),
            pending_events: self.pending_events.clone(),
            current_tick: self.current_tick,
            last_batch_digest: self.last_batch_digest,
            cumulative_digest: self.cumulative_digest,
            total_emitted_events: self.total_emitted_events,
            total_dropped_by_budget: self.total_dropped_by_budget,
            total_suppressed_by_cooldown: self.total_suppressed_by_cooldown,
            total_sanitized_samples: self.total_sanitized_samples,
        });
    }

    fn reset_pie_state(&mut self) {
        self.config = self.initial_config;
        self.active_contacts.clear();
        self.cooldown_until_tick.clear();
        self.pending_events.clear();
        self.current_tick = 0;
        self.last_batch_digest = digest_routed_contact_events(&[]);
        self.cumulative_digest = initial_cumulative_digest();
        self.total_emitted_events = 0;
        self.total_dropped_by_budget = 0;
        self.total_suppressed_by_cooldown = 0;
        self.total_sanitized_samples = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.config = snapshot.config;
            self.material_rules = snapshot.material_rules;
            self.active_contacts = snapshot.active_contacts;
            self.cooldown_until_tick = snapshot.cooldown_until_tick;
            self.pending_events = snapshot.pending_events;
            self.current_tick = snapshot.current_tick;
            self.last_batch_digest = snapshot.last_batch_digest;
            self.cumulative_digest = snapshot.cumulative_digest;
            self.total_emitted_events = snapshot.total_emitted_events;
            self.total_dropped_by_budget = snapshot.total_dropped_by_budget;
            self.total_suppressed_by_cooldown = snapshot.total_suppressed_by_cooldown;
            self.total_sanitized_samples = snapshot.total_sanitized_samples;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.compute_state_hash()
    }
}

#[must_use]
pub fn digest_routed_contact_events(events: &[RoutedContactEvent]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(CONTACT_BATCH_DIGEST_DOMAIN);
    hasher.write_u64(events.len() as u64);
    for event in events {
        event.write_to_hasher(&mut hasher);
    }
    hasher.finalize()
}

#[must_use]
pub fn digest_routed_contact_events_hex(events: &[RoutedContactEvent]) -> String {
    hash_to_hex(&digest_routed_contact_events(events))
}

#[must_use]
fn initial_cumulative_digest() -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(CUMULATIVE_DIGEST_DOMAIN);
    hasher.finalize()
}

#[must_use]
fn chain_cumulative_digest(
    prev: &[u8; 32],
    tick: u64,
    batch_digest: &[u8; 32],
    dropped_count: u64,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(CUMULATIVE_DIGEST_DOMAIN);
    hasher.write_bytes(prev);
    hasher.write_u64(tick);
    hasher.write_bytes(batch_digest);
    hasher.write_u64(dropped_count);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::{
        ContactImpulseRouter, ContactImpulseRouterConfig, ContactMotionKind, ContactPairKey,
        ContactPhase, ContactSeverity, MaterialPairKey, MaterialPairRule, RawContactSample,
        digest_routed_contact_events, quantize_impulse, quantize_speed,
    };
    use crate::materials::PhysicsMaterialId;
    use glam::Vec3;
    use unbound_engine_core::PieParticipant;

    fn sample(
        a: u64,
        b: u64,
        mat_a: PhysicsMaterialId,
        mat_b: PhysicsMaterialId,
        impulse: f32,
        slip: f32,
        roll: f32,
    ) -> RawContactSample {
        RawContactSample {
            entity_a: a,
            entity_b: b,
            material_a: mat_a,
            material_b: mat_b,
            normal_impulse: impulse,
            tangent_slip_speed: slip,
            roll_speed: roll,
            contact_point: Vec3::new(1.0, 2.0, 3.0),
            contact_normal: Vec3::Y,
        }
    }

    #[test]
    fn canonical_pair_and_material_keys_are_symmetric() {
        assert_eq!(ContactPairKey::new(42, 7), ContactPairKey::new(7, 42));
        assert_eq!(ContactPairKey::new(42, 7).as_tuple(), (7, 42));
        assert!(ContactPairKey::new(9, 9).is_self_contact());

        assert_eq!(
            MaterialPairKey::new(PhysicsMaterialId::METAL, PhysicsMaterialId::WOOD),
            MaterialPairKey::new(PhysicsMaterialId::WOOD, PhysicsMaterialId::METAL)
        );
    }

    #[test]
    fn lifecycle_enter_stay_exit_and_motion_classification() {
        let mut router = ContactImpulseRouter::default();

        let r1 = router.process_tick(&[sample(
            20,
            10,
            PhysicsMaterialId::METAL,
            PhysicsMaterialId::STONE,
            8.0,
            0.0,
            0.0,
        )]);
        assert_eq!(r1.events.len(), 1);
        assert_eq!(r1.events[0].pair_key, ContactPairKey::new(10, 20));
        assert_eq!(r1.events[0].phase, ContactPhase::Enter);
        assert_eq!(r1.events[0].motion_kind, ContactMotionKind::Impact);
        assert_eq!(r1.events[0].severity, ContactSeverity::Moderate);

        let r2 = router.process_tick(&[sample(
            10,
            20,
            PhysicsMaterialId::STONE,
            PhysicsMaterialId::METAL,
            0.2,
            2.5,
            0.0,
        )]);
        assert_eq!(r2.events.len(), 1);
        assert_eq!(r2.events[0].phase, ContactPhase::Stay);
        assert_eq!(r2.events[0].motion_kind, ContactMotionKind::Scrape);

        let r3 = router.process_tick(&[sample(
            10,
            20,
            PhysicsMaterialId::METAL,
            PhysicsMaterialId::STONE,
            0.0,
            0.1,
            1.2,
        )]);
        assert_eq!(r3.events.len(), 1);
        assert_eq!(r3.events[0].phase, ContactPhase::Stay);
        assert_eq!(r3.events[0].motion_kind, ContactMotionKind::Roll);

        let r4 = router.process_tick(&[]);
        assert_eq!(r4.events.len(), 1);
        assert_eq!(r4.events[0].phase, ContactPhase::Exit);
        assert_eq!(r4.events[0].motion_kind, ContactMotionKind::Roll);
        assert_eq!(r4.active_pair_count, 0);
    }

    #[test]
    fn sanitizes_nan_inf_and_negative_inputs_without_panic() {
        let mut router = ContactImpulseRouter::default();
        let bad = RawContactSample {
            entity_a: 3,
            entity_b: 5,
            material_a: PhysicsMaterialId::DEFAULT,
            material_b: PhysicsMaterialId::STONE,
            normal_impulse: f32::NAN,
            tangent_slip_speed: f32::NEG_INFINITY,
            roll_speed: -5.0,
            contact_point: Vec3::new(f32::NAN, f32::INFINITY, -0.0),
            contact_normal: Vec3::ZERO,
        };
        let report = router.process_tick(&[bad]);
        assert_eq!(report.sanitized_sample_count, 1);
        assert_eq!(report.filtered_by_threshold_count, 1);
        assert!(report.events.is_empty());
        assert_eq!(quantize_impulse(f32::NAN), 0);
        assert_eq!(quantize_impulse(-10.0), 0);
        assert_eq!(quantize_speed(f32::INFINITY), 0);
    }

    #[test]
    fn out_of_order_samples_produce_bit_identical_digests_and_state_hashes() {
        let mut s_ab = sample(
            1,
            2,
            PhysicsMaterialId::METAL,
            PhysicsMaterialId::STONE,
            12.0,
            0.0,
            0.0,
        );
        s_ab.contact_normal = Vec3::new(0.0, 1.0, 0.0);
        let mut s_ba = sample(
            2,
            1,
            PhysicsMaterialId::STONE,
            PhysicsMaterialId::METAL,
            12.0,
            0.0,
            0.0,
        );
        s_ba.contact_normal = Vec3::new(0.0, -1.0, 0.0);

        let s_cd = sample(
            5,
            9,
            PhysicsMaterialId::WOOD,
            PhysicsMaterialId::ICE,
            3.0,
            1.5,
            0.0,
        );

        let mut router_a = ContactImpulseRouter::default();
        let mut router_b = ContactImpulseRouter::default();

        let rep_a = router_a.process_tick(&[s_ab, s_cd]);
        let rep_b = router_b.process_tick(&[s_cd, s_ba]);

        assert_eq!(rep_a.events, rep_b.events);
        assert_eq!(rep_a.batch_digest, rep_b.batch_digest);
        assert_eq!(rep_a.state_hash, rep_b.state_hash);
        assert_eq!(router_a.state_hash(), router_b.state_hash());
        assert_eq!(
            digest_routed_contact_events(&rep_a.events),
            rep_a.batch_digest
        );
    }

    #[test]
    fn cooldown_and_budget_truncation_respect_priority_and_record_drops() {
        let config = ContactImpulseRouterConfig {
            cooldown_ticks: 3,
            max_events_per_tick: 2,
            ..ContactImpulseRouterConfig::default()
        };
        let mut router = ContactImpulseRouter::new(config);

        let batch = vec![
            sample(
                1,
                2,
                PhysicsMaterialId::DEFAULT,
                PhysicsMaterialId::DEFAULT,
                2.0,
                0.0,
                0.0,
            ),
            sample(
                3,
                4,
                PhysicsMaterialId::DEFAULT,
                PhysicsMaterialId::DEFAULT,
                20.0,
                0.0,
                0.0,
            ),
            sample(
                5,
                6,
                PhysicsMaterialId::DEFAULT,
                PhysicsMaterialId::DEFAULT,
                45.0,
                0.0,
                0.0,
            ),
        ];

        let r1 = router.process_tick(&batch);
        assert_eq!(r1.events.len(), 2);
        assert_eq!(r1.dropped_by_budget_count, 1);
        assert_eq!(r1.events[0].pair_key, ContactPairKey::new(5, 6));
        assert_eq!(r1.events[0].severity, ContactSeverity::Critical);
        assert_eq!(r1.events[1].pair_key, ContactPairKey::new(3, 4));
        assert_eq!(r1.events[1].severity, ContactSeverity::Heavy);

        let r2 = router.process_tick(&batch);
        assert_eq!(r2.suppressed_by_cooldown_count, 2);
        assert_eq!(r2.events.len(), 1);
        assert_eq!(r2.events[0].pair_key, ContactPairKey::new(1, 2));
    }

    #[test]
    fn pie_participant_roundtrip_leaves_zero_residual_state() {
        let mut router = ContactImpulseRouter::new(ContactImpulseRouterConfig {
            cooldown_ticks: 4,
            ..ContactImpulseRouterConfig::default()
        });
        router.set_material_pair_rule(
            PhysicsMaterialId::METAL,
            PhysicsMaterialId::STONE,
            MaterialPairRule {
                route_tag: 77,
                ..MaterialPairRule::default()
            },
        );

        let baseline_hash = router.state_hash();
        router.capture_pie_snapshot();

        let _ = router.process_tick(&[sample(
            1,
            2,
            PhysicsMaterialId::METAL,
            PhysicsMaterialId::STONE,
            10.0,
            0.0,
            0.0,
        )]);
        assert_ne!(router.state_hash(), baseline_hash);
        assert_eq!(router.active_contact_count(), 1);
        assert_eq!(router.active_cooldown_count(), 1);
        assert_eq!(router.pending_events().len(), 1);

        router.reset_pie_state();
        router.restore_pie_snapshot();

        assert_eq!(router.participant_name(), "physics.contact_impulse_router");
        assert_eq!(router.state_hash(), baseline_hash);
        assert_eq!(router.active_contact_count(), 0);
        assert_eq!(router.active_cooldown_count(), 0);
        assert!(router.pending_events().is_empty());
        assert_eq!(
            router
                .rule_for_materials(PhysicsMaterialId::METAL, PhysicsMaterialId::STONE)
                .route_tag,
            77
        );
    }
}

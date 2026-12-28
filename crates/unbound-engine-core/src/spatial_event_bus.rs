use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::det_hash::DeterministicHash;
use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const SPATIAL_EVENT_BUS_HASH_DOMAIN: &str = "unbound.core.spatial_event_bus.v1";

pub const DEFAULT_MAX_DISPATCHES_PER_TICK: usize = 1_024;
pub const DEFAULT_MAX_PENDING_EVENTS: usize = 2_048;
pub const DEFAULT_MAX_BROADCAST_RADIUS: u32 = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpatialTopicId(pub u64);

impl SpatialTopicId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for SpatialTopicId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpatialTopicId({})", self.0)
    }
}

impl DeterministicHash for SpatialTopicId {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.0);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpatialSubscriberId(pub u64);

impl SpatialSubscriberId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for SpatialSubscriberId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpatialSubscriberId({})", self.0)
    }
}

impl DeterministicHash for SpatialSubscriberId {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.0);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CellCoord3 {
    pub x: i32,
    pub y: i32,
    pub z: i32,
}

impl CellCoord3 {
    #[must_use]
    pub const fn new(x: i32, y: i32, z: i32) -> Self {
        Self { x, y, z }
    }

    #[must_use]
    pub const fn origin() -> Self {
        Self { x: 0, y: 0, z: 0 }
    }

    #[must_use]
    pub const fn offset_saturating(self, dx: i32, dy: i32, dz: i32) -> Self {
        Self {
            x: self.x.saturating_add(dx),
            y: self.y.saturating_add(dy),
            z: self.z.saturating_add(dz),
        }
    }

    #[must_use]
    pub const fn chebyshev_distance(self, other: Self) -> u32 {
        let dx = self.x.abs_diff(other.x);
        let dy = self.y.abs_diff(other.y);
        let dz = self.z.abs_diff(other.z);
        let max_xy = if dx >= dy { dx } else { dy };
        if max_xy >= dz { max_xy } else { dz }
    }

    #[must_use]
    pub const fn manhattan_distance(self, other: Self) -> u64 {
        let dx = self.x.abs_diff(other.x) as u64;
        let dy = self.y.abs_diff(other.y) as u64;
        let dz = self.z.abs_diff(other.z) as u64;
        dx.saturating_add(dy).saturating_add(dz)
    }

    #[must_use]
    pub const fn distance(self, other: Self, metric: SpatialDistanceMetric) -> u64 {
        match metric {
            SpatialDistanceMetric::Chebyshev => self.chebyshev_distance(other) as u64,
            SpatialDistanceMetric::Manhattan => self.manhattan_distance(other),
        }
    }
}

impl DeterministicHash for CellCoord3 {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_i32(self.x);
        hasher.write_i32(self.y);
        hasher.write_i32(self.z);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum SpatialDistanceMetric {
    #[default]
    Chebyshev,
    Manhattan,
}

impl SpatialDistanceMetric {
    #[must_use]
    const fn hash_code(self) -> u32 {
        match self {
            Self::Chebyshev => 0,
            Self::Manhattan => 1,
        }
    }
}

impl DeterministicHash for SpatialDistanceMetric {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.hash_code());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpatialSubscription {
    pub subscriber_id: SpatialSubscriberId,
    pub topics: BTreeSet<SpatialTopicId>,
    pub center: CellCoord3,
    pub listen_radius: u32,
    pub priority: i32,
}

impl SpatialSubscription {
    #[must_use]
    pub fn new(
        subscriber_id: SpatialSubscriberId,
        topics: BTreeSet<SpatialTopicId>,
        center: CellCoord3,
        listen_radius: u32,
        priority: i32,
    ) -> Self {
        Self {
            subscriber_id,
            topics,
            center,
            listen_radius,
            priority,
        }
    }
}

impl DeterministicHash for SpatialSubscription {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.subscriber_id.deterministic_hash(hasher);
        self.topics.deterministic_hash(hasher);
        self.center.deterministic_hash(hasher);
        hasher.write_u32(self.listen_radius);
        hasher.write_i32(self.priority);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpatialEventEnvelope<T> {
    pub event_id: u64,
    pub topic: SpatialTopicId,
    pub origin: CellCoord3,
    pub broadcast_radius: u32,
    pub emitted_tick: u64,
    pub payload: T,
}

impl<T: DeterministicHash> DeterministicHash for SpatialEventEnvelope<T> {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.event_id);
        self.topic.deterministic_hash(hasher);
        self.origin.deterministic_hash(hasher);
        hasher.write_u32(self.broadcast_radius);
        hasher.write_u64(self.emitted_tick);
        self.payload.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpatialBusConfig {
    pub max_dispatches_per_tick: usize,
    pub max_pending_events: usize,
    pub max_broadcast_radius: u32,
    pub distance_metric: SpatialDistanceMetric,
    pub retain_deferred_dispatches: bool,
}

impl Default for SpatialBusConfig {
    fn default() -> Self {
        Self {
            max_dispatches_per_tick: DEFAULT_MAX_DISPATCHES_PER_TICK,
            max_pending_events: DEFAULT_MAX_PENDING_EVENTS,
            max_broadcast_radius: DEFAULT_MAX_BROADCAST_RADIUS,
            distance_metric: SpatialDistanceMetric::Chebyshev,
            retain_deferred_dispatches: true,
        }
    }
}

impl SpatialBusConfig {
    pub fn validate(&self) -> Result<(), SpatialEventBusError> {
        if self.max_dispatches_per_tick == 0 {
            return Err(SpatialEventBusError::InvalidConfig {
                reason: "max_dispatches_per_tick must be greater than zero",
            });
        }
        if self.max_pending_events == 0 {
            return Err(SpatialEventBusError::InvalidConfig {
                reason: "max_pending_events must be greater than zero",
            });
        }
        Ok(())
    }
}

impl DeterministicHash for SpatialBusConfig {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.max_dispatches_per_tick as u64);
        hasher.write_u64(self.max_pending_events as u64);
        hasher.write_u32(self.max_broadcast_radius);
        self.distance_metric.deterministic_hash(hasher);
        hasher.write_bool(self.retain_deferred_dispatches);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpatialDispatchRecord<T> {
    pub subscriber_id: SpatialSubscriberId,
    pub subscriber_priority: i32,
    pub event_id: u64,
    pub topic: SpatialTopicId,
    pub origin: CellCoord3,
    pub distance: u64,
    pub emitted_tick: u64,
    pub dispatched_tick: u64,
    pub payload: T,
}

impl<T: DeterministicHash> DeterministicHash for SpatialDispatchRecord<T> {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.subscriber_id.deterministic_hash(hasher);
        hasher.write_i32(self.subscriber_priority);
        hasher.write_u64(self.event_id);
        self.topic.deterministic_hash(hasher);
        self.origin.deterministic_hash(hasher);
        hasher.write_u64(self.distance);
        hasher.write_u64(self.emitted_tick);
        hasher.write_u64(self.dispatched_tick);
        self.payload.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpatialFlushReport<T> {
    pub tick: u64,
    pub dispatches: Vec<SpatialDispatchRecord<T>>,
    pub deferred_count: usize,
    pub dropped_count: usize,
    pub drained_events: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpatialEventBusError {
    InvalidConfig { reason: &'static str },
    EmptyTopics { subscriber_id: SpatialSubscriberId },
    DuplicateSubscriber { subscriber_id: SpatialSubscriberId },
    SubscriberNotFound { subscriber_id: SpatialSubscriberId },
    QueueFull { max_pending_events: usize },
    EventIdExhausted,
}

impl fmt::Display for SpatialEventBusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { reason } => {
                write!(f, "invalid spatial event bus config: {reason}")
            }
            Self::EmptyTopics { subscriber_id } => {
                write!(
                    f,
                    "subscriber {subscriber_id} must subscribe to at least one topic"
                )
            }
            Self::DuplicateSubscriber { subscriber_id } => {
                write!(f, "duplicate spatial subscriber id {subscriber_id}")
            }
            Self::SubscriberNotFound { subscriber_id } => {
                write!(f, "spatial subscriber {subscriber_id} was not found")
            }
            Self::QueueFull { max_pending_events } => {
                write!(
                    f,
                    "spatial event bus pending queue is full (max_pending_events={max_pending_events})"
                )
            }
            Self::EventIdExhausted => {
                write!(f, "spatial event bus event_id counter exhausted")
            }
        }
    }
}

impl Error for SpatialEventBusError {}

#[must_use]
pub const fn clamp_signed_radius(radius: i32, max_radius: u32) -> u32 {
    if radius <= 0 {
        0
    } else {
        let unsigned = radius as u32;
        if unsigned > max_radius {
            max_radius
        } else {
            unsigned
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingDispatch<T> {
    subscriber_id: SpatialSubscriberId,
    subscriber_priority: i32,
    event_id: u64,
    topic: SpatialTopicId,
    origin: CellCoord3,
    distance: u64,
    emitted_tick: u64,
    payload: T,
}

impl<T> PendingDispatch<T> {
    #[must_use]
    const fn sort_key(&self) -> (Reverse<i32>, SpatialSubscriberId, u64) {
        (
            Reverse(self.subscriber_priority),
            self.subscriber_id,
            self.event_id,
        )
    }

    #[must_use]
    fn into_record(self, dispatched_tick: u64) -> SpatialDispatchRecord<T> {
        SpatialDispatchRecord {
            subscriber_id: self.subscriber_id,
            subscriber_priority: self.subscriber_priority,
            event_id: self.event_id,
            topic: self.topic,
            origin: self.origin,
            distance: self.distance,
            emitted_tick: self.emitted_tick,
            dispatched_tick,
            payload: self.payload,
        }
    }
}

impl<T: DeterministicHash> DeterministicHash for PendingDispatch<T> {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.subscriber_id.deterministic_hash(hasher);
        hasher.write_i32(self.subscriber_priority);
        hasher.write_u64(self.event_id);
        self.topic.deterministic_hash(hasher);
        self.origin.deterministic_hash(hasher);
        hasher.write_u64(self.distance);
        hasher.write_u64(self.emitted_tick);
        self.payload.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SpatialEventBusPieSnapshot<T> {
    config: SpatialBusConfig,
    subscriptions: BTreeMap<SpatialSubscriberId, SpatialSubscription>,
    pending_events: BTreeMap<u64, SpatialEventEnvelope<T>>,
    deferred_dispatches: Vec<PendingDispatch<T>>,
    next_event_id: u64,
    total_published_count: u64,
    total_dispatched_count: u64,
    total_backpressure_deferred_count: u64,
    total_backpressure_dropped_count: u64,
    last_tick_deferred_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpatialEventBus<T> {
    config: SpatialBusConfig,
    subscriptions: BTreeMap<SpatialSubscriberId, SpatialSubscription>,
    pending_events: BTreeMap<u64, SpatialEventEnvelope<T>>,
    deferred_dispatches: Vec<PendingDispatch<T>>,
    next_event_id: u64,
    total_published_count: u64,
    total_dispatched_count: u64,
    total_backpressure_deferred_count: u64,
    total_backpressure_dropped_count: u64,
    last_tick_deferred_count: usize,
    pie_snapshot: Option<SpatialEventBusPieSnapshot<T>>,
}

impl<T> Default for SpatialEventBus<T> {
    fn default() -> Self {
        Self::new(SpatialBusConfig::default())
    }
}

impl<T> SpatialEventBus<T> {
    #[must_use]
    pub fn new(config: SpatialBusConfig) -> Self {
        Self {
            config,
            subscriptions: BTreeMap::new(),
            pending_events: BTreeMap::new(),
            deferred_dispatches: Vec::new(),
            next_event_id: 1,
            total_published_count: 0,
            total_dispatched_count: 0,
            total_backpressure_deferred_count: 0,
            total_backpressure_dropped_count: 0,
            last_tick_deferred_count: 0,
            pie_snapshot: None,
        }
    }

    pub fn try_new(config: SpatialBusConfig) -> Result<Self, SpatialEventBusError> {
        config.validate()?;
        Ok(Self::new(config))
    }

    #[must_use]
    pub const fn config(&self) -> SpatialBusConfig {
        self.config
    }

    pub fn subscribe(
        &mut self,
        subscription: SpatialSubscription,
    ) -> Result<(), SpatialEventBusError> {
        if subscription.topics.is_empty() {
            return Err(SpatialEventBusError::EmptyTopics {
                subscriber_id: subscription.subscriber_id,
            });
        }
        if self.subscriptions.contains_key(&subscription.subscriber_id) {
            return Err(SpatialEventBusError::DuplicateSubscriber {
                subscriber_id: subscription.subscriber_id,
            });
        }
        self.subscriptions
            .insert(subscription.subscriber_id, subscription);
        Ok(())
    }

    pub fn unsubscribe(
        &mut self,
        subscriber_id: SpatialSubscriberId,
    ) -> Result<SpatialSubscription, SpatialEventBusError> {
        let removed = self
            .subscriptions
            .remove(&subscriber_id)
            .ok_or(SpatialEventBusError::SubscriberNotFound { subscriber_id })?;
        self.deferred_dispatches
            .retain(|dispatch| dispatch.subscriber_id != subscriber_id);
        Ok(removed)
    }

    pub fn update_subscription(
        &mut self,
        subscription: SpatialSubscription,
    ) -> Result<(), SpatialEventBusError> {
        if subscription.topics.is_empty() {
            return Err(SpatialEventBusError::EmptyTopics {
                subscriber_id: subscription.subscriber_id,
            });
        }
        if !self.subscriptions.contains_key(&subscription.subscriber_id) {
            return Err(SpatialEventBusError::SubscriberNotFound {
                subscriber_id: subscription.subscriber_id,
            });
        }
        self.subscriptions
            .insert(subscription.subscriber_id, subscription);
        Ok(())
    }

    pub fn move_subscriber(
        &mut self,
        subscriber_id: SpatialSubscriberId,
        new_center: CellCoord3,
    ) -> Result<(), SpatialEventBusError> {
        let sub = self
            .subscriptions
            .get_mut(&subscriber_id)
            .ok_or(SpatialEventBusError::SubscriberNotFound { subscriber_id })?;
        sub.center = new_center;
        Ok(())
    }

    pub fn set_subscriber_priority(
        &mut self,
        subscriber_id: SpatialSubscriberId,
        priority: i32,
    ) -> Result<(), SpatialEventBusError> {
        let sub = self
            .subscriptions
            .get_mut(&subscriber_id)
            .ok_or(SpatialEventBusError::SubscriberNotFound { subscriber_id })?;
        sub.priority = priority;
        Ok(())
    }

    pub fn publish(
        &mut self,
        topic: SpatialTopicId,
        origin: CellCoord3,
        broadcast_radius: u32,
        emitted_tick: u64,
        payload: T,
    ) -> Result<u64, SpatialEventBusError> {
        if self.pending_events.len() >= self.config.max_pending_events {
            return Err(SpatialEventBusError::QueueFull {
                max_pending_events: self.config.max_pending_events,
            });
        }
        let event_id = self.next_event_id;
        if self.pending_events.contains_key(&event_id) {
            return Err(SpatialEventBusError::EventIdExhausted);
        }
        let clamped_radius = broadcast_radius.min(self.config.max_broadcast_radius);
        self.next_event_id = self.next_event_id.saturating_add(1);
        self.pending_events.insert(
            event_id,
            SpatialEventEnvelope {
                event_id,
                topic,
                origin,
                broadcast_radius: clamped_radius,
                emitted_tick,
                payload,
            },
        );
        self.total_published_count = self.total_published_count.saturating_add(1);
        Ok(event_id)
    }

    pub fn publish_signed_radius(
        &mut self,
        topic: SpatialTopicId,
        origin: CellCoord3,
        broadcast_radius: i32,
        emitted_tick: u64,
        payload: T,
    ) -> Result<u64, SpatialEventBusError> {
        let clamped = clamp_signed_radius(broadcast_radius, self.config.max_broadcast_radius);
        self.publish(topic, origin, clamped, emitted_tick, payload)
    }

    #[must_use]
    pub fn get_subscription(
        &self,
        subscriber_id: SpatialSubscriberId,
    ) -> Option<&SpatialSubscription> {
        self.subscriptions.get(&subscriber_id)
    }

    #[must_use]
    pub fn subscriptions(&self) -> &BTreeMap<SpatialSubscriberId, SpatialSubscription> {
        &self.subscriptions
    }

    #[must_use]
    pub fn subscription_count(&self) -> usize {
        self.subscriptions.len()
    }

    #[must_use]
    pub fn pending_events(&self) -> &BTreeMap<u64, SpatialEventEnvelope<T>> {
        &self.pending_events
    }

    #[must_use]
    pub fn pending_event_count(&self) -> usize {
        self.pending_events.len()
    }

    #[must_use]
    pub fn deferred_dispatch_count(&self) -> usize {
        self.deferred_dispatches.len()
    }

    #[must_use]
    pub const fn next_event_id(&self) -> u64 {
        self.next_event_id
    }

    #[must_use]
    pub const fn total_published_count(&self) -> u64 {
        self.total_published_count
    }

    #[must_use]
    pub const fn total_dispatched_count(&self) -> u64 {
        self.total_dispatched_count
    }

    #[must_use]
    pub const fn total_backpressure_deferred_count(&self) -> u64 {
        self.total_backpressure_deferred_count
    }

    #[must_use]
    pub const fn total_backpressure_dropped_count(&self) -> u64 {
        self.total_backpressure_dropped_count
    }

    #[must_use]
    pub const fn last_tick_deferred_count(&self) -> usize {
        self.last_tick_deferred_count
    }

    pub fn clear_runtime_state(&mut self) {
        self.subscriptions.clear();
        self.pending_events.clear();
        self.deferred_dispatches.clear();
        self.next_event_id = 1;
        self.total_published_count = 0;
        self.total_dispatched_count = 0;
        self.total_backpressure_deferred_count = 0;
        self.total_backpressure_dropped_count = 0;
        self.last_tick_deferred_count = 0;
    }
}

impl<T: Clone> SpatialEventBus<T> {
    pub fn flush_tick(&mut self, current_tick: u64) -> Vec<SpatialDispatchRecord<T>> {
        self.flush_tick_report(current_tick).dispatches
    }

    pub fn flush_tick_report(&mut self, current_tick: u64) -> SpatialFlushReport<T> {
        let mut candidates: Vec<PendingDispatch<T>> = Vec::new();
        for mut deferred in std::mem::take(&mut self.deferred_dispatches) {
            if let Some(sub) = self.subscriptions.get(&deferred.subscriber_id) {
                deferred.subscriber_priority = sub.priority;
                candidates.push(deferred);
            }
        }

        let pending = std::mem::take(&mut self.pending_events);
        let drained_events = pending.len();
        let metric = self.config.distance_metric;

        for envelope in pending.into_values() {
            let effective_broadcast = u64::from(
                envelope
                    .broadcast_radius
                    .min(self.config.max_broadcast_radius),
            );
            for sub in self.subscriptions.values() {
                if !sub.topics.contains(&envelope.topic) {
                    continue;
                }
                let distance = envelope.origin.distance(sub.center, metric);
                let effective_reach =
                    effective_broadcast.saturating_add(u64::from(sub.listen_radius));
                if distance <= effective_reach {
                    candidates.push(PendingDispatch {
                        subscriber_id: sub.subscriber_id,
                        subscriber_priority: sub.priority,
                        event_id: envelope.event_id,
                        topic: envelope.topic,
                        origin: envelope.origin,
                        distance,
                        emitted_tick: envelope.emitted_tick,
                        payload: envelope.payload.clone(),
                    });
                }
            }
        }

        candidates.sort_by_key(PendingDispatch::sort_key);

        let limit = self.config.max_dispatches_per_tick;
        let overflow = if candidates.len() > limit {
            candidates.split_off(limit)
        } else {
            Vec::new()
        };

        let mut deferred_count = 0_usize;
        let mut dropped_count = 0_usize;
        if !overflow.is_empty() {
            if self.config.retain_deferred_dispatches {
                deferred_count = overflow.len();
                self.deferred_dispatches = overflow;
                self.total_backpressure_deferred_count = self
                    .total_backpressure_deferred_count
                    .saturating_add(deferred_count as u64);
            } else {
                dropped_count = overflow.len();
                self.total_backpressure_dropped_count = self
                    .total_backpressure_dropped_count
                    .saturating_add(dropped_count as u64);
            }
        }
        self.last_tick_deferred_count = deferred_count;

        let dispatches: Vec<SpatialDispatchRecord<T>> = candidates
            .into_iter()
            .map(|pending_dispatch| pending_dispatch.into_record(current_tick))
            .collect();
        self.total_dispatched_count = self
            .total_dispatched_count
            .saturating_add(dispatches.len() as u64);

        SpatialFlushReport {
            tick: current_tick,
            dispatches,
            deferred_count,
            dropped_count,
            drained_events,
        }
    }
}

impl<T: DeterministicHash> SpatialEventBus<T> {
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(SPATIAL_EVENT_BUS_HASH_DOMAIN);
        self.config.deterministic_hash(&mut hasher);
        hasher.write_u64(self.next_event_id);
        hasher.write_u64(self.total_published_count);
        hasher.write_u64(self.total_dispatched_count);
        hasher.write_u64(self.total_backpressure_deferred_count);
        hasher.write_u64(self.total_backpressure_dropped_count);
        hasher.write_u64(self.last_tick_deferred_count as u64);
        self.subscriptions.deterministic_hash(&mut hasher);
        self.pending_events.deterministic_hash(&mut hasher);
        self.deferred_dispatches.deterministic_hash(&mut hasher);
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

impl<T: DeterministicHash> DeterministicHash for SpatialEventBus<T> {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&self.state_hash());
    }
}

impl<T: Clone + DeterministicHash> PieParticipant for SpatialEventBus<T> {
    fn participant_name(&self) -> &'static str {
        "spatial_event_bus"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(SpatialEventBusPieSnapshot {
            config: self.config,
            subscriptions: self.subscriptions.clone(),
            pending_events: self.pending_events.clone(),
            deferred_dispatches: self.deferred_dispatches.clone(),
            next_event_id: self.next_event_id,
            total_published_count: self.total_published_count,
            total_dispatched_count: self.total_dispatched_count,
            total_backpressure_deferred_count: self.total_backpressure_deferred_count,
            total_backpressure_dropped_count: self.total_backpressure_dropped_count,
            last_tick_deferred_count: self.last_tick_deferred_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.config = saved.config;
            self.subscriptions = saved.subscriptions;
            self.pending_events = saved.pending_events;
            self.deferred_dispatches = saved.deferred_dispatches;
            self.next_event_id = saved.next_event_id;
            self.total_published_count = saved.total_published_count;
            self.total_dispatched_count = saved.total_dispatched_count;
            self.total_backpressure_deferred_count = saved.total_backpressure_deferred_count;
            self.total_backpressure_dropped_count = saved.total_backpressure_dropped_count;
            self.last_tick_deferred_count = saved.last_tick_deferred_count;
        } else {
            self.clear_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

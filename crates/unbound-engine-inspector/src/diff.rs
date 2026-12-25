//! Deterministic structured diff engine for Layer-1 headless [`WorldSummary`] snapshots.
//!
//! Compares two consecutive or baseline [`WorldSummary`] snapshots and emits a deterministic
//! [`WorldSummaryDiff`] containing tick delta, frame delta, entity count deltas, changed
//! 6-layer [`HashLayer`] membership, and per-layer hash transitions with stable JSON/RON
//! serialization for AI automated QA assertions.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use unbound_engine_core::HashLayer;

use crate::error::InspectorError;
use crate::protocol::{
    WorldSummary, deserialize_json, deserialize_ron, serialize_json, serialize_ron,
};

/// Single subsystem layer hash transition between two [`WorldSummary`] snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldLayerDiff {
    /// Subsystem layer that changed between `before` and `after`.
    #[serde(with = "hash_layer_serde")]
    pub layer: HashLayer,
    /// Hex-encoded BLAKE3 hash of this layer in the `before` summary.
    pub before_hash: String,
    /// Hex-encoded BLAKE3 hash of this layer in the `after` summary.
    pub after_hash: String,
}

/// Deterministic structured diff between two headless [`WorldSummary`] snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldSummaryDiff {
    /// Fixed simulation tick of the `before` summary.
    pub before_tick: u64,
    /// Fixed simulation tick of the `after` summary.
    pub after_tick: u64,
    /// Signed tick delta (`after_tick - before_tick`, clamped to `i64`).
    pub tick_delta: i64,
    /// Render frame count of the `before` summary.
    pub before_frame_count: u64,
    /// Render frame count of the `after` summary.
    pub after_frame_count: u64,
    /// Signed frame count delta (`after_frame_count - before_frame_count`, clamped to `i64`).
    pub frame_delta: i64,
    /// Total alive entity count in the `before` summary.
    pub before_total_entity_count: usize,
    /// Total alive entity count in the `after` summary.
    pub after_total_entity_count: usize,
    /// Signed total entity count delta (`after - before`).
    pub total_entity_delta: i64,
    /// Query-matched entity count in the `before` summary.
    pub before_matched_entity_count: usize,
    /// Query-matched entity count in the `after` summary.
    pub after_matched_entity_count: usize,
    /// Signed query-matched entity count delta (`after - before`).
    pub matched_entity_delta: i64,
    /// Whether the aggregate `world_hash` changed between `before` and `after`.
    pub world_hash_changed: bool,
    /// Aggregate 6-layer `world_hash` of the `before` summary.
    pub before_world_hash: String,
    /// Aggregate 6-layer `world_hash` of the `after` summary.
    pub after_world_hash: String,
    /// Deterministic ordered set of [`HashLayer`]s whose hashes changed.
    #[serde(with = "hash_layer_set_serde")]
    pub changed_layers: BTreeSet<HashLayer>,
    /// Per-layer before/after hash transitions in canonical [`HashLayer::ALL`] order.
    pub layer_diffs: Vec<WorldLayerDiff>,
}

impl WorldSummaryDiff {
    /// Returns `true` when ticks, frames, entity counts, world hash, and all 6 layers match.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tick_delta == 0
            && self.frame_delta == 0
            && self.total_entity_delta == 0
            && self.matched_entity_delta == 0
            && !self.world_hash_changed
            && self.changed_layers.is_empty()
    }

    /// Returns `true` if either `world_hash` or any of the 6 subsystem layers changed.
    #[must_use]
    pub fn has_hash_changes(&self) -> bool {
        self.world_hash_changed || !self.changed_layers.is_empty()
    }

    /// Returns `true` if the specified [`HashLayer`] changed between `before` and `after`.
    #[must_use]
    pub fn layer_changed(&self, layer: HashLayer) -> bool {
        self.changed_layers.contains(&layer)
    }

    /// Returns `true` if and only if the single given [`HashLayer`] changed (zero drift elsewhere).
    #[must_use]
    pub fn only_layer_changed(&self, layer: HashLayer) -> bool {
        self.changed_layers.len() == 1 && self.changed_layers.contains(&layer)
    }

    /// Returns `true` if the changed layer set equals the exact set of `expected` layers.
    #[must_use]
    pub fn only_layers_changed(&self, expected: &[HashLayer]) -> bool {
        let expected_set: BTreeSet<HashLayer> = expected.iter().copied().collect();
        self.changed_layers == expected_set
    }

    /// Serializes this diff into a deterministic compact JSON string.
    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    /// Deserializes a [`WorldSummaryDiff`] from a JSON string.
    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    /// Serializes this diff into a deterministic human-readable RON string.
    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    /// Deserializes a [`WorldSummaryDiff`] from a RON string.
    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

/// Computes a deterministic structured [`WorldSummaryDiff`] between `before` and `after`.
#[must_use]
pub fn diff_world_summaries(before: &WorldSummary, after: &WorldSummary) -> WorldSummaryDiff {
    let mut changed_layers = BTreeSet::new();
    let mut layer_diffs = Vec::new();

    for layer in HashLayer::ALL {
        let before_hex = before.layered_hash.layer_hex(layer);
        let after_hex = after.layered_hash.layer_hex(layer);
        if before_hex != after_hex {
            changed_layers.insert(layer);
            layer_diffs.push(WorldLayerDiff {
                layer,
                before_hash: before_hex.to_owned(),
                after_hash: after_hex.to_owned(),
            });
        }
    }

    WorldSummaryDiff {
        before_tick: before.tick,
        after_tick: after.tick,
        tick_delta: signed_delta_u64(before.tick, after.tick),
        before_frame_count: before.frame_count,
        after_frame_count: after.frame_count,
        frame_delta: signed_delta_u64(before.frame_count, after.frame_count),
        before_total_entity_count: before.total_entity_count,
        after_total_entity_count: after.total_entity_count,
        total_entity_delta: signed_delta_usize(before.total_entity_count, after.total_entity_count),
        before_matched_entity_count: before.matched_entity_count,
        after_matched_entity_count: after.matched_entity_count,
        matched_entity_delta: signed_delta_usize(
            before.matched_entity_count,
            after.matched_entity_count,
        ),
        world_hash_changed: before.world_hash != after.world_hash,
        before_world_hash: before.world_hash.clone(),
        after_world_hash: after.world_hash.clone(),
        changed_layers,
        layer_diffs,
    }
}

fn signed_delta_u64(before: u64, after: u64) -> i64 {
    let diff = i128::from(after) - i128::from(before);
    diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn signed_delta_usize(before: usize, after: usize) -> i64 {
    let diff = (after as i128) - (before as i128);
    diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

mod hash_layer_serde {
    use serde::{Deserialize, Deserializer, Serializer, de};
    use unbound_engine_core::HashLayer;

    pub fn serialize<S>(layer: &HashLayer, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(layer.as_str())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<HashLayer, D::Error>
    where
        D: Deserializer<'de>,
    {
        let label = String::deserialize(deserializer)?;
        parse_hash_layer(&label).ok_or_else(|| {
            de::Error::unknown_variant(
                &label,
                &["ecs", "physics", "nav", "input", "rng_clock", "animation"],
            )
        })
    }

    pub(super) fn parse_hash_layer(label: &str) -> Option<HashLayer> {
        match label {
            "ecs" => Some(HashLayer::Ecs),
            "physics" => Some(HashLayer::Physics),
            "nav" => Some(HashLayer::Nav),
            "input" => Some(HashLayer::Input),
            "rng_clock" => Some(HashLayer::RngClock),
            "animation" => Some(HashLayer::Animation),
            _ => None,
        }
    }
}

mod hash_layer_set_serde {
    use std::collections::BTreeSet;

    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
    use unbound_engine_core::HashLayer;

    use super::hash_layer_serde::parse_hash_layer;

    pub fn serialize<S>(layers: &BTreeSet<HashLayer>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let labels: Vec<&'static str> = layers.iter().map(|layer| layer.as_str()).collect();
        labels.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<BTreeSet<HashLayer>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let labels = Vec::<String>::deserialize(deserializer)?;
        let mut set = BTreeSet::new();
        for label in labels {
            let layer = parse_hash_layer(&label).ok_or_else(|| {
                de::Error::unknown_variant(
                    &label,
                    &["ecs", "physics", "nav", "input", "rng_clock", "animation"],
                )
            })?;
            set.insert(layer);
        }
        Ok(set)
    }
}

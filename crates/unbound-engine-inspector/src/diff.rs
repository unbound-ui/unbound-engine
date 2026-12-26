use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use unbound_engine_core::HashLayer;

use crate::error::InspectorError;
use crate::protocol::{
    WorldSummary, deserialize_json, deserialize_ron, serialize_json, serialize_ron,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldLayerDiff {
    #[serde(with = "hash_layer_serde")]
    pub layer: HashLayer,
    pub before_hash: String,
    pub after_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldSummaryDiff {
    pub before_tick: u64,
    pub after_tick: u64,
    pub tick_delta: i64,
    pub before_frame_count: u64,
    pub after_frame_count: u64,
    pub frame_delta: i64,
    pub before_total_entity_count: usize,
    pub after_total_entity_count: usize,
    pub total_entity_delta: i64,
    pub before_matched_entity_count: usize,
    pub after_matched_entity_count: usize,
    pub matched_entity_delta: i64,
    pub world_hash_changed: bool,
    pub before_world_hash: String,
    pub after_world_hash: String,
    #[serde(with = "hash_layer_set_serde")]
    pub changed_layers: BTreeSet<HashLayer>,
    pub layer_diffs: Vec<WorldLayerDiff>,
}

impl WorldSummaryDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tick_delta == 0
            && self.frame_delta == 0
            && self.total_entity_delta == 0
            && self.matched_entity_delta == 0
            && !self.world_hash_changed
            && self.changed_layers.is_empty()
    }

    #[must_use]
    pub fn has_hash_changes(&self) -> bool {
        self.world_hash_changed || !self.changed_layers.is_empty()
    }

    #[must_use]
    pub fn layer_changed(&self, layer: HashLayer) -> bool {
        self.changed_layers.contains(&layer)
    }

    #[must_use]
    pub fn only_layer_changed(&self, layer: HashLayer) -> bool {
        self.changed_layers.len() == 1 && self.changed_layers.contains(&layer)
    }

    #[must_use]
    pub fn only_layers_changed(&self, expected: &[HashLayer]) -> bool {
        let expected_set: BTreeSet<HashLayer> = expected.iter().copied().collect();
        self.changed_layers == expected_set
    }

    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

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

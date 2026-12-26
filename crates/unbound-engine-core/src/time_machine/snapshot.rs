use std::collections::BTreeMap;
use std::mem::size_of;

use crate::hash::{HashLayer, LayeredWorldHash, blake3_hash};
use crate::pie::PieParticipant;
use crate::time_machine::TimeMachineError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TickHashSample {
    pub tick: u64,
    pub world_hash: LayeredWorldHash,
}

impl TickHashSample {
    #[must_use]
    pub const fn new(tick: u64, world_hash: LayeredWorldHash) -> Self {
        Self { tick, world_hash }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerSnapshotBlob {
    pub layer: HashLayer,
    pub participant_name: String,
    pub payload: Vec<u8>,
    pub state_hash: [u8; 32],
}

impl LayerSnapshotBlob {
    #[must_use]
    pub fn new(layer: HashLayer, participant_name: impl Into<String>, payload: Vec<u8>) -> Self {
        let state_hash = blake3_hash(&payload);
        Self {
            layer,
            participant_name: participant_name.into(),
            payload,
            state_hash,
        }
    }

    #[must_use]
    pub fn with_explicit_hash(
        layer: HashLayer,
        participant_name: impl Into<String>,
        payload: Vec<u8>,
        state_hash: [u8; 32],
    ) -> Self {
        Self {
            layer,
            participant_name: participant_name.into(),
            payload,
            state_hash,
        }
    }

    #[must_use]
    pub fn verify_payload_hash(&self) -> bool {
        blake3_hash(&self.payload) == self.state_hash
    }

    #[must_use]
    pub fn byte_size(&self) -> usize {
        size_of::<Self>() + self.participant_name.len() + self.payload.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyframeSnapshot {
    pub tick: u64,
    pub world_hash: LayeredWorldHash,
    pub layers: BTreeMap<HashLayer, LayerSnapshotBlob>,
    pub participant_hashes: BTreeMap<String, [u8; 32]>,
}

impl KeyframeSnapshot {
    #[must_use]
    pub fn new(
        tick: u64,
        world_hash: LayeredWorldHash,
        layers: BTreeMap<HashLayer, LayerSnapshotBlob>,
        participant_hashes: BTreeMap<String, [u8; 32]>,
    ) -> Self {
        Self {
            tick,
            world_hash,
            layers,
            participant_hashes,
        }
    }

    pub fn from_blobs(tick: u64, blobs: Vec<LayerSnapshotBlob>) -> Result<Self, TimeMachineError> {
        let mut layers = BTreeMap::new();
        let mut layer_hashes = BTreeMap::new();
        let mut participant_hashes = BTreeMap::new();

        for blob in blobs {
            if layers.contains_key(&blob.layer) {
                return Err(TimeMachineError::DuplicateParticipantLayer {
                    layer: blob.layer,
                    participant_name: blob.participant_name,
                });
            }
            layer_hashes.insert(blob.layer, blob.state_hash);
            participant_hashes.insert(blob.participant_name.clone(), blob.state_hash);
            layers.insert(blob.layer, blob);
        }

        let world_hash = LayeredWorldHash::from_layer_map(&layer_hashes);
        Ok(Self {
            tick,
            world_hash,
            layers,
            participant_hashes,
        })
    }

    #[must_use]
    pub fn layer_blob(&self, layer: HashLayer) -> Option<&LayerSnapshotBlob> {
        self.layers.get(&layer)
    }

    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        let layers_bytes: usize = self
            .layers
            .values()
            .map(|blob| size_of::<HashLayer>() + blob.byte_size())
            .sum();
        let participant_bytes: usize = self
            .participant_hashes
            .keys()
            .map(|name| size_of::<String>() + name.len() + size_of::<[u8; 32]>())
            .sum();
        size_of::<Self>() + layers_bytes + participant_bytes
    }

    pub fn verify_integrity(
        &self,
        verify_blob_payload_hashes: bool,
    ) -> Result<(), TimeMachineError> {
        if !self.world_hash.verify_world_hash() {
            return Err(TimeMachineError::TamperedWorldHash { tick: self.tick });
        }

        for (&key_layer, blob) in &self.layers {
            if key_layer != blob.layer {
                return Err(TimeMachineError::LayerKeyMismatch {
                    tick: self.tick,
                    expected: key_layer,
                    actual: blob.layer,
                });
            }
            if verify_blob_payload_hashes && !blob.verify_payload_hash() {
                return Err(TimeMachineError::PayloadHashMismatch {
                    tick: self.tick,
                    layer: key_layer,
                });
            }
        }

        Ok(())
    }
}

pub trait TimeMachineParticipant: PieParticipant {
    fn hash_layer(&self) -> HashLayer;

    fn encode_snapshot_blob(&self) -> Vec<u8>;

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError>;
}

pub fn capture_keyframe_from_participants(
    tick: u64,
    participants: &mut [&mut dyn TimeMachineParticipant],
) -> Result<KeyframeSnapshot, TimeMachineError> {
    let mut layers = BTreeMap::new();
    let mut layer_hashes = BTreeMap::new();
    let mut participant_hashes = BTreeMap::new();

    for participant in participants.iter_mut() {
        let layer = participant.hash_layer();
        let name = participant.participant_name().to_owned();
        if layers.contains_key(&layer) {
            return Err(TimeMachineError::DuplicateParticipantLayer {
                layer,
                participant_name: name,
            });
        }

        let payload = participant.encode_snapshot_blob();
        let state_hash = participant.state_hash();
        layer_hashes.insert(layer, state_hash);
        participant_hashes.insert(name.clone(), state_hash);
        layers.insert(
            layer,
            LayerSnapshotBlob::with_explicit_hash(layer, name, payload, state_hash),
        );
    }

    let world_hash = LayeredWorldHash::from_layer_map(&layer_hashes);
    Ok(KeyframeSnapshot::new(
        tick,
        world_hash,
        layers,
        participant_hashes,
    ))
}

pub fn restore_keyframe_to_participants(
    snapshot: &KeyframeSnapshot,
    participants: &mut [&mut dyn TimeMachineParticipant],
) -> Result<LayeredWorldHash, TimeMachineError> {
    snapshot.verify_integrity(false)?;

    let mut actual_layer_hashes = BTreeMap::new();
    for participant in participants.iter_mut() {
        let layer = participant.hash_layer();
        let Some(blob) = snapshot.layer_blob(layer) else {
            return Err(TimeMachineError::MissingLayerBlob {
                tick: snapshot.tick,
                layer,
            });
        };

        participant.reset_pie_state();
        participant.decode_snapshot_blob(&blob.payload)?;
        actual_layer_hashes.insert(layer, participant.state_hash());
    }

    let actual_world_hash = LayeredWorldHash::from_layer_map(&actual_layer_hashes);
    let diagnostic = snapshot.world_hash.diagnose_against(&actual_world_hash);
    if !diagnostic.is_consistent() {
        return Err(TimeMachineError::RestoreHashMismatch {
            tick: snapshot.tick,
            diagnostic: Box::new(diagnostic),
        });
    }

    Ok(actual_world_hash)
}

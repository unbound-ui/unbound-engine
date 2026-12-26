use std::collections::BTreeMap;

use unbound_engine_core::{KeyframeSnapshot, LayeredWorldHash};

use crate::types::{MAX_ALLOWED_ROLLBACK_FRAMES, NetError, NetInputBytes, PlayerHandle};

pub trait InputPredictor {
    fn predict(
        &self,
        player: PlayerHandle,
        tick: u64,
        last_confirmed: Option<(u64, &NetInputBytes)>,
    ) -> NetInputBytes;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RepeatLastConfirmedPredictor;

impl InputPredictor for RepeatLastConfirmedPredictor {
    fn predict(
        &self,
        _player: PlayerHandle,
        _tick: u64,
        last_confirmed: Option<(u64, &NetInputBytes)>,
    ) -> NetInputBytes {
        match last_confirmed {
            Some((_, input)) => *input,
            None => NetInputBytes::empty(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RollbackSnapshotRing {
    slots: Vec<Option<KeyframeSnapshot>>,
    valid: Vec<bool>,
}

impl RollbackSnapshotRing {
    pub fn new(max_rollback_frames: u8) -> Result<Self, NetError> {
        if !(1..=MAX_ALLOWED_ROLLBACK_FRAMES).contains(&max_rollback_frames) {
            return Err(NetError::InvalidConfig {
                field: "max_rollback_frames",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_ROLLBACK_FRAMES}, got {max_rollback_frames}"
                ),
            });
        }
        let capacity = usize::from(max_rollback_frames) + 1;
        Ok(Self {
            slots: vec![None; capacity],
            valid: vec![false; capacity],
        })
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn slot_for_tick(&self, tick: u64) -> usize {
        (tick % (self.slots.len() as u64)) as usize
    }

    pub fn store(&mut self, snapshot: KeyframeSnapshot) -> usize {
        let slot = self.slot_for_tick(snapshot.tick);
        self.slots[slot] = Some(snapshot);
        self.valid[slot] = true;
        slot
    }

    pub fn write_in_place<F>(&mut self, tick: u64, writer: F) -> usize
    where
        F: FnOnce(&mut KeyframeSnapshot),
    {
        let slot = self.slot_for_tick(tick);
        let entry = self.slots[slot].get_or_insert_with(|| {
            KeyframeSnapshot::new(
                tick,
                LayeredWorldHash::default(),
                BTreeMap::new(),
                BTreeMap::new(),
            )
        });
        entry.tick = tick;
        writer(entry);
        self.valid[slot] = true;
        slot
    }

    pub fn store_reusing(&mut self, snapshot: &KeyframeSnapshot) -> usize {
        self.write_in_place(snapshot.tick, |dst| {
            dst.world_hash = snapshot.world_hash;
            dst.layers
                .retain(|layer, _| snapshot.layers.contains_key(layer));
            for (&layer, src_blob) in &snapshot.layers {
                if let Some(dst_blob) = dst.layers.get_mut(&layer) {
                    dst_blob.layer = src_blob.layer;
                    if dst_blob.participant_name != src_blob.participant_name {
                        dst_blob.participant_name.clear();
                        dst_blob
                            .participant_name
                            .push_str(&src_blob.participant_name);
                    }
                    dst_blob.payload.clear();
                    dst_blob.payload.extend_from_slice(&src_blob.payload);
                    dst_blob.state_hash = src_blob.state_hash;
                } else {
                    dst.layers.insert(layer, src_blob.clone());
                }
            }

            dst.participant_hashes
                .retain(|name, _| snapshot.participant_hashes.contains_key(name));
            for (name, &hash) in &snapshot.participant_hashes {
                if let Some(dst_hash) = dst.participant_hashes.get_mut(name.as_str()) {
                    *dst_hash = hash;
                } else {
                    dst.participant_hashes.insert(name.clone(), hash);
                }
            }
        })
    }

    pub fn take_slot_for_reuse(&mut self, tick: u64) -> Option<KeyframeSnapshot> {
        let slot = self.slot_for_tick(tick);
        self.valid[slot] = false;
        self.slots[slot].take()
    }

    #[must_use]
    pub fn get(&self, tick: u64) -> Option<&KeyframeSnapshot> {
        let slot = self.slot_for_tick(tick);
        if !self.valid[slot] {
            return None;
        }
        self.slots[slot].as_ref().filter(|snap| snap.tick == tick)
    }

    #[must_use]
    pub fn get_slot(&self, slot: usize) -> Option<&KeyframeSnapshot> {
        if !self.valid.get(slot).copied().unwrap_or(false) {
            return None;
        }
        self.slots.get(slot).and_then(Option::as_ref)
    }

    #[must_use]
    pub fn latest_tick(&self) -> Option<u64> {
        self.slots
            .iter()
            .zip(self.valid.iter())
            .filter_map(|(slot, &is_valid)| {
                if is_valid {
                    slot.as_ref().map(|snap| snap.tick)
                } else {
                    None
                }
            })
            .max()
    }

    #[must_use]
    pub fn oldest_tick(&self) -> Option<u64> {
        self.slots
            .iter()
            .zip(self.valid.iter())
            .filter_map(|(slot, &is_valid)| {
                if is_valid {
                    slot.as_ref().map(|snap| snap.tick)
                } else {
                    None
                }
            })
            .min()
    }

    pub fn clear(&mut self) {
        self.valid.fill(false);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use unbound_engine_core::{HashLayer, KeyframeSnapshot, LayerSnapshotBlob, LayeredWorldHash};

    use super::{InputPredictor, RepeatLastConfirmedPredictor, RollbackSnapshotRing};
    use crate::types::{NetInputBytes, PlayerHandle};

    fn dummy_snapshot(tick: u64) -> KeyframeSnapshot {
        let mut layers = BTreeMap::new();
        layers.insert(
            HashLayer::Ecs,
            LayerSnapshotBlob::with_explicit_hash(
                HashLayer::Ecs,
                "ecs",
                vec![tick as u8; 32],
                [tick as u8; 32],
            ),
        );
        KeyframeSnapshot::new(tick, LayeredWorldHash::default(), layers, BTreeMap::new())
    }

    #[test]
    fn snapshot_ring_overwrites_in_place_without_monotonic_errors() {
        let mut ring = RollbackSnapshotRing::new(4).unwrap();
        assert_eq!(ring.capacity(), 5);

        for tick in 0..8 {
            ring.store(dummy_snapshot(tick));
        }
        assert!(ring.get(2).is_none());
        assert_eq!(ring.get(3).unwrap().tick, 3);
        assert_eq!(ring.get(7).unwrap().tick, 7);
        assert_eq!(ring.oldest_tick(), Some(3));
        assert_eq!(ring.latest_tick(), Some(7));

        ring.store(dummy_snapshot(5));
        assert_eq!(ring.get(5).unwrap().tick, 5);
    }

    #[test]
    fn snapshot_ring_reuses_slot_payload_capacity_across_overwrites_and_clear() {
        let mut ring = RollbackSnapshotRing::new(4).unwrap();
        for tick in 0..5 {
            ring.store(dummy_snapshot(tick));
        }

        let ptr_before = ring
            .get(0)
            .unwrap()
            .layer_blob(HashLayer::Ecs)
            .unwrap()
            .payload
            .as_ptr();
        let cap_before = ring
            .get(0)
            .unwrap()
            .layer_blob(HashLayer::Ecs)
            .unwrap()
            .payload
            .capacity();

        ring.write_in_place(5, |snap| {
            let blob = snap.layers.get_mut(&HashLayer::Ecs).unwrap();
            blob.payload.clear();
            blob.payload.extend_from_slice(&[0xAB; 16]);
            blob.state_hash = [0xAB; 32];
        });

        let after_blob = ring.get(5).unwrap().layer_blob(HashLayer::Ecs).unwrap();
        assert_eq!(after_blob.payload.as_ptr(), ptr_before);
        assert_eq!(after_blob.payload.capacity(), cap_before);
        assert_eq!(after_blob.payload.as_slice(), &[0xAB; 16]);

        ring.clear();
        assert!(ring.get(5).is_none());
        assert!(ring.latest_tick().is_none());
        assert!(ring.oldest_tick().is_none());

        ring.write_in_place(10, |snap| {
            let blob = snap.layers.get_mut(&HashLayer::Ecs).unwrap();
            blob.payload.clear();
            blob.payload.extend_from_slice(&[0xCD; 24]);
        });
        let reused_blob = ring.get(10).unwrap().layer_blob(HashLayer::Ecs).unwrap();
        assert_eq!(reused_blob.payload.as_ptr(), ptr_before);
        assert_eq!(reused_blob.payload.as_slice(), &[0xCD; 24]);
    }

    #[test]
    fn repeat_last_confirmed_predictor_uses_last_or_empty() {
        let predictor = RepeatLastConfirmedPredictor;
        assert_eq!(
            predictor.predict(PlayerHandle(1), 0, None),
            NetInputBytes::empty()
        );
        let confirmed = NetInputBytes::from_slice(&[1, 0, 1]).unwrap();
        assert_eq!(
            predictor.predict(PlayerHandle(1), 5, Some((4, &confirmed))),
            confirmed
        );
    }
}

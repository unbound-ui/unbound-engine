use unbound_engine_core::KeyframeSnapshot;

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
            Some((_, input)) => input.clone(),
            None => NetInputBytes::empty(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RollbackSnapshotRing {
    slots: Vec<Option<KeyframeSnapshot>>,
}

impl RollbackSnapshotRing {
    pub fn new(max_rollback_frames: u8) -> Result<Self, NetError> {
        if max_rollback_frames == 0 || max_rollback_frames > MAX_ALLOWED_ROLLBACK_FRAMES {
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
        slot
    }

    #[must_use]
    pub fn get(&self, tick: u64) -> Option<&KeyframeSnapshot> {
        let slot = self.slot_for_tick(tick);
        self.slots[slot].as_ref().filter(|snap| snap.tick == tick)
    }

    #[must_use]
    pub fn get_slot(&self, slot: usize) -> Option<&KeyframeSnapshot> {
        self.slots.get(slot).and_then(Option::as_ref)
    }

    #[must_use]
    pub fn latest_tick(&self) -> Option<u64> {
        self.slots
            .iter()
            .filter_map(|slot| slot.as_ref().map(|snap| snap.tick))
            .max()
    }

    #[must_use]
    pub fn oldest_tick(&self) -> Option<u64> {
        self.slots
            .iter()
            .filter_map(|slot| slot.as_ref().map(|snap| snap.tick))
            .min()
    }

    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use unbound_engine_core::{KeyframeSnapshot, LayeredWorldHash};

    use super::{InputPredictor, RepeatLastConfirmedPredictor, RollbackSnapshotRing};
    use crate::types::{NetInputBytes, PlayerHandle};

    fn dummy_snapshot(tick: u64) -> KeyframeSnapshot {
        KeyframeSnapshot::new(
            tick,
            LayeredWorldHash::default(),
            BTreeMap::new(),
            BTreeMap::new(),
        )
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

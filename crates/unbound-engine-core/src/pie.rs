pub trait PieParticipant {
    fn participant_name(&self) -> &'static str;

    fn capture_pie_snapshot(&mut self);

    fn reset_pie_state(&mut self);

    fn restore_pie_snapshot(&mut self);

    fn state_hash(&self) -> [u8; 32];
}

#[cfg(test)]
mod tests {
    use super::PieParticipant;
    use crate::hash::Blake3Hasher;

    #[derive(Default)]
    struct DummyParticipant {
        editing_value: u64,
        transient_queue: Vec<u32>,
        snapshot: Option<u64>,
    }

    impl PieParticipant for DummyParticipant {
        fn participant_name(&self) -> &'static str {
            "dummy"
        }

        fn capture_pie_snapshot(&mut self) {
            self.snapshot = Some(self.editing_value);
        }

        fn reset_pie_state(&mut self) {
            self.transient_queue.clear();
        }

        fn restore_pie_snapshot(&mut self) {
            if let Some(saved) = self.snapshot.take() {
                self.editing_value = saved;
            }
        }

        fn state_hash(&self) -> [u8; 32] {
            let mut hasher = Blake3Hasher::new();
            hasher.write_u64(self.editing_value);
            hasher.write_u64(self.transient_queue.len() as u64);
            for &item in &self.transient_queue {
                hasher.write_u32(item);
            }
            hasher.finalize()
        }
    }

    #[test]
    fn pie_participant_roundtrip_restores_exact_hash() {
        let mut p = DummyParticipant {
            editing_value: 42,
            transient_queue: Vec::new(),
            snapshot: None,
        };
        let before = p.state_hash();
        p.capture_pie_snapshot();

        p.editing_value = 999;
        p.transient_queue.extend_from_slice(&[1, 2, 3]);
        assert_ne!(p.state_hash(), before);

        p.reset_pie_state();
        p.restore_pie_snapshot();
        assert_eq!(p.participant_name(), "dummy");
        assert_eq!(p.state_hash(), before);
    }
}

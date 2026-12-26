pub mod diff;
pub mod snapshot;
pub mod timeline;

use std::fmt;

use crate::hash::{HashLayer, WorldHashDiagnostic};

pub use diff::{
    DesyncDiff, DesyncSearchStrategy, DesyncStatus, diff_snapshot_timelines, diff_timelines,
};
pub use snapshot::{
    KeyframeSnapshot, LayerSnapshotBlob, TickHashSample, TimeMachineParticipant,
    capture_keyframe_from_participants, restore_keyframe_to_participants,
};
pub use timeline::{
    BranchTakeoverOutcome, EvictionPolicy, EvictionSummary, SeekOutcome, SnapshotTimeline,
    TimeMachineDriver, TimelineConfig,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeMachineError {
    InvalidConfig {
        reason: &'static str,
    },
    NonMonotonicTick {
        latest_tick: u64,
        attempted_tick: u64,
    },
    TamperedWorldHash {
        tick: u64,
    },
    LayerKeyMismatch {
        tick: u64,
        expected: HashLayer,
        actual: HashLayer,
    },
    PayloadHashMismatch {
        tick: u64,
        layer: HashLayer,
    },
    MissingLayerBlob {
        tick: u64,
        layer: HashLayer,
    },
    DuplicateParticipantLayer {
        layer: HashLayer,
        participant_name: String,
    },
    SnapshotExceedsBudget {
        tick: u64,
        snapshot_bytes: usize,
        max_memory_bytes: usize,
    },
    NoPrecedingKeyframe {
        target_tick: u64,
        earliest_keyframe_tick: Option<u64>,
    },
    TargetTickOutOfRange {
        target_tick: u64,
        latest_tick: Option<u64>,
    },
    RestoreHashMismatch {
        tick: u64,
        diagnostic: Box<WorldHashDiagnostic>,
    },
    ReplayDivergence {
        tick: u64,
        diagnostic: Box<WorldHashDiagnostic>,
    },
    ParticipantDecodeFailed {
        participant_name: String,
        detail: String,
    },
    DriverError {
        tick: u64,
        detail: String,
    },
}

impl fmt::Display for TimeMachineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { reason } => {
                write!(f, "invalid time machine config: {reason}")
            }
            Self::NonMonotonicTick {
                latest_tick,
                attempted_tick,
            } => write!(
                f,
                "non-monotonic tick {attempted_tick} after latest tick {latest_tick}"
            ),
            Self::TamperedWorldHash { tick } => {
                write!(f, "layered world hash failed verification at tick {tick}")
            }
            Self::LayerKeyMismatch {
                tick,
                expected,
                actual,
            } => write!(
                f,
                "layer blob key mismatch at tick {tick}: expected {}, got {}",
                expected.as_str(),
                actual.as_str()
            ),
            Self::PayloadHashMismatch { tick, layer } => write!(
                f,
                "snapshot payload hash mismatch at tick {tick} for layer {}",
                layer.as_str()
            ),
            Self::MissingLayerBlob { tick, layer } => write!(
                f,
                "missing snapshot blob at tick {tick} for layer {}",
                layer.as_str()
            ),
            Self::DuplicateParticipantLayer {
                layer,
                participant_name,
            } => write!(
                f,
                "duplicate participant `{participant_name}` mapped to layer {}",
                layer.as_str()
            ),
            Self::SnapshotExceedsBudget {
                tick,
                snapshot_bytes,
                max_memory_bytes,
            } => write!(
                f,
                "keyframe at tick {tick} requires {snapshot_bytes} bytes, exceeding budget {max_memory_bytes}"
            ),
            Self::NoPrecedingKeyframe {
                target_tick,
                earliest_keyframe_tick,
            } => write!(
                f,
                "no preceding keyframe at or before tick {target_tick} (earliest={earliest_keyframe_tick:?})"
            ),
            Self::TargetTickOutOfRange {
                target_tick,
                latest_tick,
            } => write!(
                f,
                "target tick {target_tick} exceeds timeline latest tick {latest_tick:?}"
            ),
            Self::RestoreHashMismatch { tick, diagnostic } => write!(
                f,
                "restored state hash mismatch at tick {tick}: {}",
                diagnostic.format_report()
            ),
            Self::ReplayDivergence { tick, diagnostic } => write!(
                f,
                "deterministic replay diverged at tick {tick}: {}",
                diagnostic.format_report()
            ),
            Self::ParticipantDecodeFailed {
                participant_name,
                detail,
            } => write!(
                f,
                "failed to decode snapshot for participant `{participant_name}`: {detail}"
            ),
            Self::DriverError { tick, detail } => {
                write!(f, "time machine driver error at tick {tick}: {detail}")
            }
        }
    }
}

impl std::error::Error for TimeMachineError {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::hash::{HashLayer, LayeredWorldHash, blake3_hash};

    use super::{
        DesyncSearchStrategy, DesyncStatus, EvictionPolicy, KeyframeSnapshot, LayerSnapshotBlob,
        SnapshotTimeline, TimeMachineError, TimelineConfig, diff_timelines,
    };

    #[test]
    fn keyframe_snapshot_detects_payload_tampering_and_duplicate_layers() {
        let mut blob = LayerSnapshotBlob::new(HashLayer::Ecs, "ecs", vec![1, 2, 3, 4]);
        assert!(blob.verify_payload_hash());
        let snapshot =
            KeyframeSnapshot::from_blobs(10, vec![blob.clone()]).expect("valid snapshot");
        assert!(snapshot.verify_integrity(true).is_ok());

        blob.payload[0] ^= 0xFF;
        assert!(!blob.verify_payload_hash());
        let mut bad_layers = BTreeMap::new();
        bad_layers.insert(HashLayer::Ecs, blob);
        let tampered = KeyframeSnapshot::new(10, snapshot.world_hash, bad_layers, BTreeMap::new());
        assert!(matches!(
            tampered.verify_integrity(true),
            Err(TimeMachineError::PayloadHashMismatch {
                tick: 10,
                layer: HashLayer::Ecs,
            })
        ));

        let dup_a = LayerSnapshotBlob::new(HashLayer::Nav, "nav_a", vec![1]);
        let dup_b = LayerSnapshotBlob::new(HashLayer::Nav, "nav_b", vec![2]);
        assert!(matches!(
            KeyframeSnapshot::from_blobs(11, vec![dup_a, dup_b]),
            Err(TimeMachineError::DuplicateParticipantLayer {
                layer: HashLayer::Nav,
                ..
            })
        ));
    }

    #[test]
    fn timeline_rejects_non_monotonic_ticks_and_tracks_nearest_keyframe() {
        let cfg = TimelineConfig::new(5, 8, 64 * 1024, EvictionPolicy::RingOldest, true);
        let mut tl = SnapshotTimeline::new(1, cfg).expect("valid config");
        let h0 = LayeredWorldHash::default();
        let h5 = h0.with_layer(HashLayer::Physics, blake3_hash(b"p5"));

        tl.record_tick_hash(0, h0).expect("tick 0");
        tl.record_tick_hash(5, h5).expect("tick 5");
        assert!(matches!(
            tl.record_tick_hash(3, h0),
            Err(TimeMachineError::NonMonotonicTick {
                latest_tick: 5,
                attempted_tick: 3,
            })
        ));

        let kf = KeyframeSnapshot::from_blobs(
            10,
            vec![LayerSnapshotBlob::new(HashLayer::Ecs, "ecs", vec![9, 8])],
        )
        .expect("kf");
        let _ = tl.record_keyframe(kf).expect("record kf 10");
        assert_eq!(tl.nearest_keyframe_at_or_before(9), None);
        assert_eq!(
            tl.nearest_keyframe_at_or_before(10).map(|k| k.tick),
            Some(10)
        );
        assert_eq!(
            tl.nearest_keyframe_at_or_before(42).map(|k| k.tick),
            Some(10)
        );
    }

    #[test]
    fn diff_timelines_detects_tampered_world_hash_even_when_layers_match() {
        let base = LayeredWorldHash::from_layers(
            blake3_hash(b"e"),
            blake3_hash(b"p"),
            blake3_hash(b"n"),
            blake3_hash(b"i"),
            blake3_hash(b"r"),
            blake3_hash(b"a"),
        );
        let mut tampered = base;
        tampered.world_hash[0] ^= 0x01;

        let mut expected = BTreeMap::new();
        expected.insert(0, base);
        expected.insert(1, base);
        let mut actual = BTreeMap::new();
        actual.insert(0, base);
        actual.insert(1, tampered);

        let diff = diff_timelines(&expected, &actual, DesyncSearchStrategy::Binary);
        assert_eq!(diff.status, DesyncStatus::Diverged);
        assert_eq!(diff.first_divergent_tick, Some(1));
        assert_eq!(diff.first_divergent_layer, None);
        assert!(
            diff.diagnostic
                .as_ref()
                .is_some_and(|d| d.has_tampered_world_hash())
        );
    }
}

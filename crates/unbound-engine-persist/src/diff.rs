//! Deterministic incremental snapshot diffing and patching over `BTreeMap` state.
//!
//! All operations are pure CPU, strictly ordered by key (`Ord`), and free of
//! unordered maps/sets or wall-clock dependencies.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::envelope::{PayloadEncoding, compute_content_digest, encode_payload};
use crate::error::{PersistError, PersistResult};

/// Per-key state transition captured in a [`SnapshotDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnapshotEntryDiff<V> {
    /// Entry did not exist in the base snapshot and was inserted in the target snapshot.
    Added(V),
    /// Entry existed in the base snapshot and was removed in the target snapshot.
    Removed(V),
    /// Entry existed in both snapshots with a changed value.
    Modified {
        /// Value recorded in the base snapshot.
        before: V,
        /// Value recorded in the target snapshot.
        after: V,
    },
}

/// Deterministic incremental delta between two ordered key-value snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotDiff<K: Ord, V> {
    entries: BTreeMap<K, SnapshotEntryDiff<V>>,
}

impl<K: Ord, V> Default for SnapshotDiff<K, V> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

impl<K, V> SnapshotDiff<K, V>
where
    K: Ord,
{
    /// Returns the ordered map of per-key delta entries.
    #[must_use]
    pub fn entries(&self) -> &BTreeMap<K, SnapshotEntryDiff<V>> {
        &self.entries
    }

    /// Returns `true` when there are no differences between base and target.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of changed keys in this diff.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

impl<K, V> SnapshotDiff<K, V>
where
    K: Ord + Clone,
    V: PartialEq + Clone,
{
    /// Computes the minimal deterministic diff transforming `base` into `target`.
    #[must_use]
    pub fn compute(base: &BTreeMap<K, V>, target: &BTreeMap<K, V>) -> Self {
        let mut entries = BTreeMap::new();

        for (key, base_val) in base {
            match target.get(key) {
                None => {
                    entries.insert(key.clone(), SnapshotEntryDiff::Removed(base_val.clone()));
                }
                Some(target_val) if target_val != base_val => {
                    entries.insert(
                        key.clone(),
                        SnapshotEntryDiff::Modified {
                            before: base_val.clone(),
                            after: target_val.clone(),
                        },
                    );
                }
                Some(_) => {}
            }
        }

        for (key, target_val) in target {
            if !base.contains_key(key) {
                entries.insert(key.clone(), SnapshotEntryDiff::Added(target_val.clone()));
            }
        }

        Self { entries }
    }

    /// Applies this diff to `base` and returns a reconstructed target snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`PersistError::SnapshotDiffConflict`] if `base` does not match
    /// the preconditions recorded in the diff (such as adding an already existing
    /// key or modifying/removing a missing or mismatched value).
    pub fn apply(&self, base: &BTreeMap<K, V>) -> PersistResult<BTreeMap<K, V>>
    where
        K: fmt::Display,
    {
        let mut next = base.clone();

        for (key, change) in &self.entries {
            match change {
                SnapshotEntryDiff::Added(val) => {
                    if next.contains_key(key) {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: key.to_string(),
                            reason: String::from("cannot add key that already exists in base"),
                        });
                    }
                    next.insert(key.clone(), val.clone());
                }
                SnapshotEntryDiff::Removed(expected) => {
                    let Some(existing) = next.get(key) else {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: key.to_string(),
                            reason: String::from("cannot remove key missing from base"),
                        });
                    };
                    if existing != expected {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: key.to_string(),
                            reason: String::from(
                                "base value does not match expected removed value",
                            ),
                        });
                    }
                    next.remove(key);
                }
                SnapshotEntryDiff::Modified { before, after } => {
                    let Some(existing) = next.get(key) else {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: key.to_string(),
                            reason: String::from("cannot modify key missing from base"),
                        });
                    };
                    if existing != before {
                        return Err(PersistError::SnapshotDiffConflict {
                            key: key.to_string(),
                            reason: String::from(
                                "base value does not match expected pre-modification value",
                            ),
                        });
                    }
                    next.insert(key.clone(), after.clone());
                }
            }
        }

        Ok(next)
    }
}

impl<K, V> SnapshotDiff<K, V>
where
    K: Ord + Serialize,
    V: Serialize,
{
    /// Computes a deterministic 32-byte BLAKE3 digest over the canonical encoding of this diff.
    ///
    /// # Errors
    ///
    /// Returns [`PersistError::MsgPackEncode`] if serialization fails.
    pub fn content_digest(&self) -> PersistResult<[u8; 32]> {
        let encoded = encode_payload(self, PayloadEncoding::MsgPackNamed)?;
        Ok(compute_content_digest(&encoded))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{SnapshotDiff, SnapshotEntryDiff};
    use crate::error::PersistError;

    #[test]
    fn compute_apply_and_digest_are_deterministic() {
        let mut base = BTreeMap::new();
        base.insert(1_u64, String::from("alpha"));
        base.insert(2_u64, String::from("beta"));

        let mut target = BTreeMap::new();
        target.insert(1_u64, String::from("alpha_v2"));
        target.insert(3_u64, String::from("gamma"));

        let diff_a = SnapshotDiff::compute(&base, &target);
        let diff_b = SnapshotDiff::compute(&base, &target);
        assert_eq!(diff_a, diff_b);
        assert_eq!(diff_a.len(), 3);
        assert_eq!(
            diff_a.entries().get(&1),
            Some(&SnapshotEntryDiff::Modified {
                before: String::from("alpha"),
                after: String::from("alpha_v2"),
            })
        );
        assert_eq!(
            diff_a.entries().get(&2),
            Some(&SnapshotEntryDiff::Removed(String::from("beta")))
        );
        assert_eq!(
            diff_a.entries().get(&3),
            Some(&SnapshotEntryDiff::Added(String::from("gamma")))
        );

        let Ok(digest_a) = diff_a.content_digest() else {
            panic!("digest_a failed");
        };
        let Ok(digest_b) = diff_b.content_digest() else {
            panic!("digest_b failed");
        };
        assert_eq!(digest_a, digest_b);

        let Ok(rebuilt) = diff_a.apply(&base) else {
            panic!("apply failed");
        };
        assert_eq!(rebuilt, target);
    }

    #[test]
    fn apply_rejects_conflicting_base_without_panic() {
        let mut base = BTreeMap::new();
        base.insert(1_u64, String::from("alpha"));

        let mut target = BTreeMap::new();
        target.insert(1_u64, String::from("beta"));

        let diff = SnapshotDiff::compute(&base, &target);

        let mut stale_base = BTreeMap::new();
        stale_base.insert(1_u64, String::from("unexpected"));

        let err = diff.apply(&stale_base);
        assert!(matches!(
            err,
            Err(PersistError::SnapshotDiffConflict { .. })
        ));
    }
}

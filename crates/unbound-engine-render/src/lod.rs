//! Anti-flicker distance-based Level-of-Detail (LOD) selector with hysteresis bands.

/// Distance-based LOD selector with symmetric hysteresis bands around each threshold.
///
/// Given sorted positive distance thresholds `[t_0, t_1, ..., t_{n-1}]`, the selector
/// manages `n + 1` LOD levels (`0` = highest detail, `n` = lowest detail).
///
/// Transition rules for a threshold `t` with `hysteresis_ratio = r`:
/// - Coarsening (`lod -> lod + 1`, moving farther): requires `distance >= t * (1.0 + r)`.
/// - Refining (`lod -> lod - 1`, moving closer): requires `distance < t * (1.0 - r)`.
///
/// Objects oscillating within `[t * (1.0 - r), t * (1.0 + r))` remain on their current
/// LOD level with zero flicker.
#[derive(Debug, Clone, PartialEq)]
pub struct LodHysteresisSelector {
    thresholds: Vec<f32>,
    hysteresis_ratio: f32,
}

impl Default for LodHysteresisSelector {
    fn default() -> Self {
        Self::new(vec![15.0, 40.0, 90.0], 0.10)
    }
}

impl LodHysteresisSelector {
    /// Maximum allowed hysteresis ratio (`0.45`) to keep adjacent bands well-separated.
    pub const MAX_HYSTERESIS_RATIO: f32 = 0.45;

    /// Creates a new LOD selector from distance thresholds and a hysteresis ratio.
    ///
    /// Non-finite or non-positive thresholds are discarded; remaining thresholds are
    /// sorted ascending and deduplicated. `hysteresis_ratio` is clamped to
    /// `[0.0, Self::MAX_HYSTERESIS_RATIO]` (non-finite values default to `0.0`).
    #[must_use]
    pub fn new(thresholds: impl Into<Vec<f32>>, hysteresis_ratio: f32) -> Self {
        let mut clean: Vec<f32> = thresholds
            .into()
            .into_iter()
            .filter(|t| t.is_finite() && *t > 0.0)
            .collect();
        clean.sort_by(f32::total_cmp);
        clean.dedup();

        let safe_ratio = if hysteresis_ratio.is_finite() {
            hysteresis_ratio.clamp(0.0, Self::MAX_HYSTERESIS_RATIO)
        } else {
            0.0
        };

        Self {
            thresholds: clean,
            hysteresis_ratio: safe_ratio,
        }
    }

    /// Returns the sorted positive distance thresholds.
    #[inline]
    #[must_use]
    pub fn thresholds(&self) -> &[f32] {
        &self.thresholds
    }

    /// Returns the active hysteresis ratio in `[0.0, Self::MAX_HYSTERESIS_RATIO]`.
    #[inline]
    #[must_use]
    pub const fn hysteresis_ratio(&self) -> f32 {
        self.hysteresis_ratio
    }

    /// Returns the total number of LOD levels (`thresholds.len() + 1`).
    #[inline]
    #[must_use]
    pub fn lod_count(&self) -> usize {
        self.thresholds.len() + 1
    }

    /// Returns the coarsest (maximum) LOD index (`thresholds.len()`).
    #[inline]
    #[must_use]
    pub fn max_lod(&self) -> usize {
        self.thresholds.len()
    }

    /// Selects an initial LOD level without hysteresis for a freshly spawned object.
    ///
    /// Non-finite distances safely resolve to `0`; negative distances are clamped to `0.0`.
    #[must_use]
    pub fn select_initial(&self, distance: f32) -> usize {
        if !distance.is_finite() {
            return 0;
        }
        let dist = distance.max(0.0);
        for (idx, &threshold) in self.thresholds.iter().enumerate() {
            if dist < threshold {
                return idx;
            }
        }
        self.thresholds.len()
    }

    /// Updates the LOD level for an object currently at `current_lod` and `distance`.
    ///
    /// - Out-of-range `current_lod` values are clamped to `self.max_lod()`.
    /// - Non-finite `distance` values safely preserve the clamped `current_lod`.
    /// - Multi-level jumps (e.g. camera cuts or teleports) converge in a single call.
    #[must_use]
    pub fn select(&self, current_lod: usize, distance: f32) -> usize {
        let mut lod = current_lod.min(self.thresholds.len());
        if !distance.is_finite() {
            return lod;
        }
        let dist = distance.max(0.0);
        let up_scale = 1.0 + self.hysteresis_ratio;
        let down_scale = 1.0 - self.hysteresis_ratio;

        while lod < self.thresholds.len() && dist >= self.thresholds[lod] * up_scale {
            lod += 1;
        }
        while lod > 0 && dist < self.thresholds[lod - 1] * down_scale {
            lod -= 1;
        }

        lod
    }

    /// Convenience helper that selects an initial LOD when `current_lod` is `None`,
    /// or applies hysteresis transitions when `Some(level)`.
    #[inline]
    #[must_use]
    pub fn select_or_init(&self, current_lod: Option<usize>, distance: f32) -> usize {
        match current_lod {
            Some(lod) => self.select(lod, distance),
            None => self.select_initial(distance),
        }
    }
}

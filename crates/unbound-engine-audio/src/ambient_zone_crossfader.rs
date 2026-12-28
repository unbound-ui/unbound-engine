use std::cmp::Reverse;
use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const AMBIENT_ZONE_CROSSFADER_HASH_DOMAIN: &[u8] = b"unbound.audio.ambient_zone_crossfader.v1";
pub const MAX_AMBIENT_GAIN_BPS: u16 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AmbientZoneId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AmbientLayerId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AmbientZoneSpec {
    pub zone_id: AmbientZoneId,
    pub priority: u16,
    pub hysteresis_ms: u32,
    pub fade_in_ms: u32,
    pub fade_out_ms: u32,
    pub exclusive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ZoneSample {
    pub zone_id: AmbientZoneId,
    pub proximity_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AmbientMixOutput {
    pub zone_gains_bps: BTreeMap<AmbientZoneId, u16>,
    pub layer_gains_bps: BTreeMap<AmbientLayerId, u16>,
    pub active_primary_zone: Option<AmbientZoneId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FadeDirection {
    Idle,
    FadingIn,
    FadingOut,
}

impl FadeDirection {
    #[must_use]
    const fn discriminant(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::FadingIn => 1,
            Self::FadingOut => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ZoneRuntimeState {
    spec: AmbientZoneSpec,
    raw_proximity_bps: u16,
    target_gain_bps: u16,
    current_gain_bps: u16,
    fade_direction: FadeDirection,
    fade_rem_num: u64,
}

impl ZoneRuntimeState {
    #[must_use]
    const fn new(spec: AmbientZoneSpec) -> Self {
        Self {
            spec,
            raw_proximity_bps: 0,
            target_gain_bps: 0,
            current_gain_bps: 0,
            fade_direction: FadeDirection::Idle,
            fade_rem_num: 0,
        }
    }

    fn reset_runtime(&mut self) {
        self.raw_proximity_bps = 0;
        self.target_gain_bps = 0;
        self.current_gain_bps = 0;
        self.fade_direction = FadeDirection::Idle;
        self.fade_rem_num = 0;
    }

    fn advance(&mut self, dt_ms: u32) {
        if self.current_gain_bps == self.target_gain_bps {
            self.fade_direction = FadeDirection::Idle;
            self.fade_rem_num = 0;
            return;
        }

        if self.target_gain_bps > self.current_gain_bps {
            if self.spec.fade_in_ms == 0 {
                self.current_gain_bps = self.target_gain_bps;
                self.fade_direction = FadeDirection::Idle;
                self.fade_rem_num = 0;
                return;
            }
            if self.fade_direction != FadeDirection::FadingIn {
                self.fade_direction = FadeDirection::FadingIn;
                self.fade_rem_num = 0;
            }
            if dt_ms == 0 {
                return;
            }
            let total = self
                .fade_rem_num
                .saturating_add(u64::from(MAX_AMBIENT_GAIN_BPS).saturating_mul(u64::from(dt_ms)));
            let denom = u64::from(self.spec.fade_in_ms);
            let step = total / denom;
            let rem = total % denom;
            let gap = u64::from(self.target_gain_bps - self.current_gain_bps);
            if step >= gap {
                self.current_gain_bps = self.target_gain_bps;
                self.fade_direction = FadeDirection::Idle;
                self.fade_rem_num = 0;
            } else {
                self.current_gain_bps = self.current_gain_bps.saturating_add(step as u16);
                self.fade_rem_num = rem;
            }
        } else {
            if self.spec.fade_out_ms == 0 {
                self.current_gain_bps = self.target_gain_bps;
                self.fade_direction = FadeDirection::Idle;
                self.fade_rem_num = 0;
                return;
            }
            if self.fade_direction != FadeDirection::FadingOut {
                self.fade_direction = FadeDirection::FadingOut;
                self.fade_rem_num = 0;
            }
            if dt_ms == 0 {
                return;
            }
            let total = self
                .fade_rem_num
                .saturating_add(u64::from(MAX_AMBIENT_GAIN_BPS).saturating_mul(u64::from(dt_ms)));
            let denom = u64::from(self.spec.fade_out_ms);
            let step = total / denom;
            let rem = total % denom;
            let gap = u64::from(self.current_gain_bps - self.target_gain_bps);
            if step >= gap {
                self.current_gain_bps = self.target_gain_bps;
                self.fade_direction = FadeDirection::Idle;
                self.fade_rem_num = 0;
            } else {
                self.current_gain_bps = self.current_gain_bps.saturating_sub(step as u16);
                self.fade_rem_num = rem;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LayerRuntimeState {
    start_gain_bps: u16,
    current_gain_bps: u16,
    target_gain_bps: u16,
    elapsed_ms: u32,
    fade_ms: u32,
}

impl LayerRuntimeState {
    #[must_use]
    const fn new(target_bps: u16, fade_ms: u32) -> Self {
        if fade_ms == 0 {
            Self {
                start_gain_bps: target_bps,
                current_gain_bps: target_bps,
                target_gain_bps: target_bps,
                elapsed_ms: 0,
                fade_ms: 0,
            }
        } else {
            Self {
                start_gain_bps: 0,
                current_gain_bps: 0,
                target_gain_bps: target_bps,
                elapsed_ms: 0,
                fade_ms,
            }
        }
    }

    fn set_target(&mut self, target_bps: u16, fade_ms: u32) {
        if fade_ms == 0 {
            self.start_gain_bps = target_bps;
            self.current_gain_bps = target_bps;
            self.target_gain_bps = target_bps;
            self.elapsed_ms = 0;
            self.fade_ms = 0;
            return;
        }
        if self.target_gain_bps == target_bps && self.fade_ms == fade_ms {
            return;
        }
        self.start_gain_bps = self.current_gain_bps;
        self.target_gain_bps = target_bps;
        self.elapsed_ms = 0;
        self.fade_ms = fade_ms;
    }

    fn advance(&mut self, dt_ms: u32) {
        if self.current_gain_bps == self.target_gain_bps {
            self.start_gain_bps = self.target_gain_bps;
            self.elapsed_ms = self.fade_ms;
            return;
        }
        if self.fade_ms == 0 {
            self.current_gain_bps = self.target_gain_bps;
            self.start_gain_bps = self.target_gain_bps;
            self.elapsed_ms = 0;
            return;
        }
        if dt_ms == 0 {
            return;
        }
        self.elapsed_ms = self.elapsed_ms.saturating_add(dt_ms).min(self.fade_ms);
        if self.elapsed_ms >= self.fade_ms {
            self.current_gain_bps = self.target_gain_bps;
            self.start_gain_bps = self.target_gain_bps;
            return;
        }
        let elapsed = u64::from(self.elapsed_ms);
        let duration = u64::from(self.fade_ms);
        if self.target_gain_bps >= self.start_gain_bps {
            let span = u64::from(self.target_gain_bps - self.start_gain_bps);
            let delta = (span.saturating_mul(elapsed) / duration) as u16;
            self.current_gain_bps = self.start_gain_bps.saturating_add(delta);
        } else {
            let span = u64::from(self.start_gain_bps - self.target_gain_bps);
            let delta = (span.saturating_mul(elapsed) / duration) as u16;
            self.current_gain_bps = self.start_gain_bps.saturating_sub(delta);
        }
    }
}

#[derive(Debug, Clone)]
struct CrossfaderPieSnapshot {
    max_active_zones: usize,
    zones: BTreeMap<AmbientZoneId, ZoneRuntimeState>,
    layers: BTreeMap<AmbientLayerId, LayerRuntimeState>,
    active_primary_zone: Option<AmbientZoneId>,
    pending_primary_zone: Option<AmbientZoneId>,
    pending_primary_elapsed_ms: u32,
}

#[derive(Debug, Clone)]
pub struct AmbientZoneCrossfader {
    max_active_zones: usize,
    zones: BTreeMap<AmbientZoneId, ZoneRuntimeState>,
    layers: BTreeMap<AmbientLayerId, LayerRuntimeState>,
    active_primary_zone: Option<AmbientZoneId>,
    pending_primary_zone: Option<AmbientZoneId>,
    pending_primary_elapsed_ms: u32,
    pie_snapshot: Option<CrossfaderPieSnapshot>,
}

impl AmbientZoneCrossfader {
    #[must_use]
    pub fn new(max_active_zones: usize) -> Self {
        Self {
            max_active_zones,
            zones: BTreeMap::new(),
            layers: BTreeMap::new(),
            active_primary_zone: None,
            pending_primary_zone: None,
            pending_primary_elapsed_ms: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn max_active_zones(&self) -> usize {
        self.max_active_zones
    }

    #[must_use]
    pub const fn active_primary_zone(&self) -> Option<AmbientZoneId> {
        self.active_primary_zone
    }

    #[must_use]
    pub fn registered_zone_count(&self) -> usize {
        self.zones.len()
    }

    #[must_use]
    pub fn zone_spec(&self, zone_id: AmbientZoneId) -> Option<AmbientZoneSpec> {
        self.zones.get(&zone_id).map(|entry| entry.spec)
    }

    pub fn register_zone(&mut self, spec: AmbientZoneSpec) {
        self.zones
            .entry(spec.zone_id)
            .and_modify(|entry| entry.spec = spec)
            .or_insert_with(|| ZoneRuntimeState::new(spec));
        self.recompute_zone_targets();
    }

    pub fn set_layer_target(&mut self, layer_id: AmbientLayerId, target_bps: u16, fade_ms: u32) {
        let clamped_target = target_bps.min(MAX_AMBIENT_GAIN_BPS);
        self.layers
            .entry(layer_id)
            .and_modify(|layer| layer.set_target(clamped_target, fade_ms))
            .or_insert_with(|| LayerRuntimeState::new(clamped_target, fade_ms));
    }

    pub fn update_listener_zones(&mut self, samples: &[ZoneSample]) {
        for zone in self.zones.values_mut() {
            zone.raw_proximity_bps = 0;
        }
        for sample in samples {
            if let Some(zone) = self.zones.get_mut(&sample.zone_id) {
                let clamped = sample.proximity_bps.min(MAX_AMBIENT_GAIN_BPS);
                zone.raw_proximity_bps = zone.raw_proximity_bps.max(clamped);
            }
        }
        self.recompute_zone_targets();
    }

    pub fn tick(&mut self, dt_ms: u32) -> AmbientMixOutput {
        self.recompute_zone_targets();

        for zone in self.zones.values_mut() {
            zone.advance(dt_ms);
        }
        for layer in self.layers.values_mut() {
            layer.advance(dt_ms);
        }

        let mut layer_gains_bps = BTreeMap::new();
        for (&layer_id, layer) in &self.layers {
            if layer.current_gain_bps > 0 {
                layer_gains_bps.insert(layer_id, layer.current_gain_bps);
            }
        }

        if self.max_active_zones == 0 {
            self.active_primary_zone = None;
            self.pending_primary_zone = None;
            self.pending_primary_elapsed_ms = 0;
            return AmbientMixOutput {
                zone_gains_bps: BTreeMap::new(),
                layer_gains_bps,
                active_primary_zone: None,
            };
        }

        self.update_primary_zone_hysteresis(dt_ms);

        let zone_gains_bps = self.build_normalized_zone_gains();
        if let Some(primary_id) = self.active_primary_zone
            && !zone_gains_bps.contains_key(&primary_id)
            && self
                .zones
                .get(&primary_id)
                .is_none_or(|z| z.target_gain_bps == 0 && z.current_gain_bps == 0)
        {
            self.active_primary_zone = None;
        }

        AmbientMixOutput {
            zone_gains_bps,
            layer_gains_bps,
            active_primary_zone: self.active_primary_zone,
        }
    }

    pub fn reset_for_pie(&mut self) {
        for zone in self.zones.values_mut() {
            zone.reset_runtime();
        }
        self.layers.clear();
        self.active_primary_zone = None;
        self.pending_primary_zone = None;
        self.pending_primary_elapsed_ms = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(AMBIENT_ZONE_CROSSFADER_HASH_DOMAIN);
        hasher.write_u64(self.max_active_zones as u64);

        write_opt_zone_id(&mut hasher, self.active_primary_zone);
        write_opt_zone_id(&mut hasher, self.pending_primary_zone);
        hasher.write_u32(self.pending_primary_elapsed_ms);

        hasher.write_u64(self.zones.len() as u64);
        for (&zone_id, zone) in &self.zones {
            hasher.write_u32(zone_id.0);
            hasher.write_u32(u32::from(zone.spec.priority));
            hasher.write_u32(zone.spec.hysteresis_ms);
            hasher.write_u32(zone.spec.fade_in_ms);
            hasher.write_u32(zone.spec.fade_out_ms);
            hasher.write_bool(zone.spec.exclusive);
            hasher.write_u32(u32::from(zone.raw_proximity_bps));
            hasher.write_u32(u32::from(zone.target_gain_bps));
            hasher.write_u32(u32::from(zone.current_gain_bps));
            hasher.write_u32(u32::from(zone.fade_direction.discriminant()));
            hasher.write_u64(zone.fade_rem_num);
        }

        hasher.write_u64(self.layers.len() as u64);
        for (&layer_id, layer) in &self.layers {
            hasher.write_u32(layer_id.0);
            hasher.write_u32(u32::from(layer.start_gain_bps));
            hasher.write_u32(u32::from(layer.current_gain_bps));
            hasher.write_u32(u32::from(layer.target_gain_bps));
            hasher.write_u32(layer.elapsed_ms);
            hasher.write_u32(layer.fade_ms);
        }

        hasher.finalize()
    }

    fn recompute_zone_targets(&mut self) {
        let max_exclusive_priority = self
            .zones
            .values()
            .filter(|z| z.spec.exclusive && z.raw_proximity_bps > 0)
            .map(|z| z.spec.priority)
            .max();

        for zone in self.zones.values_mut() {
            let suppressed = max_exclusive_priority
                .is_some_and(|excl_priority| zone.spec.priority < excl_priority);
            zone.target_gain_bps = if suppressed {
                0
            } else {
                zone.raw_proximity_bps
            };
        }
    }

    fn update_primary_zone_hysteresis(&mut self, dt_ms: u32) {
        let best_candidate = self
            .zones
            .values()
            .filter(|z| z.target_gain_bps > 0)
            .min_by_key(|z| {
                (
                    Reverse(z.spec.priority),
                    Reverse(z.target_gain_bps),
                    z.spec.zone_id,
                )
            })
            .map(|z| z.spec.zone_id);

        let Some(cand_id) = best_candidate else {
            self.pending_primary_zone = None;
            self.pending_primary_elapsed_ms = 0;
            if let Some(cur_id) = self.active_primary_zone
                && self
                    .zones
                    .get(&cur_id)
                    .is_none_or(|z| z.current_gain_bps == 0)
            {
                self.active_primary_zone = None;
            }
            return;
        };

        let Some(cur_id) = self.active_primary_zone else {
            self.active_primary_zone = Some(cand_id);
            self.pending_primary_zone = None;
            self.pending_primary_elapsed_ms = 0;
            return;
        };

        if cand_id == cur_id {
            self.pending_primary_zone = None;
            self.pending_primary_elapsed_ms = 0;
            return;
        }

        let cand_hysteresis = self.zones.get(&cand_id).map_or(0, |z| z.spec.hysteresis_ms);
        let cur_hysteresis = self.zones.get(&cur_id).map_or(0, |z| {
            if z.target_gain_bps > 0 || z.current_gain_bps > 0 {
                z.spec.hysteresis_ms
            } else {
                0
            }
        });
        let required_ms = cand_hysteresis.max(cur_hysteresis);

        if self.pending_primary_zone == Some(cand_id) {
            self.pending_primary_elapsed_ms = self.pending_primary_elapsed_ms.saturating_add(dt_ms);
        } else {
            self.pending_primary_zone = Some(cand_id);
            self.pending_primary_elapsed_ms = dt_ms;
        }

        if self.pending_primary_elapsed_ms >= required_ms {
            self.active_primary_zone = Some(cand_id);
            self.pending_primary_zone = None;
            self.pending_primary_elapsed_ms = 0;
        }
    }

    #[must_use]
    fn build_normalized_zone_gains(&self) -> BTreeMap<AmbientZoneId, u16> {
        let mut active: Vec<(AmbientZoneId, u16, u16)> = self
            .zones
            .values()
            .filter(|z| z.current_gain_bps > 0)
            .map(|z| (z.spec.zone_id, z.spec.priority, z.current_gain_bps))
            .collect();

        if active.is_empty() || self.max_active_zones == 0 {
            return BTreeMap::new();
        }

        active
            .sort_by_key(|&(zone_id, priority, gain)| (Reverse(priority), Reverse(gain), zone_id));
        active.truncate(self.max_active_zones);

        let sum: u64 = active.iter().map(|&(_, _, gain)| u64::from(gain)).sum();
        let max_gain = u64::from(MAX_AMBIENT_GAIN_BPS);

        if sum <= max_gain {
            let mut out = BTreeMap::new();
            for (zone_id, _, gain) in active {
                out.insert(zone_id, gain);
            }
            return out;
        }

        let mut normalized: Vec<(AmbientZoneId, u16, u16)> = Vec::with_capacity(active.len());
        let mut base_sum: u64 = 0;
        for (zone_id, priority, gain) in active {
            let scaled = (u64::from(gain).saturating_mul(max_gain) / sum) as u16;
            base_sum = base_sum.saturating_add(u64::from(scaled));
            normalized.push((zone_id, priority, scaled));
        }

        normalized.sort_by_key(|&(zone_id, priority, _)| (Reverse(priority), zone_id));

        let mut remainder = max_gain.saturating_sub(base_sum);
        for item in &mut normalized {
            if remainder == 0 {
                break;
            }
            if item.2 < MAX_AMBIENT_GAIN_BPS {
                item.2 = item.2.saturating_add(1);
                remainder -= 1;
            }
        }

        let mut out = BTreeMap::new();
        for (zone_id, _, gain) in normalized {
            if gain > 0 {
                out.insert(zone_id, gain);
            }
        }
        out
    }
}

impl PieParticipant for AmbientZoneCrossfader {
    fn participant_name(&self) -> &'static str {
        "ambient_zone_crossfader"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(CrossfaderPieSnapshot {
            max_active_zones: self.max_active_zones,
            zones: self.zones.clone(),
            layers: self.layers.clone(),
            active_primary_zone: self.active_primary_zone,
            pending_primary_zone: self.pending_primary_zone,
            pending_primary_elapsed_ms: self.pending_primary_elapsed_ms,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.max_active_zones = snapshot.max_active_zones;
            self.zones = snapshot.zones;
            self.layers = snapshot.layers;
            self.active_primary_zone = snapshot.active_primary_zone;
            self.pending_primary_zone = snapshot.pending_primary_zone;
            self.pending_primary_elapsed_ms = snapshot.pending_primary_elapsed_ms;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[inline]
fn write_opt_zone_id(hasher: &mut Blake3Hasher, value: Option<AmbientZoneId>) {
    match value {
        Some(id) => {
            hasher.write_bool(true);
            hasher.write_u32(id.0);
        }
        None => hasher.write_bool(false),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AmbientLayerId, AmbientZoneCrossfader, AmbientZoneId, AmbientZoneSpec,
        MAX_AMBIENT_GAIN_BPS, ZoneSample,
    };
    use unbound_engine_core::PieParticipant;

    fn zone_spec(
        id: u32,
        priority: u16,
        hysteresis_ms: u32,
        fade_in_ms: u32,
        fade_out_ms: u32,
        exclusive: bool,
    ) -> AmbientZoneSpec {
        AmbientZoneSpec {
            zone_id: AmbientZoneId(id),
            priority,
            hysteresis_ms,
            fade_in_ms,
            fade_out_ms,
            exclusive,
        }
    }

    #[test]
    fn clamps_inputs_and_handles_zero_fade_without_div_by_zero() {
        let mut fader = AmbientZoneCrossfader::new(4);
        fader.register_zone(zone_spec(1, 10, 0, 0, 0, false));
        fader.set_layer_target(AmbientLayerId(7), u16::MAX, 0);
        fader.update_listener_zones(&[ZoneSample {
            zone_id: AmbientZoneId(1),
            proximity_bps: u16::MAX,
        }]);

        let out = fader.tick(0);
        assert_eq!(
            out.zone_gains_bps.get(&AmbientZoneId(1)).copied(),
            Some(MAX_AMBIENT_GAIN_BPS)
        );
        assert_eq!(
            out.layer_gains_bps.get(&AmbientLayerId(7)).copied(),
            Some(MAX_AMBIENT_GAIN_BPS)
        );
        assert_eq!(out.active_primary_zone, Some(AmbientZoneId(1)));
    }

    #[test]
    fn normalization_distributes_remainder_by_priority_desc_then_id_asc() {
        let mut fader = AmbientZoneCrossfader::new(4);
        fader.register_zone(zone_spec(30, 5, 0, 0, 0, false));
        fader.register_zone(zone_spec(10, 5, 0, 0, 0, false));
        fader.register_zone(zone_spec(20, 5, 0, 0, 0, false));
        fader.update_listener_zones(&[
            ZoneSample {
                zone_id: AmbientZoneId(30),
                proximity_bps: 10_000,
            },
            ZoneSample {
                zone_id: AmbientZoneId(10),
                proximity_bps: 10_000,
            },
            ZoneSample {
                zone_id: AmbientZoneId(20),
                proximity_bps: 10_000,
            },
        ]);

        let out = fader.tick(16);
        assert_eq!(out.zone_gains_bps.get(&AmbientZoneId(10)), Some(&3_334));
        assert_eq!(out.zone_gains_bps.get(&AmbientZoneId(20)), Some(&3_333));
        assert_eq!(out.zone_gains_bps.get(&AmbientZoneId(30)), Some(&3_333));
        let sum: u32 = out.zone_gains_bps.values().map(|&v| u32::from(v)).sum();
        assert_eq!(sum, u32::from(MAX_AMBIENT_GAIN_BPS));
    }

    #[test]
    fn pie_reset_matches_fresh_registered_instance_hash() {
        let mut fader = AmbientZoneCrossfader::new(3);
        fader.register_zone(zone_spec(1, 10, 300, 500, 500, false));
        fader.register_zone(zone_spec(2, 20, 300, 500, 500, true));
        let baseline = fader.state_hash();
        fader.capture_pie_snapshot();

        fader.set_layer_target(AmbientLayerId(1), 8_000, 1_000);
        fader.update_listener_zones(&[ZoneSample {
            zone_id: AmbientZoneId(2),
            proximity_bps: 9_000,
        }]);
        let _ = fader.tick(250);
        assert_ne!(fader.state_hash(), baseline);

        fader.reset_for_pie();
        assert_eq!(fader.state_hash(), baseline);

        fader.restore_pie_snapshot();
        assert_eq!(fader.state_hash(), baseline);
        assert_eq!(fader.participant_name(), "ambient_zone_crossfader");
    }
}

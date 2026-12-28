use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const SOUND_TRIGGER_THROTTLE_GATE_HASH_DOMAIN: &[u8] =
    b"unbound.audio.sound_trigger_throttle_gate.v1";
pub const DEFAULT_MIN_RETRIGGER_MS: u32 = 40;
pub const DEFAULT_WINDOW_MS: u32 = 250;
pub const DEFAULT_MAX_TRIGGERS_IN_WINDOW: u16 = 4;
pub const DEFAULT_CLUSTER_RADIUS_MM: u64 = 1_500;
pub const DEFAULT_PITCH_JITTER_CENTS: u16 = 50;
pub const DEFAULT_GAIN_JITTER_MILLIDB: u16 = 150;
pub const DEFAULT_THROTTLE_GATE_SEED: u64 = 0x5EED_8770_A0D1_0001;

const SPLITMIX64_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
const SPLITMIX64_MUL_1: u64 = 0xBF58_476D_1CE4_E5B9;
const SPLITMIX64_MUL_2: u64 = 0x94D0_49BB_1331_11EB;
const MAX_VARIATION_BUCKETS: u64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SoundThrottleRule {
    pub min_retrigger_ms: u32,
    pub window_ms: u32,
    pub max_triggers_in_window: u16,
    pub cluster_radius_mm: u64,
    pub pitch_jitter_cents: u16,
    pub gain_jitter_millidb: u16,
    pub avoid_repeat_bucket: bool,
}

impl Default for SoundThrottleRule {
    fn default() -> Self {
        Self {
            min_retrigger_ms: DEFAULT_MIN_RETRIGGER_MS,
            window_ms: DEFAULT_WINDOW_MS,
            max_triggers_in_window: DEFAULT_MAX_TRIGGERS_IN_WINDOW,
            cluster_radius_mm: DEFAULT_CLUSTER_RADIUS_MM,
            pitch_jitter_cents: DEFAULT_PITCH_JITTER_CENTS,
            gain_jitter_millidb: DEFAULT_GAIN_JITTER_MILLIDB,
            avoid_repeat_bucket: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SoundTriggerRequest {
    pub sound_id: u32,
    pub emitter_id: u64,
    pub position_mm: [i64; 3],
    pub now_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuppressReason {
    CooldownActive,
    WindowQuotaExceeded,
    SpatialClusterMerged,
}

impl SuppressReason {
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::CooldownActive => 0,
            Self::WindowQuotaExceeded => 1,
            Self::SpatialClusterMerged => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ThrottleDecision {
    Allow {
        pitch_offset_cents: i16,
        gain_offset_millidb: i16,
        coalesced_count: u32,
    },
    Suppress(SuppressReason),
}

impl ThrottleDecision {
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    #[must_use]
    pub const fn suppress_reason(self) -> Option<SuppressReason> {
        match self {
            Self::Allow { .. } => None,
            Self::Suppress(reason) => Some(reason),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SoundThrottleStats {
    pub total_requests: u64,
    pub allowed_count: u64,
    pub suppressed_cooldown: u64,
    pub suppressed_window_quota: u64,
    pub suppressed_spatial_cluster: u64,
    pub total_coalesced: u64,
}

impl SoundThrottleStats {
    #[must_use]
    pub const fn suppressed_total(self) -> u64 {
        self.suppressed_cooldown
            .saturating_add(self.suppressed_window_quota)
            .saturating_add(self.suppressed_spatial_cluster)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TriggerRecord {
    timestamp_ms: u64,
    emitter_id: u64,
    position_mm: [i64; 3],
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SoundChannelState {
    last_allowed_ms: Option<u64>,
    recent_triggers: Vec<TriggerRecord>,
    pending_coalesced: u32,
    last_variation_bucket: Option<u8>,
    stats: SoundThrottleStats,
}

#[derive(Debug, Clone)]
struct ThrottleGatePieSnapshot {
    default_rule: SoundThrottleRule,
    rules: BTreeMap<u32, SoundThrottleRule>,
    initial_seed: u64,
    rng_state: u64,
    channels: BTreeMap<u32, SoundChannelState>,
}

#[derive(Debug, Clone)]
pub struct SoundTriggerThrottleGate {
    default_rule: SoundThrottleRule,
    rules: BTreeMap<u32, SoundThrottleRule>,
    initial_seed: u64,
    rng_state: u64,
    channels: BTreeMap<u32, SoundChannelState>,
    pie_snapshot: Option<ThrottleGatePieSnapshot>,
}

impl Default for SoundTriggerThrottleGate {
    fn default() -> Self {
        Self::new(SoundThrottleRule::default(), DEFAULT_THROTTLE_GATE_SEED)
    }
}

impl SoundTriggerThrottleGate {
    #[must_use]
    pub fn new(default_rule: SoundThrottleRule, seed: u64) -> Self {
        Self {
            default_rule,
            rules: BTreeMap::new(),
            initial_seed: seed,
            rng_state: seed,
            channels: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn default_rule(&self) -> SoundThrottleRule {
        self.default_rule
    }

    #[must_use]
    pub const fn seed(&self) -> u64 {
        self.initial_seed
    }

    pub fn set_rule(&mut self, sound_id: u32, rule: SoundThrottleRule) {
        self.rules.insert(sound_id, rule);
    }

    pub fn remove_rule(&mut self, sound_id: u32) -> Option<SoundThrottleRule> {
        self.rules.remove(&sound_id)
    }

    #[must_use]
    pub fn rule_for(&self, sound_id: u32) -> SoundThrottleRule {
        self.rules
            .get(&sound_id)
            .copied()
            .unwrap_or(self.default_rule)
    }

    #[must_use]
    pub fn stats(&self, sound_id: u32) -> SoundThrottleStats {
        self.channels
            .get(&sound_id)
            .map_or_else(SoundThrottleStats::default, |state| state.stats)
    }

    #[must_use]
    pub fn active_window_count(&self, sound_id: u32) -> usize {
        self.channels
            .get(&sound_id)
            .map_or(0, |state| state.recent_triggers.len())
    }

    pub fn evaluate(&mut self, req: &SoundTriggerRequest) -> ThrottleDecision {
        let rule = self.rule_for(req.sound_id);
        let state = self.channels.entry(req.sound_id).or_default();
        state.stats.total_requests = state.stats.total_requests.saturating_add(1);

        state
            .recent_triggers
            .retain(|record| !is_record_expired(record.timestamp_ms, req.now_ms, rule.window_ms));

        if rule.max_triggers_in_window == 0 {
            state.stats.suppressed_window_quota =
                state.stats.suppressed_window_quota.saturating_add(1);
            return ThrottleDecision::Suppress(SuppressReason::WindowQuotaExceeded);
        }

        if rule.cluster_radius_mm > 0
            && state.recent_triggers.iter().any(|record| {
                within_cluster_radius(record.position_mm, req.position_mm, rule.cluster_radius_mm)
            })
        {
            state.pending_coalesced = state.pending_coalesced.saturating_add(1);
            state.stats.suppressed_spatial_cluster =
                state.stats.suppressed_spatial_cluster.saturating_add(1);
            state.stats.total_coalesced = state.stats.total_coalesced.saturating_add(1);
            return ThrottleDecision::Suppress(SuppressReason::SpatialClusterMerged);
        }

        if rule.min_retrigger_ms > 0
            && let Some(last_ms) = state.last_allowed_ms
            && req.now_ms.saturating_sub(last_ms) < u64::from(rule.min_retrigger_ms)
        {
            state.stats.suppressed_cooldown = state.stats.suppressed_cooldown.saturating_add(1);
            return ThrottleDecision::Suppress(SuppressReason::CooldownActive);
        }

        if state.recent_triggers.len() >= usize::from(rule.max_triggers_in_window) {
            state.stats.suppressed_window_quota =
                state.stats.suppressed_window_quota.saturating_add(1);
            return ThrottleDecision::Suppress(SuppressReason::WindowQuotaExceeded);
        }

        let prev_bucket = state.last_variation_bucket;
        let coalesced_count = state.pending_coalesced;
        state.pending_coalesced = 0;
        state.last_allowed_ms = Some(req.now_ms);
        state.recent_triggers.push(TriggerRecord {
            timestamp_ms: req.now_ms,
            emitter_id: req.emitter_id,
            position_mm: req.position_mm,
        });
        state.stats.allowed_count = state.stats.allowed_count.saturating_add(1);

        let (pitch_offset_cents, gain_offset_millidb, next_bucket) =
            self.sample_micro_variation(rule, prev_bucket);
        if let Some(channel) = self.channels.get_mut(&req.sound_id) {
            channel.last_variation_bucket = next_bucket;
        }

        ThrottleDecision::Allow {
            pitch_offset_cents,
            gain_offset_millidb,
            coalesced_count,
        }
    }

    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let mut pruned = 0_usize;
        for (&sound_id, state) in &mut self.channels {
            let window_ms = self
                .rules
                .get(&sound_id)
                .map_or(self.default_rule.window_ms, |rule| rule.window_ms);
            let before = state.recent_triggers.len();
            state
                .recent_triggers
                .retain(|record| !is_record_expired(record.timestamp_ms, now_ms, window_ms));
            pruned = pruned.saturating_add(before.saturating_sub(state.recent_triggers.len()));
        }
        pruned
    }

    pub fn reset_for_pie(&mut self) {
        self.channels.clear();
        self.rng_state = self.initial_seed;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SOUND_TRIGGER_THROTTLE_GATE_HASH_DOMAIN);

        write_rule_hash(&mut hasher, self.default_rule);
        hasher.write_u64(self.initial_seed);
        hasher.write_u64(self.rng_state);

        hasher.write_u64(self.rules.len() as u64);
        for (&sound_id, &rule) in &self.rules {
            hasher.write_u32(sound_id);
            write_rule_hash(&mut hasher, rule);
        }

        hasher.write_u64(self.channels.len() as u64);
        for (&sound_id, channel) in &self.channels {
            hasher.write_u32(sound_id);
            match channel.last_allowed_ms {
                Some(ts) => {
                    hasher.write_bool(true);
                    hasher.write_u64(ts);
                }
                None => {
                    hasher.write_bool(false);
                }
            }
            hasher.write_u32(channel.pending_coalesced);
            match channel.last_variation_bucket {
                Some(bucket) => {
                    hasher.write_bool(true);
                    hasher.write_u32(u32::from(bucket));
                }
                None => {
                    hasher.write_bool(false);
                }
            }

            hasher.write_u64(channel.recent_triggers.len() as u64);
            for record in &channel.recent_triggers {
                hasher.write_u64(record.timestamp_ms);
                hasher.write_u64(record.emitter_id);
                hasher.write_i64(record.position_mm[0]);
                hasher.write_i64(record.position_mm[1]);
                hasher.write_i64(record.position_mm[2]);
            }

            hasher.write_u64(channel.stats.total_requests);
            hasher.write_u64(channel.stats.allowed_count);
            hasher.write_u64(channel.stats.suppressed_cooldown);
            hasher.write_u64(channel.stats.suppressed_window_quota);
            hasher.write_u64(channel.stats.suppressed_spatial_cluster);
            hasher.write_u64(channel.stats.total_coalesced);
            hasher.write_u32(SuppressReason::CooldownActive.discriminant());
            hasher.write_u32(SuppressReason::WindowQuotaExceeded.discriminant());
            hasher.write_u32(SuppressReason::SpatialClusterMerged.discriminant());
        }

        hasher.finalize()
    }

    fn next_u64(&mut self) -> u64 {
        self.rng_state = self.rng_state.wrapping_add(SPLITMIX64_GAMMA);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(SPLITMIX64_MUL_1);
        z = (z ^ (z >> 27)).wrapping_mul(SPLITMIX64_MUL_2);
        z ^ (z >> 31)
    }

    fn sample_micro_variation(
        &mut self,
        rule: SoundThrottleRule,
        prev_bucket: Option<u8>,
    ) -> (i16, i16, Option<u8>) {
        let pitch_limit = rule.pitch_jitter_cents.min(i16::MAX as u16);
        let gain_limit = rule.gain_jitter_millidb.min(i16::MAX as u16);

        if pitch_limit == 0 && gain_limit == 0 {
            return (0, 0, prev_bucket);
        }

        if pitch_limit > 0 {
            let (pitch, bucket) =
                self.sample_bucketed_offset(pitch_limit, prev_bucket, rule.avoid_repeat_bucket);
            let gain = if gain_limit > 0 {
                self.sample_unbucketed_offset(gain_limit)
            } else {
                0
            };
            (pitch, gain, Some(bucket))
        } else {
            let (gain, bucket) =
                self.sample_bucketed_offset(gain_limit, prev_bucket, rule.avoid_repeat_bucket);
            (0, gain, Some(bucket))
        }
    }

    fn sample_bucketed_offset(
        &mut self,
        limit: u16,
        prev_bucket: Option<u8>,
        avoid_repeat_bucket: bool,
    ) -> (i16, u8) {
        let span = u64::from(limit).saturating_mul(2).saturating_add(1);
        let bucket_count = span.min(MAX_VARIATION_BUCKETS);
        let raw = self.next_u64();

        let bucket = if avoid_repeat_bucket
            && bucket_count > 1
            && let Some(prev) = prev_bucket
            && u64::from(prev) < bucket_count
        {
            let pick = raw % (bucket_count - 1);
            let adjusted = if pick >= u64::from(prev) {
                pick + 1
            } else {
                pick
            };
            adjusted as u8
        } else {
            (raw % bucket_count) as u8
        };

        let bucket_idx = u64::from(bucket);
        let lo = (bucket_idx * span) / bucket_count;
        let hi_exclusive = ((bucket_idx + 1) * span) / bucket_count;
        let width = hi_exclusive.saturating_sub(lo).max(1);
        let offset_in_bucket = (raw >> 32) % width;
        let index = lo.saturating_add(offset_in_bucket);
        let signed = (index as i64) - i64::from(limit);
        let clamped = signed.clamp(-i64::from(limit), i64::from(limit)) as i16;
        (clamped, bucket)
    }

    fn sample_unbucketed_offset(&mut self, limit: u16) -> i16 {
        let span = u64::from(limit).saturating_mul(2).saturating_add(1);
        let raw = self.next_u64();
        let index = raw % span;
        let signed = (index as i64) - i64::from(limit);
        signed.clamp(-i64::from(limit), i64::from(limit)) as i16
    }
}

impl PieParticipant for SoundTriggerThrottleGate {
    fn participant_name(&self) -> &'static str {
        "sound_trigger_throttle_gate"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ThrottleGatePieSnapshot {
            default_rule: self.default_rule,
            rules: self.rules.clone(),
            initial_seed: self.initial_seed,
            rng_state: self.rng_state,
            channels: self.channels.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.default_rule = snapshot.default_rule;
            self.rules = snapshot.rules;
            self.initial_seed = snapshot.initial_seed;
            self.rng_state = snapshot.rng_state;
            self.channels = snapshot.channels;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[must_use]
fn is_record_expired(record_ms: u64, now_ms: u64, window_ms: u32) -> bool {
    if now_ms < record_ms {
        return false;
    }
    if window_ms == 0 {
        return now_ms > record_ms;
    }
    now_ms.saturating_sub(record_ms) >= u64::from(window_ms)
}

#[must_use]
fn within_cluster_radius(a: [i64; 3], b: [i64; 3], radius_mm: u64) -> bool {
    let dx = i128::from(a[0]) - i128::from(b[0]);
    let dy = i128::from(a[1]) - i128::from(b[1]);
    let dz = i128::from(a[2]) - i128::from(b[2]);
    let ax = dx.unsigned_abs();
    let ay = dy.unsigned_abs();
    let az = dz.unsigned_abs();
    let r = u128::from(radius_mm);
    if ax > r || ay > r || az > r {
        return false;
    }
    let dist_sq = ax
        .saturating_mul(ax)
        .saturating_add(ay.saturating_mul(ay))
        .saturating_add(az.saturating_mul(az));
    let radius_sq = r.saturating_mul(r);
    dist_sq <= radius_sq
}

fn write_rule_hash(hasher: &mut Blake3Hasher, rule: SoundThrottleRule) {
    hasher.write_u32(rule.min_retrigger_ms);
    hasher.write_u32(rule.window_ms);
    hasher.write_u32(u32::from(rule.max_triggers_in_window));
    hasher.write_u64(rule.cluster_radius_mm);
    hasher.write_u32(u32::from(rule.pitch_jitter_cents));
    hasher.write_u32(u32::from(rule.gain_jitter_millidb));
    hasher.write_bool(rule.avoid_repeat_bucket);
}

#[cfg(test)]
mod tests {
    use super::{
        SoundThrottleRule, SoundTriggerRequest, SoundTriggerThrottleGate, SuppressReason,
        ThrottleDecision, within_cluster_radius,
    };
    use unbound_engine_core::PieParticipant;

    #[test]
    fn zero_quota_and_zero_jitter_never_panic() {
        let zero_rule = SoundThrottleRule {
            min_retrigger_ms: 0,
            window_ms: 100,
            max_triggers_in_window: 0,
            cluster_radius_mm: 500,
            pitch_jitter_cents: 0,
            gain_jitter_millidb: 0,
            avoid_repeat_bucket: true,
        };
        let mut gate = SoundTriggerThrottleGate::new(zero_rule, 42);
        let decision = gate.evaluate(&SoundTriggerRequest {
            sound_id: 1,
            emitter_id: 10,
            position_mm: [0, 0, 0],
            now_ms: 100,
        });
        assert_eq!(
            decision,
            ThrottleDecision::Suppress(SuppressReason::WindowQuotaExceeded)
        );

        let allow_zero_jitter = SoundThrottleRule {
            max_triggers_in_window: 4,
            cluster_radius_mm: 0,
            ..zero_rule
        };
        gate.set_rule(2, allow_zero_jitter);
        let allowed = gate.evaluate(&SoundTriggerRequest {
            sound_id: 2,
            emitter_id: 11,
            position_mm: [0, 0, 0],
            now_ms: 100,
        });
        assert_eq!(
            allowed,
            ThrottleDecision::Allow {
                pitch_offset_cents: 0,
                gain_offset_millidb: 0,
                coalesced_count: 0,
            }
        );
    }

    #[test]
    fn extreme_coordinates_do_not_overflow_cluster_radius_check() {
        assert!(!within_cluster_radius(
            [i64::MIN, i64::MIN, i64::MIN],
            [i64::MAX, i64::MAX, i64::MAX],
            u64::MAX,
        ));
        assert!(within_cluster_radius(
            [i64::MAX, i64::MIN, 0],
            [i64::MAX, i64::MIN, 0],
            0,
        ));
        assert!(within_cluster_radius([0, 0, 0], [3_000, 4_000, 0], 5_000));
        assert!(!within_cluster_radius([0, 0, 0], [3_000, 4_001, 0], 5_000));
    }

    #[test]
    fn pie_reset_and_snapshot_restore_match_baseline_state_hash() {
        let mut gate = SoundTriggerThrottleGate::new(SoundThrottleRule::default(), 0x1234_5678);
        gate.set_rule(
            7,
            SoundThrottleRule {
                min_retrigger_ms: 30,
                window_ms: 200,
                max_triggers_in_window: 3,
                cluster_radius_mm: 1_000,
                pitch_jitter_cents: 80,
                gain_jitter_millidb: 120,
                avoid_repeat_bucket: true,
            },
        );
        let baseline = gate.state_hash();
        gate.capture_pie_snapshot();

        let first = gate.evaluate(&SoundTriggerRequest {
            sound_id: 7,
            emitter_id: 1,
            position_mm: [0, 0, 0],
            now_ms: 100,
        });
        assert!(first.is_allowed());
        assert_ne!(gate.state_hash(), baseline);

        gate.reset_for_pie();
        assert_eq!(gate.state_hash(), baseline);
        assert_eq!(gate.stats(7).total_requests, 0);

        gate.restore_pie_snapshot();
        assert_eq!(gate.state_hash(), baseline);
        assert_eq!(gate.participant_name(), "sound_trigger_throttle_gate");
    }
}

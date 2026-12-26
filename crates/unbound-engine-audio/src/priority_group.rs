use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::backend::AudioError;

pub const DEFAULT_PRIORITY_GROUP_FADE_OUT_MS: u32 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VoicePreemptionStrategy {
    #[default]
    LowestPriority,
    Oldest,
    Farthest,
    LowestPriorityThenFarthest,
}

impl VoicePreemptionStrategy {
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::LowestPriority => 0,
            Self::Oldest => 1,
            Self::Farthest => 2,
            Self::LowestPriorityThenFarthest => 3,
        }
    }

    pub fn from_wire(tag: u8) -> Result<Self, AudioError> {
        match tag {
            0 => Ok(Self::LowestPriority),
            1 => Ok(Self::Oldest),
            2 => Ok(Self::Farthest),
            3 => Ok(Self::LowestPriorityThenFarthest),
            other => Err(AudioError::InvalidSnapshot {
                reason: format!("invalid voice preemption strategy tag {other}"),
            }),
        }
    }
}

pub type VoiceConcurrencyPolicy = PriorityGroupPolicy;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorityGroupPolicy {
    pub name: String,
    pub max_voices: usize,
    pub cooldown_ticks: u64,
    pub default_priority: i32,
    pub fade_out_ms: u32,
    pub preemption: VoicePreemptionStrategy,
}

impl PriorityGroupPolicy {
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        max_voices: usize,
        cooldown_ticks: u64,
        default_priority: i32,
    ) -> Self {
        Self {
            name: name.into(),
            max_voices,
            cooldown_ticks,
            default_priority,
            fade_out_ms: DEFAULT_PRIORITY_GROUP_FADE_OUT_MS,
            preemption: VoicePreemptionStrategy::LowestPriority,
        }
    }

    #[must_use]
    pub const fn with_fade_out_ms(mut self, fade_out_ms: u32) -> Self {
        self.fade_out_ms = fade_out_ms;
        self
    }

    #[must_use]
    pub const fn with_preemption(mut self, preemption: VoicePreemptionStrategy) -> Self {
        self.preemption = preemption;
        self
    }

    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        self.name.trim().is_empty()
            || self.max_voices == 0
            || !(1..=500).contains(&self.fade_out_ms)
    }

    #[must_use]
    pub fn sanitized(self) -> Option<Self> {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(Self {
            name: trimmed.to_owned(),
            max_voices: self.max_voices.max(1),
            cooldown_ticks: self.cooldown_ticks,
            default_priority: self.default_priority,
            fade_out_ms: self.fade_out_ms.clamp(1, 500),
            preemption: self.preemption,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveGroupVoice {
    pub voice_id: u64,
    pub group: String,
    pub priority: i32,
    pub started_tick: u64,
    pub expires_at_tick: Option<u64>,
    pub distance_bits: Option<u32>,
}

impl ActiveGroupVoice {
    #[must_use]
    pub fn distance(&self) -> Option<f32> {
        self.distance_bits.map(f32::from_bits)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriorityGroupDecision {
    Allow {
        victim_voice_id: Option<u64>,
        fade_out_ms: u32,
        resolved_priority: i32,
    },
    RejectCooldown {
        remaining_ticks: u64,
    },
    RejectPriority {
        lowest_active_priority: i32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriorityGroupAllocation {
    Granted {
        evicted_voice_id: Option<u64>,
        fade_out_ms: u32,
    },
    RejectedCooldown {
        remaining_ticks: u64,
    },
    RejectedPriority {
        lowest_active_priority: i32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PriorityGroupPieSnapshot {
    policies: BTreeMap<String, PriorityGroupPolicy>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VoicePriorityGroupController {
    policies: BTreeMap<String, PriorityGroupPolicy>,
    active_voices: BTreeMap<u64, ActiveGroupVoice>,
    last_triggered_tick: BTreeMap<String, u64>,
    pie_snapshot: Option<PriorityGroupPieSnapshot>,
}

impl VoicePriorityGroupController {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_group(&mut self, policy: PriorityGroupPolicy) -> bool {
        let Some(clean) = policy.sanitized() else {
            return false;
        };
        self.policies.insert(clean.name.clone(), clean);
        true
    }

    pub fn remove_group(&mut self, name: &str) -> bool {
        let removed = self.policies.remove(name).is_some();
        if removed {
            self.active_voices.retain(|_, voice| voice.group != name);
            self.last_triggered_tick.remove(name);
        }
        removed
    }

    #[must_use]
    pub fn policy(&self, name: &str) -> Option<&PriorityGroupPolicy> {
        self.policies.get(name)
    }

    #[must_use]
    pub fn group_count(&self) -> usize {
        self.policies.len()
    }

    #[must_use]
    pub fn active_voice_count(&self) -> usize {
        self.active_voices.len()
    }

    #[must_use]
    pub fn active_voices_in_group(&self, name: &str) -> usize {
        self.active_voices
            .values()
            .filter(|voice| voice.group == name)
            .count()
    }

    #[must_use]
    pub fn ordered_voices_in_group(&self, name: &str) -> Vec<&ActiveGroupVoice> {
        let mut voices: Vec<&ActiveGroupVoice> = self
            .active_voices
            .values()
            .filter(|voice| voice.group == name)
            .collect();
        voices.sort_by_key(|v| (v.priority, v.started_tick, v.voice_id));
        voices
    }

    #[must_use]
    pub fn cooldown_entry_count(&self) -> usize {
        self.last_triggered_tick.len()
    }

    #[must_use]
    pub fn is_pie_clean(&self) -> bool {
        self.active_voices.is_empty() && self.last_triggered_tick.is_empty()
    }

    pub fn reap_expired(&mut self, current_tick: u64) -> Vec<u64> {
        let mut expired = Vec::new();
        self.active_voices.retain(|&voice_id, voice| {
            let keep = match voice.expires_at_tick {
                Some(end_tick) => current_tick < end_tick,
                None => true,
            };
            if !keep {
                expired.push(voice_id);
            }
            keep
        });
        expired
    }

    pub fn reap_expired_discard(&mut self, current_tick: u64) -> usize {
        let before = self.active_voices.len();
        self.active_voices
            .retain(|_, voice| match voice.expires_at_tick {
                Some(end_tick) => current_tick < end_tick,
                None => true,
            });
        before.saturating_sub(self.active_voices.len())
    }

    #[must_use]
    pub fn check_admission(
        &self,
        group: &str,
        priority_override: Option<i32>,
        current_tick: u64,
    ) -> Option<PriorityGroupDecision> {
        self.check_admission_with_distance(group, priority_override, None, current_tick)
    }

    #[must_use]
    pub fn check_admission_with_distance(
        &self,
        group: &str,
        priority_override: Option<i32>,
        distance: Option<f32>,
        current_tick: u64,
    ) -> Option<PriorityGroupDecision> {
        let policy = self.policies.get(group)?;
        let resolved_priority = priority_override.unwrap_or(policy.default_priority);

        if policy.cooldown_ticks > 0
            && let Some(&last_tick) = self.last_triggered_tick.get(group)
        {
            let elapsed = current_tick.saturating_sub(last_tick);
            if elapsed < policy.cooldown_ticks {
                return Some(PriorityGroupDecision::RejectCooldown {
                    remaining_ticks: policy.cooldown_ticks - elapsed,
                });
            }
        }

        let active_in_group = self.active_voices_in_group(group);
        if active_in_group < policy.max_voices {
            return Some(PriorityGroupDecision::Allow {
                victim_voice_id: None,
                fade_out_ms: policy.fade_out_ms,
                resolved_priority,
            });
        }

        let incoming_distance_bits = canonical_distance_bits(distance);
        let group_voices = self
            .active_voices
            .values()
            .filter(|voice| voice.group == group);

        let victim = match policy.preemption {
            VoicePreemptionStrategy::LowestPriority => group_voices
                .min_by_key(|voice| (voice.priority, voice.started_tick, voice.voice_id)),
            VoicePreemptionStrategy::Oldest => {
                group_voices.min_by_key(|voice| (voice.started_tick, voice.voice_id))
            }
            VoicePreemptionStrategy::Farthest => group_voices.min_by_key(|voice| {
                (
                    distance_desc_key(voice.distance_bits),
                    voice.started_tick,
                    voice.voice_id,
                )
            }),
            VoicePreemptionStrategy::LowestPriorityThenFarthest => {
                group_voices.min_by_key(|voice| {
                    (
                        voice.priority,
                        distance_desc_key(voice.distance_bits),
                        voice.started_tick,
                        voice.voice_id,
                    )
                })
            }
        };

        let Some(victim) = victim else {
            return Some(PriorityGroupDecision::Allow {
                victim_voice_id: None,
                fade_out_ms: policy.fade_out_ms,
                resolved_priority,
            });
        };

        match policy.preemption {
            VoicePreemptionStrategy::LowestPriority => {
                if resolved_priority < victim.priority {
                    return Some(PriorityGroupDecision::RejectPriority {
                        lowest_active_priority: victim.priority,
                    });
                }
            }
            VoicePreemptionStrategy::Oldest => {}
            VoicePreemptionStrategy::Farthest => {
                if let (Some(in_bits), Some(vic_bits)) =
                    (incoming_distance_bits, victim.distance_bits)
                    && in_bits > vic_bits
                {
                    return Some(PriorityGroupDecision::RejectPriority {
                        lowest_active_priority: victim.priority,
                    });
                }
            }
            VoicePreemptionStrategy::LowestPriorityThenFarthest => {
                if resolved_priority < victim.priority {
                    return Some(PriorityGroupDecision::RejectPriority {
                        lowest_active_priority: victim.priority,
                    });
                }
                if resolved_priority == victim.priority
                    && let (Some(in_bits), Some(vic_bits)) =
                        (incoming_distance_bits, victim.distance_bits)
                    && in_bits > vic_bits
                {
                    return Some(PriorityGroupDecision::RejectPriority {
                        lowest_active_priority: victim.priority,
                    });
                }
            }
        }

        Some(PriorityGroupDecision::Allow {
            victim_voice_id: Some(victim.voice_id),
            fade_out_ms: policy.fade_out_ms,
            resolved_priority,
        })
    }

    pub fn commit_voice(
        &mut self,
        voice_id: u64,
        group: &str,
        priority: i32,
        current_tick: u64,
        expires_at_tick: Option<u64>,
        evicted_voice_id: Option<u64>,
    ) {
        self.commit_voice_with_distance(
            voice_id,
            group,
            priority,
            None,
            current_tick,
            expires_at_tick,
            evicted_voice_id,
        );
    }

    #[expect(clippy::too_many_arguments)]
    pub fn commit_voice_with_distance(
        &mut self,
        voice_id: u64,
        group: &str,
        priority: i32,
        distance: Option<f32>,
        current_tick: u64,
        expires_at_tick: Option<u64>,
        evicted_voice_id: Option<u64>,
    ) {
        if let Some(victim_id) = evicted_voice_id {
            self.active_voices.remove(&victim_id);
        }
        self.active_voices.insert(
            voice_id,
            ActiveGroupVoice {
                voice_id,
                group: group.to_owned(),
                priority,
                started_tick: current_tick,
                expires_at_tick,
                distance_bits: canonical_distance_bits(distance),
            },
        );
        if let Some(slot) = self.last_triggered_tick.get_mut(group) {
            *slot = current_tick;
        } else {
            self.last_triggered_tick
                .insert(group.to_owned(), current_tick);
        }
    }

    pub fn try_allocate(
        &mut self,
        voice_id: u64,
        group: &str,
        priority_override: Option<i32>,
        current_tick: u64,
        duration_ticks: Option<u64>,
    ) -> Option<PriorityGroupAllocation> {
        self.try_allocate_with_distance(
            voice_id,
            group,
            priority_override,
            None,
            current_tick,
            duration_ticks,
        )
    }

    pub fn try_allocate_with_distance(
        &mut self,
        voice_id: u64,
        group: &str,
        priority_override: Option<i32>,
        distance: Option<f32>,
        current_tick: u64,
        duration_ticks: Option<u64>,
    ) -> Option<PriorityGroupAllocation> {
        let _ = self.reap_expired_discard(current_tick);
        let decision =
            self.check_admission_with_distance(group, priority_override, distance, current_tick)?;
        match decision {
            PriorityGroupDecision::Allow {
                victim_voice_id,
                fade_out_ms,
                resolved_priority,
            } => {
                let expires_at_tick =
                    duration_ticks.map(|ticks| current_tick.saturating_add(ticks.max(1)));
                self.commit_voice_with_distance(
                    voice_id,
                    group,
                    resolved_priority,
                    distance,
                    current_tick,
                    expires_at_tick,
                    victim_voice_id,
                );
                Some(PriorityGroupAllocation::Granted {
                    evicted_voice_id: victim_voice_id,
                    fade_out_ms,
                })
            }
            PriorityGroupDecision::RejectCooldown { remaining_ticks } => {
                Some(PriorityGroupAllocation::RejectedCooldown { remaining_ticks })
            }
            PriorityGroupDecision::RejectPriority {
                lowest_active_priority,
            } => Some(PriorityGroupAllocation::RejectedPriority {
                lowest_active_priority,
            }),
        }
    }

    pub fn remove_voice(&mut self, voice_id: u64) -> bool {
        self.active_voices.remove(&voice_id).is_some()
    }

    pub fn retain_voices<F>(&mut self, mut keep: F)
    where
        F: FnMut(u64) -> bool,
    {
        self.active_voices.retain(|&voice_id, _| keep(voice_id));
    }

    pub fn clear_runtime(&mut self) {
        self.active_voices.clear();
        self.last_triggered_tick.clear();
    }

    pub fn clear_cooldowns(&mut self) {
        self.last_triggered_tick.clear();
    }

    #[must_use]
    pub fn state_hash_u64(&self) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325_u64;
        fnv_u64(&mut h, self.policies.len() as u64);
        for (name, policy) in &self.policies {
            fnv_str(&mut h, name);
            fnv_u64(&mut h, policy.max_voices as u64);
            fnv_u64(&mut h, policy.cooldown_ticks);
            fnv_i32(&mut h, policy.default_priority);
            fnv_u32(&mut h, policy.fade_out_ms);
            fnv_u8(&mut h, policy.preemption.to_wire());
        }

        fnv_u64(&mut h, self.active_voices.len() as u64);
        for (&vid, voice) in &self.active_voices {
            fnv_u64(&mut h, vid);
            fnv_str(&mut h, &voice.group);
            fnv_i32(&mut h, voice.priority);
            fnv_u64(&mut h, voice.started_tick);
            match voice.expires_at_tick {
                Some(end_tick) => {
                    fnv_u8(&mut h, 1);
                    fnv_u64(&mut h, end_tick);
                }
                None => fnv_u8(&mut h, 0),
            }
            match voice.distance_bits {
                Some(bits) => {
                    fnv_u8(&mut h, 1);
                    fnv_u32(&mut h, bits);
                }
                None => fnv_u8(&mut h, 0),
            }
        }

        fnv_u64(&mut h, self.last_triggered_tick.len() as u64);
        for (group, &tick) in &self.last_triggered_tick {
            fnv_str(&mut h, group);
            fnv_u64(&mut h, tick);
        }

        h
    }
}

impl VoicePriorityGroupController {
    pub(crate) fn write_deterministic(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&(self.policies.len() as u32).to_le_bytes());
        for (name, policy) in &self.policies {
            pg_write_str(buf, name);
            buf.extend_from_slice(&(policy.max_voices as u64).to_le_bytes());
            buf.extend_from_slice(&policy.cooldown_ticks.to_le_bytes());
            buf.extend_from_slice(&policy.default_priority.to_le_bytes());
            buf.extend_from_slice(&policy.fade_out_ms.to_le_bytes());
            buf.push(policy.preemption.to_wire());
        }

        buf.extend_from_slice(&(self.active_voices.len() as u32).to_le_bytes());
        for (&voice_id, active) in &self.active_voices {
            buf.extend_from_slice(&voice_id.to_le_bytes());
            pg_write_str(buf, &active.group);
            buf.extend_from_slice(&active.priority.to_le_bytes());
            buf.extend_from_slice(&active.started_tick.to_le_bytes());
            match active.expires_at_tick {
                Some(t) => {
                    buf.push(1);
                    buf.extend_from_slice(&t.to_le_bytes());
                }
                None => buf.push(0),
            }
            match active.distance_bits {
                Some(bits) => {
                    buf.push(1);
                    buf.extend_from_slice(&bits.to_le_bytes());
                }
                None => buf.push(0),
            }
        }

        buf.extend_from_slice(&(self.last_triggered_tick.len() as u32).to_le_bytes());
        for (name, &tick) in &self.last_triggered_tick {
            pg_write_str(buf, name);
            buf.extend_from_slice(&tick.to_le_bytes());
        }
    }

    pub(crate) fn read_deterministic(cursor: &mut &[u8]) -> Result<Self, AudioError> {
        let policy_count = pg_read_u32(cursor)? as usize;
        if policy_count > 4_096 {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("priority group policy count {policy_count} exceeds limit"),
            });
        }
        let mut policies = BTreeMap::new();
        for _ in 0..policy_count {
            let name = pg_read_str(cursor)?;
            let max_voices = pg_read_u64(cursor)? as usize;
            let cooldown_ticks = pg_read_u64(cursor)?;
            let default_priority = pg_read_i32(cursor)?;
            let fade_out_ms = pg_read_u32(cursor)?;
            let preemption = VoicePreemptionStrategy::from_wire(pg_read_u8(cursor)?)?;
            if let Some(clean) = (PriorityGroupPolicy {
                name,
                max_voices,
                cooldown_ticks,
                default_priority,
                fade_out_ms,
                preemption,
            })
            .sanitized()
            {
                policies.insert(clean.name.clone(), clean);
            }
        }

        let active_count = pg_read_u32(cursor)? as usize;
        if active_count > 65_536 {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("priority group active voice count {active_count} exceeds limit"),
            });
        }
        let mut active_voices = BTreeMap::new();
        for _ in 0..active_count {
            let voice_id = pg_read_u64(cursor)?;
            let group = pg_read_str(cursor)?;
            let priority = pg_read_i32(cursor)?;
            let started_tick = pg_read_u64(cursor)?;
            let expires_at_tick = match pg_read_u8(cursor)? {
                0 => None,
                1 => Some(pg_read_u64(cursor)?),
                other => {
                    return Err(AudioError::InvalidSnapshot {
                        reason: format!("invalid priority group expires tag {other}"),
                    });
                }
            };
            let distance_bits = match pg_read_u8(cursor)? {
                0 => None,
                1 => canonical_distance_bits(Some(f32::from_bits(pg_read_u32(cursor)?))),
                other => {
                    return Err(AudioError::InvalidSnapshot {
                        reason: format!("invalid priority group distance tag {other}"),
                    });
                }
            };
            if policies.contains_key(&group) {
                active_voices.insert(
                    voice_id,
                    ActiveGroupVoice {
                        voice_id,
                        group,
                        priority,
                        started_tick,
                        expires_at_tick,
                        distance_bits,
                    },
                );
            }
        }

        let triggered_count = pg_read_u32(cursor)? as usize;
        if triggered_count > 4_096 {
            return Err(AudioError::InvalidSnapshot {
                reason: format!("priority group trigger count {triggered_count} exceeds limit"),
            });
        }
        let mut last_triggered_tick = BTreeMap::new();
        for _ in 0..triggered_count {
            let name = pg_read_str(cursor)?;
            let tick = pg_read_u64(cursor)?;
            if policies.contains_key(&name) {
                last_triggered_tick.insert(name, tick);
            }
        }

        Ok(Self {
            policies,
            active_voices,
            last_triggered_tick,
            pie_snapshot: None,
        })
    }
}

fn pg_write_str(buf: &mut Vec<u8>, text: &str) {
    buf.extend_from_slice(&(text.len() as u32).to_le_bytes());
    buf.extend_from_slice(text.as_bytes());
}

fn pg_read_bytes<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N], AudioError> {
    if cursor.len() < N {
        return Err(AudioError::InvalidSnapshot {
            reason: "unexpected end of priority group snapshot".to_owned(),
        });
    }
    let mut out = [0_u8; N];
    out.copy_from_slice(&cursor[..N]);
    *cursor = &cursor[N..];
    Ok(out)
}

fn pg_read_u8(cursor: &mut &[u8]) -> Result<u8, AudioError> {
    Ok(pg_read_bytes::<1>(cursor)?[0])
}

fn pg_read_i32(cursor: &mut &[u8]) -> Result<i32, AudioError> {
    Ok(i32::from_le_bytes(pg_read_bytes::<4>(cursor)?))
}

fn pg_read_u32(cursor: &mut &[u8]) -> Result<u32, AudioError> {
    Ok(u32::from_le_bytes(pg_read_bytes::<4>(cursor)?))
}

fn pg_read_u64(cursor: &mut &[u8]) -> Result<u64, AudioError> {
    Ok(u64::from_le_bytes(pg_read_bytes::<8>(cursor)?))
}

fn pg_read_str(cursor: &mut &[u8]) -> Result<String, AudioError> {
    let len = pg_read_u32(cursor)? as usize;
    if len > 65_536 || cursor.len() < len {
        return Err(AudioError::InvalidSnapshot {
            reason: "invalid string length in priority group snapshot".to_owned(),
        });
    }
    let slice = &cursor[..len];
    *cursor = &cursor[len..];
    String::from_utf8(slice.to_vec()).map_err(|_| AudioError::InvalidSnapshot {
        reason: "invalid utf-8 string in priority group snapshot".to_owned(),
    })
}

impl PieParticipant for VoicePriorityGroupController {
    fn participant_name(&self) -> &'static str {
        "audio_priority_groups"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(PriorityGroupPieSnapshot {
            policies: self.policies.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime();
    }

    fn restore_pie_snapshot(&mut self) {
        self.clear_runtime();
        if let Some(saved) = self.pie_snapshot.take() {
            self.policies = saved.policies;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.policies.len() as u64);
        for (name, policy) in &self.policies {
            hasher.write_str(name);
            hasher.write_u64(policy.max_voices as u64);
            hasher.write_u64(policy.cooldown_ticks);
            hasher.write_i32(policy.default_priority);
            hasher.write_u32(policy.fade_out_ms);
            hasher.write_u32(u32::from(policy.preemption.to_wire()));
        }

        hasher.write_u64(self.active_voices.len() as u64);
        for (&vid, voice) in &self.active_voices {
            hasher.write_u64(vid);
            hasher.write_str(&voice.group);
            hasher.write_i32(voice.priority);
            hasher.write_u64(voice.started_tick);
            match voice.expires_at_tick {
                Some(end_tick) => {
                    hasher.write_bool(true);
                    hasher.write_u64(end_tick);
                }
                None => hasher.write_bool(false),
            }
            match voice.distance_bits {
                Some(bits) => {
                    hasher.write_bool(true);
                    hasher.write_u32(bits);
                }
                None => hasher.write_bool(false),
            }
        }

        hasher.write_u64(self.last_triggered_tick.len() as u64);
        for (group, &tick) in &self.last_triggered_tick {
            hasher.write_str(group);
            hasher.write_u64(tick);
        }

        hasher.finalize()
    }
}

fn fnv_bytes(state: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *state ^= u64::from(byte);
        *state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

fn fnv_u8(state: &mut u64, value: u8) {
    fnv_bytes(state, &[value]);
}

fn fnv_u32(state: &mut u64, value: u32) {
    fnv_bytes(state, &value.to_le_bytes());
}

fn fnv_i32(state: &mut u64, value: i32) {
    fnv_bytes(state, &value.to_le_bytes());
}

fn fnv_u64(state: &mut u64, value: u64) {
    fnv_bytes(state, &value.to_le_bytes());
}

fn fnv_str(state: &mut u64, text: &str) {
    fnv_u64(state, text.len() as u64);
    fnv_bytes(state, text.as_bytes());
}

fn canonical_distance_bits(distance: Option<f32>) -> Option<u32> {
    distance.and_then(|d| {
        if d.is_finite() && d >= 0.0 {
            Some(if d == 0.0 {
                0.0_f32.to_bits()
            } else {
                d.to_bits()
            })
        } else {
            None
        }
    })
}

fn distance_desc_key(distance_bits: Option<u32>) -> (u8, u32) {
    match distance_bits {
        Some(bits) => (0, u32::MAX - bits),
        None => (1, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        PriorityGroupAllocation, VoiceConcurrencyPolicy, VoicePreemptionStrategy,
        VoicePriorityGroupController,
    };

    #[test]
    fn concurrency_policy_oldest_and_farthest_preemption_are_deterministic() {
        let mut ctrl = VoicePriorityGroupController::new();
        assert!(
            ctrl.register_group(
                VoiceConcurrencyPolicy::new("oldest_group", 2, 0, 10)
                    .with_preemption(VoicePreemptionStrategy::Oldest),
            )
        );
        assert!(matches!(
            ctrl.try_allocate(1, "oldest_group", Some(100), 1, Some(50)),
            Some(PriorityGroupAllocation::Granted {
                evicted_voice_id: None,
                ..
            })
        ));
        assert!(matches!(
            ctrl.try_allocate(2, "oldest_group", Some(10), 2, Some(50)),
            Some(PriorityGroupAllocation::Granted {
                evicted_voice_id: None,
                ..
            })
        ));
        assert!(matches!(
            ctrl.try_allocate(3, "oldest_group", Some(1), 3, Some(50)),
            Some(PriorityGroupAllocation::Granted {
                evicted_voice_id: Some(1),
                ..
            })
        ));

        assert!(
            ctrl.register_group(
                VoiceConcurrencyPolicy::new("farthest_group", 2, 0, 10)
                    .with_preemption(VoicePreemptionStrategy::Farthest),
            )
        );
        assert!(matches!(
            ctrl.try_allocate_with_distance(10, "farthest_group", None, Some(5.0), 1, Some(50)),
            Some(PriorityGroupAllocation::Granted {
                evicted_voice_id: None,
                ..
            })
        ));
        assert!(matches!(
            ctrl.try_allocate_with_distance(11, "farthest_group", None, Some(25.0), 2, Some(50)),
            Some(PriorityGroupAllocation::Granted {
                evicted_voice_id: None,
                ..
            })
        ));
        assert!(matches!(
            ctrl.try_allocate_with_distance(12, "farthest_group", None, Some(30.0), 3, Some(50)),
            Some(PriorityGroupAllocation::RejectedPriority { .. })
        ));
        assert!(matches!(
            ctrl.try_allocate_with_distance(13, "farthest_group", None, Some(12.0), 4, Some(50)),
            Some(PriorityGroupAllocation::Granted {
                evicted_voice_id: Some(11),
                ..
            })
        ));
    }
}

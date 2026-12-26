use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const DEFAULT_PRIORITY_GROUP_FADE_OUT_MS: u32 = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorityGroupPolicy {
    pub name: String,
    pub max_voices: usize,
    pub cooldown_ticks: u64,
    pub default_priority: i32,
    pub fade_out_ms: u32,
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
        }
    }

    #[must_use]
    pub const fn with_fade_out_ms(mut self, fade_out_ms: u32) -> Self {
        self.fade_out_ms = fade_out_ms;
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

    #[must_use]
    pub fn check_admission(
        &self,
        group: &str,
        priority_override: Option<i32>,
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

        let victim = self
            .active_voices
            .values()
            .filter(|voice| voice.group == group)
            .min_by_key(|voice| (voice.priority, voice.started_tick, voice.voice_id));

        let Some(victim) = victim else {
            return Some(PriorityGroupDecision::Allow {
                victim_voice_id: None,
                fade_out_ms: policy.fade_out_ms,
                resolved_priority,
            });
        };

        if resolved_priority < victim.priority {
            return Some(PriorityGroupDecision::RejectPriority {
                lowest_active_priority: victim.priority,
            });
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
            },
        );
        self.last_triggered_tick
            .insert(group.to_owned(), current_tick);
    }

    pub fn try_allocate(
        &mut self,
        voice_id: u64,
        group: &str,
        priority_override: Option<i32>,
        current_tick: u64,
        duration_ticks: Option<u64>,
    ) -> Option<PriorityGroupAllocation> {
        let _ = self.reap_expired(current_tick);
        let decision = self.check_admission(group, priority_override, current_tick)?;
        match decision {
            PriorityGroupDecision::Allow {
                victim_voice_id,
                fade_out_ms,
                resolved_priority,
            } => {
                let expires_at_tick =
                    duration_ticks.map(|ticks| current_tick.saturating_add(ticks.max(1)));
                self.commit_voice(
                    voice_id,
                    group,
                    resolved_priority,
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
        }

        fnv_u64(&mut h, self.last_triggered_tick.len() as u64);
        for (group, &tick) in &self.last_triggered_tick {
            fnv_str(&mut h, group);
            fnv_u64(&mut h, tick);
        }

        h
    }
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

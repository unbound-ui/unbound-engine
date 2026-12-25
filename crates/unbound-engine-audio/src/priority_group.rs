//! 确定性优先级语音组（Priority Group）并发上限、优先级抢占与固定刻冷却控制。
//!
//! 严格遵循确定性红线：
//! - 全量使用 `BTreeMap` 保证乱序注册与遍历哈希一致（严禁 `HashMap`/`HashSet`）；
//! - 冷却窗口与声部过期严格基于固定仿真刻 `sim_tick`（严禁 `Instant::now`/`SystemTime`）；
//! - 完整实现 `unbound_engine_core::PieParticipant`，保证 PIE 退出零残留与哈希精确还原。

use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// 优先级语音组抢占时默认淡出时长（毫秒）。
pub const DEFAULT_PRIORITY_GROUP_FADE_OUT_MS: u32 = 15;

/// 单个优先级语音组的并发限流、优先级与冷却策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorityGroupPolicy {
    /// 逻辑组名称（非空，`BTreeMap` 唯一键）。
    pub name: String,
    /// 组内允许同时存活的最大并发语音数（`>= 1`）。
    pub max_voices: usize,
    /// 同组触发冷却窗口（单位：固定仿真刻 `sim_tick`，`0` 表示不冷却）。
    pub cooldown_ticks: u64,
    /// 请求未显式覆盖单声部优先级时的默认优先级（数值越大优先级越高）。
    pub default_priority: i32,
    /// 组内触发抢占淘汰时的淡出时长（毫秒，`1..=500`）。
    pub fade_out_ms: u32,
}

impl PriorityGroupPolicy {
    /// 构造一条优先级语音组策略。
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

    /// 设置组内抢占淡出时长（毫秒）。
    #[must_use]
    pub const fn with_fade_out_ms(mut self, fade_out_ms: u32) -> Self {
        self.fade_out_ms = fade_out_ms;
        self
    }

    /// 检查策略是否包含空白组名、零并发上限或越界淡出时长等畸形字段。
    #[must_use]
    pub fn has_malformed_params(&self) -> bool {
        self.name.trim().is_empty()
            || self.max_voices == 0
            || !(1..=500).contains(&self.fade_out_ms)
    }

    /// 清洗策略字段；若组名为空或纯空白则返回 `None`。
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

/// 组内正在活跃播放的语音条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveGroupVoice {
    /// 确定性声部编号。
    pub voice_id: u64,
    /// 所属优先级语音组名称。
    pub group: String,
    /// 生效优先级（数值越大优先级越高）。
    pub priority: i32,
    /// 启动时的固定仿真刻。
    pub started_tick: u64,
    /// 计划自然结束的固定仿真刻（循环音为 `None`）。
    pub expires_at_tick: Option<u64>,
}

/// 优先级语音组准入预检查结果（用于 `AudioService` 在推进 RNG 或分配声部前裁决）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriorityGroupDecision {
    /// 允许播放；若组已满则携带需抢占淘汰的最低优先级/最早/最小 ID 声部。
    Allow {
        /// 需要淡出淘汰的活跃声部编号（若有）。
        victim_voice_id: Option<u64>,
        /// 建议淘汰淡出时长（毫秒）。
        fade_out_ms: u32,
        /// 解析后的生效优先级。
        resolved_priority: i32,
    },
    /// 命中同组固定刻冷却窗口，拒绝触发。
    RejectCooldown {
        /// 距离冷却解除的剩余仿真刻数。
        remaining_ticks: u64,
    },
    /// 组内已满且新请求优先级严格低于当前组内所有活跃声部，拒绝抢占。
    RejectPriority {
        /// 当前组内最低活跃声部优先级。
        lowest_active_priority: i32,
    },
}

/// 独立调用 [`VoicePriorityGroupController::try_allocate`] 的原子分配结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriorityGroupAllocation {
    /// 分配成功并已登记活跃声部与冷却刻。
    Granted {
        /// 若触发抢占，返回被淘汰的声部编号。
        evicted_voice_id: Option<u64>,
        /// 建议淡出时长（毫秒）。
        fade_out_ms: u32,
    },
    /// 命中同组冷却防抖窗口。
    RejectedCooldown {
        /// 剩余冷却刻数。
        remaining_ticks: u64,
    },
    /// 组满且新请求优先级低于组内全部活跃声部。
    RejectedPriority {
        /// 当前组内最低活跃声部优先级。
        lowest_active_priority: i32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PriorityGroupPieSnapshot {
    policies: BTreeMap<String, PriorityGroupPolicy>,
}

/// 确定性优先级语音组并发上限与冷却控制器（支持独立使用、接入 `AudioService` 与 `PieParticipant` 回滚）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VoicePriorityGroupController {
    policies: BTreeMap<String, PriorityGroupPolicy>,
    active_voices: BTreeMap<u64, ActiveGroupVoice>,
    last_triggered_tick: BTreeMap<String, u64>,
    pie_snapshot: Option<PriorityGroupPieSnapshot>,
}

impl VoicePriorityGroupController {
    /// 创建空的优先级语音组控制器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册或覆盖优先级语音组策略（空组名拒绝；零并发上限与越界淡出自动清洗）。
    pub fn register_group(&mut self, policy: PriorityGroupPolicy) -> bool {
        let Some(clean) = policy.sanitized() else {
            return false;
        };
        self.policies.insert(clean.name.clone(), clean);
        true
    }

    /// 移除已注册的优先级语音组及其关联的瞬态活跃/冷却记录。
    pub fn remove_group(&mut self, name: &str) -> bool {
        let removed = self.policies.remove(name).is_some();
        if removed {
            self.active_voices.retain(|_, voice| voice.group != name);
            self.last_triggered_tick.remove(name);
        }
        removed
    }

    /// 查询指定优先级语音组策略。
    #[must_use]
    pub fn policy(&self, name: &str) -> Option<&PriorityGroupPolicy> {
        self.policies.get(name)
    }

    /// 返回已注册优先级语音组总数。
    #[must_use]
    pub fn group_count(&self) -> usize {
        self.policies.len()
    }

    /// 返回当前受优先级组托管的活跃语音总数。
    #[must_use]
    pub fn active_voice_count(&self) -> usize {
        self.active_voices.len()
    }

    /// 返回指定优先级语音组当前活跃语音数。
    #[must_use]
    pub fn active_voices_in_group(&self, name: &str) -> usize {
        self.active_voices
            .values()
            .filter(|voice| voice.group == name)
            .count()
    }

    /// 按确定性淘汰优先级序 `(priority, started_tick, voice_id)` 升序返回组内活跃声部列表。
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

    /// 返回当前同组冷却记录条目数。
    #[must_use]
    pub fn cooldown_entry_count(&self) -> usize {
        self.last_triggered_tick.len()
    }

    /// 返回是否处于 PIE 零残留洁净态（零活跃语音、零冷却记录）。
    #[must_use]
    pub fn is_pie_clean(&self) -> bool {
        self.active_voices.is_empty() && self.last_triggered_tick.is_empty()
    }

    /// 回收截至 `current_tick` 已到期的非循环语音，返回被回收的确定性 `voice_id` 列表。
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

    /// 预检查某次播放请求是否满足目标组的冷却窗口与优先级并发准入条件。
    ///
    /// 若组未注册返回 `None`（不施加组级限制）。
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

        // 按确定性元组 (priority, started_tick, voice_id) 选取最低优先级、最早、最小 ID 候选淘汰项。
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

    /// 在 `check_admission` 通过后原子提交新声部并移除被抢占声部（若有）。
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

    /// 独立原子分配接口：先回收过期语音，再检查组冷却与并发抢占并登记声部。
    ///
    /// 若组未注册返回 `None`。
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

    /// 移除指定活跃声部（例如主动停止或被总线抢占时调用）。
    pub fn remove_voice(&mut self, voice_id: u64) -> bool {
        self.active_voices.remove(&voice_id).is_some()
    }

    /// 按谓词保留活跃声部。
    pub fn retain_voices<F>(&mut self, mut keep: F)
    where
        F: FnMut(u64) -> bool,
    {
        self.active_voices.retain(|&voice_id, _| keep(voice_id));
    }

    /// 清空全部运行时活跃声部与同组冷却记录（保留已注册的组策略）。
    pub fn clear_runtime(&mut self) {
        self.active_voices.clear();
        self.last_triggered_tick.clear();
    }

    /// 独立清零同组冷却记录（不影响活跃声部）。
    pub fn clear_cooldowns(&mut self) {
        self.last_triggered_tick.clear();
    }

    /// 计算控制器全部确定性状态（策略表、活跃声部、冷却表）的 64 位 FNV-1a 哈希。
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

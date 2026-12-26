use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

pub const MAX_TIMER_TRIGGERS_PER_TICK: u32 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimerId(u64);

impl TimerId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TimerMode {
    Once,
    Repeating,
}

impl TimerMode {
    #[must_use]
    const fn code(self) -> u32 {
        match self {
            Self::Once => 1,
            Self::Repeating => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimerError {
    InvalidDuration,
    InvalidDelta,
    NotFound(TimerId),
    EmptyKey,
    UnknownCooldown(String),
}

impl fmt::Display for TimerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDuration => write!(f, "timer duration must be finite and greater than 0"),
            Self::InvalidDelta => write!(f, "delta time must be finite and non-negative"),
            Self::NotFound(id) => write!(f, "timer {} not found", id.raw()),
            Self::EmptyKey => write!(f, "cooldown key must not be empty"),
            Self::UnknownCooldown(key) => write!(f, "cooldown '{key}' is not registered"),
        }
    }
}

impl Error for TimerError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerEvent {
    pub id: TimerId,
    pub tag: String,
    pub mode: TimerMode,
    pub trigger_count: u32,
    pub total_triggers: u64,
    pub completed: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DeterministicTimer {
    duration: f64,
    elapsed: f64,
    mode: TimerMode,
    paused: bool,
    finished: bool,
    total_triggers: u64,
    tag: String,
}

impl DeterministicTimer {
    pub fn new(duration: f64, mode: TimerMode, tag: impl Into<String>) -> Result<Self, TimerError> {
        validate_positive_duration(duration)?;
        Ok(Self {
            duration: normalize_zero_f64(duration),
            elapsed: 0.0,
            mode,
            paused: false,
            finished: false,
            total_triggers: 0,
            tag: tag.into(),
        })
    }

    pub fn once(duration: f64, tag: impl Into<String>) -> Result<Self, TimerError> {
        Self::new(duration, TimerMode::Once, tag)
    }

    pub fn repeating(duration: f64, tag: impl Into<String>) -> Result<Self, TimerError> {
        Self::new(duration, TimerMode::Repeating, tag)
    }

    pub fn tick(&mut self, dt: f64) -> Result<u32, TimerError> {
        validate_non_negative_dt(dt)?;
        if self.paused || self.finished || dt == 0.0 {
            return Ok(0);
        }

        let next_elapsed = self.elapsed + dt;
        if !next_elapsed.is_finite() {
            return Err(TimerError::InvalidDelta);
        }
        self.elapsed = normalize_zero_f64(next_elapsed);

        match self.mode {
            TimerMode::Once => {
                if self.elapsed >= self.duration {
                    self.elapsed = self.duration;
                    self.finished = true;
                    self.total_triggers = self.total_triggers.saturating_add(1);
                    Ok(1)
                } else {
                    Ok(0)
                }
            }
            TimerMode::Repeating => {
                let mut triggers: u32 = 0;
                while self.elapsed >= self.duration && triggers < MAX_TIMER_TRIGGERS_PER_TICK {
                    self.elapsed = normalize_zero_f64((self.elapsed - self.duration).max(0.0));
                    self.total_triggers = self.total_triggers.saturating_add(1);
                    triggers = triggers.saturating_add(1);
                }
                if triggers >= MAX_TIMER_TRIGGERS_PER_TICK && self.elapsed >= self.duration {
                    let remainder = self.elapsed.rem_euclid(self.duration);
                    self.elapsed = if remainder.is_finite() {
                        normalize_zero_f64(remainder)
                    } else {
                        0.0
                    };
                }
                Ok(triggers)
            }
        }
    }

    pub fn pause(&mut self) {
        self.paused = true;
    }

    pub fn resume(&mut self) {
        self.paused = false;
    }

    pub fn reset(&mut self) {
        self.elapsed = 0.0;
        self.finished = false;
        self.total_triggers = 0;
    }

    pub fn set_duration(&mut self, duration: f64) -> Result<(), TimerError> {
        validate_positive_duration(duration)?;
        self.duration = normalize_zero_f64(duration);
        if self.mode == TimerMode::Once && self.finished {
            self.elapsed = self.duration;
        }
        Ok(())
    }

    #[must_use]
    pub const fn duration(&self) -> f64 {
        self.duration
    }

    #[must_use]
    pub const fn elapsed(&self) -> f64 {
        self.elapsed
    }

    #[must_use]
    pub fn remaining(&self) -> f64 {
        if self.finished {
            0.0
        } else {
            normalize_zero_f64((self.duration - self.elapsed).max(0.0))
        }
    }

    #[must_use]
    pub fn progress(&self) -> f64 {
        if self.finished {
            1.0
        } else {
            normalize_zero_f64((self.elapsed / self.duration).clamp(0.0, 1.0))
        }
    }

    #[must_use]
    pub const fn mode(&self) -> TimerMode {
        self.mode
    }

    #[must_use]
    pub const fn is_paused(&self) -> bool {
        self.paused
    }

    #[must_use]
    pub const fn is_finished(&self) -> bool {
        self.finished
    }

    #[must_use]
    pub const fn total_triggers(&self) -> u64 {
        self.total_triggers
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_f64(self.duration);
        hasher.write_f64(self.elapsed);
        hasher.write_u32(self.mode.code());
        hasher.write_bool(self.paused);
        hasher.write_bool(self.finished);
        hasher.write_u64(self.total_triggers);
        hasher.write_str(&self.tag);
    }
}

#[derive(Debug, Clone)]
struct TimerPoolSnapshot {
    next_id: u64,
    timers: BTreeMap<TimerId, DeterministicTimer>,
}

#[derive(Debug, Clone)]
pub struct TimerPool {
    next_id: u64,
    timers: BTreeMap<TimerId, DeterministicTimer>,
    pie_snapshot: Option<TimerPoolSnapshot>,
}

impl Default for TimerPool {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for TimerPool {
    fn eq(&self, other: &Self) -> bool {
        self.next_id == other.next_id && self.timers == other.timers
    }
}

impl TimerPool {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            timers: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    pub fn schedule(
        &mut self,
        duration: f64,
        mode: TimerMode,
        tag: impl Into<String>,
    ) -> Result<TimerId, TimerError> {
        let timer = DeterministicTimer::new(duration, mode, tag)?;
        let id = TimerId::new(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.timers.insert(id, timer);
        Ok(id)
    }

    pub fn schedule_once(
        &mut self,
        duration: f64,
        tag: impl Into<String>,
    ) -> Result<TimerId, TimerError> {
        self.schedule(duration, TimerMode::Once, tag)
    }

    pub fn schedule_repeating(
        &mut self,
        duration: f64,
        tag: impl Into<String>,
    ) -> Result<TimerId, TimerError> {
        self.schedule(duration, TimerMode::Repeating, tag)
    }

    pub fn cancel(&mut self, id: TimerId) -> bool {
        self.timers.remove(&id).is_some()
    }

    pub fn pause(&mut self, id: TimerId) -> Result<(), TimerError> {
        let timer = self.timers.get_mut(&id).ok_or(TimerError::NotFound(id))?;
        timer.pause();
        Ok(())
    }

    pub fn resume(&mut self, id: TimerId) -> Result<(), TimerError> {
        let timer = self.timers.get_mut(&id).ok_or(TimerError::NotFound(id))?;
        timer.resume();
        Ok(())
    }

    pub fn reset(&mut self, id: TimerId) -> Result<(), TimerError> {
        let timer = self.timers.get_mut(&id).ok_or(TimerError::NotFound(id))?;
        timer.reset();
        Ok(())
    }

    #[must_use]
    pub fn get(&self, id: TimerId) -> Option<&DeterministicTimer> {
        self.timers.get(&id)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.timers.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.timers.is_empty()
    }

    pub fn clear(&mut self) {
        self.timers.clear();
        self.next_id = 1;
    }

    pub fn prune_finished(&mut self) -> usize {
        let before = self.timers.len();
        self.timers.retain(|_, timer| !timer.is_finished());
        before.saturating_sub(self.timers.len())
    }

    pub fn tick(&mut self, dt: f64) -> Result<Vec<TimerEvent>, TimerError> {
        validate_non_negative_dt(dt)?;
        let mut events = Vec::new();
        for (&id, timer) in &mut self.timers {
            let trigger_count = timer.tick(dt)?;
            if trigger_count > 0 {
                events.push(TimerEvent {
                    id,
                    tag: timer.tag().to_string(),
                    mode: timer.mode(),
                    trigger_count,
                    total_triggers: timer.total_triggers(),
                    completed: timer.is_finished(),
                });
            }
        }
        Ok(events)
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.next_id);
        hasher.write_u64(self.timers.len() as u64);
        for (&id, timer) in &self.timers {
            hasher.write_u64(id.raw());
            timer.write_hash(&mut hasher);
        }
        hasher.finalize()
    }
}

impl PieParticipant for TimerPool {
    fn participant_name(&self) -> &'static str {
        "timer_pool"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(TimerPoolSnapshot {
            next_id: self.next_id,
            timers: self.timers.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.next_id = saved.next_id;
            self.timers = saved.timers;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CooldownEntry {
    duration: f64,
    remaining: f64,
    uses: u64,
}

impl CooldownEntry {
    #[must_use]
    pub const fn duration(&self) -> f64 {
        self.duration
    }

    #[must_use]
    pub const fn remaining(&self) -> f64 {
        self.remaining
    }

    #[must_use]
    pub const fn uses(&self) -> u64 {
        self.uses
    }

    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.remaining == 0.0
    }

    #[must_use]
    pub fn progress(&self) -> f64 {
        if self.remaining == 0.0 {
            1.0
        } else {
            normalize_zero_f64((1.0 - self.remaining / self.duration).clamp(0.0, 1.0))
        }
    }
}

#[derive(Debug, Clone)]
struct CooldownPoolSnapshot {
    entries: BTreeMap<String, CooldownEntry>,
}

#[derive(Debug, Clone)]
pub struct CooldownPool {
    entries: BTreeMap<String, CooldownEntry>,
    pie_snapshot: Option<CooldownPoolSnapshot>,
}

impl Default for CooldownPool {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for CooldownPool {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl CooldownPool {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    pub fn register(&mut self, key: impl Into<String>, duration: f64) -> Result<(), TimerError> {
        let key = key.into();
        if key.is_empty() {
            return Err(TimerError::EmptyKey);
        }
        validate_positive_duration(duration)?;
        let safe_duration = normalize_zero_f64(duration);
        self.entries
            .entry(key)
            .and_modify(|entry| {
                entry.duration = safe_duration;
                entry.remaining = entry.remaining.min(safe_duration);
            })
            .or_insert(CooldownEntry {
                duration: safe_duration,
                remaining: 0.0,
                uses: 0,
            });
        Ok(())
    }

    pub fn trigger(&mut self, key: impl Into<String>, duration: f64) -> Result<(), TimerError> {
        let key = key.into();
        if key.is_empty() {
            return Err(TimerError::EmptyKey);
        }
        validate_positive_duration(duration)?;
        let safe_duration = normalize_zero_f64(duration);
        self.entries
            .entry(key)
            .and_modify(|entry| {
                entry.duration = safe_duration;
                entry.remaining = safe_duration;
                entry.uses = entry.uses.saturating_add(1);
            })
            .or_insert(CooldownEntry {
                duration: safe_duration,
                remaining: safe_duration,
                uses: 1,
            });
        Ok(())
    }

    pub fn try_use(&mut self, key: &str) -> Result<bool, TimerError> {
        if key.is_empty() {
            return Err(TimerError::EmptyKey);
        }
        let entry = self
            .entries
            .get_mut(key)
            .ok_or_else(|| TimerError::UnknownCooldown(key.to_string()))?;
        if entry.remaining > 0.0 {
            return Ok(false);
        }
        entry.remaining = entry.duration;
        entry.uses = entry.uses.saturating_add(1);
        Ok(true)
    }

    pub fn reduce_remaining(&mut self, key: &str, delta: f64) -> Result<bool, TimerError> {
        if key.is_empty() {
            return Err(TimerError::EmptyKey);
        }
        validate_non_negative_dt(delta)?;
        let entry = self
            .entries
            .get_mut(key)
            .ok_or_else(|| TimerError::UnknownCooldown(key.to_string()))?;
        let was_cooling = entry.remaining > 0.0;
        entry.remaining = normalize_zero_f64((entry.remaining - delta).max(0.0));
        Ok(was_cooling && entry.remaining == 0.0)
    }

    pub fn reset_cooldown(&mut self, key: &str) -> bool {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.remaining = 0.0;
            true
        } else {
            false
        }
    }

    pub fn remove(&mut self, key: &str) -> bool {
        self.entries.remove(key).is_some()
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&CooldownEntry> {
        self.entries.get(key)
    }

    #[must_use]
    pub fn is_ready(&self, key: &str) -> bool {
        self.entries.get(key).is_none_or(CooldownEntry::is_ready)
    }

    #[must_use]
    pub fn remaining(&self, key: &str) -> f64 {
        self.entries.get(key).map_or(0.0, CooldownEntry::remaining)
    }

    #[must_use]
    pub fn progress(&self, key: &str) -> f64 {
        self.entries.get(key).map_or(1.0, CooldownEntry::progress)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn tick(&mut self, dt: f64) -> Result<Vec<String>, TimerError> {
        validate_non_negative_dt(dt)?;
        let mut ready_now = Vec::new();
        if dt == 0.0 {
            return Ok(ready_now);
        }
        for (key, entry) in &mut self.entries {
            if entry.remaining > 0.0 {
                entry.remaining = normalize_zero_f64((entry.remaining - dt).max(0.0));
                if entry.remaining == 0.0 {
                    ready_now.push(key.clone());
                }
            }
        }
        Ok(ready_now)
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.entries.len() as u64);
        for (key, entry) in &self.entries {
            hasher.write_str(key);
            hasher.write_f64(entry.duration);
            hasher.write_f64(entry.remaining);
            hasher.write_u64(entry.uses);
        }
        hasher.finalize()
    }
}

impl PieParticipant for CooldownPool {
    fn participant_name(&self) -> &'static str {
        "cooldown_pool"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(CooldownPoolSnapshot {
            entries: self.entries.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.entries = saved.entries;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_positive_duration(duration: f64) -> Result<(), TimerError> {
    if duration.is_finite() && duration > 0.0 {
        Ok(())
    } else {
        Err(TimerError::InvalidDuration)
    }
}

fn validate_non_negative_dt(dt: f64) -> Result<(), TimerError> {
    if dt.is_finite() && dt >= 0.0 {
        Ok(())
    } else {
        Err(TimerError::InvalidDelta)
    }
}

#[inline]
fn normalize_zero_f64(value: f64) -> f64 {
    if value == 0.0 { 0.0 } else { value }
}

#[cfg(test)]
mod tests {
    use super::{CooldownPool, DeterministicTimer, TimerError, TimerMode, TimerPool};
    use crate::pie::PieParticipant;

    #[test]
    fn once_and_repeating_timers_advance_deterministically() {
        let mut pool = TimerPool::new();
        let once_id = pool
            .schedule_once(0.5, "spawn_boss")
            .expect("valid once timer");
        let rep_id = pool
            .schedule_repeating(0.25, "dot_tick")
            .expect("valid repeating timer");

        let e1 = pool.tick(0.25).expect("tick 1");
        assert_eq!(e1.len(), 1);
        assert_eq!(e1[0].id, rep_id);
        assert_eq!(e1[0].trigger_count, 1);
        assert!(!e1[0].completed);

        let e2 = pool.tick(0.5).expect("tick 2");
        assert_eq!(e2.len(), 2);
        assert_eq!(e2[0].id, once_id);
        assert_eq!(e2[0].trigger_count, 1);
        assert!(e2[0].completed);
        assert_eq!(e2[1].id, rep_id);
        assert_eq!(e2[1].trigger_count, 2);
        assert_eq!(e2[1].total_triggers, 3);

        assert_eq!(pool.prune_finished(), 1);
        assert!(pool.get(once_id).is_none());
        assert!(pool.get(rep_id).is_some());
    }

    #[test]
    fn timer_and_cooldown_reject_invalid_inputs() {
        assert_eq!(
            DeterministicTimer::once(0.0, "bad"),
            Err(TimerError::InvalidDuration)
        );
        assert_eq!(
            DeterministicTimer::once(-1.0, "bad"),
            Err(TimerError::InvalidDuration)
        );
        assert_eq!(
            DeterministicTimer::once(f64::NAN, "bad"),
            Err(TimerError::InvalidDuration)
        );

        let mut timer = DeterministicTimer::new(1.0, TimerMode::Once, "ok").expect("valid");
        assert_eq!(timer.tick(-0.1), Err(TimerError::InvalidDelta));
        assert_eq!(timer.tick(f64::INFINITY), Err(TimerError::InvalidDelta));

        let mut cds = CooldownPool::new();
        assert_eq!(cds.register("", 1.0), Err(TimerError::EmptyKey));
        assert_eq!(
            cds.try_use("missing"),
            Err(TimerError::UnknownCooldown("missing".to_string()))
        );
    }

    #[test]
    fn timer_pool_and_cooldown_pool_support_pie_roundtrip() {
        let mut pool = TimerPool::new();
        let _ = pool.schedule_repeating(0.2, "pulse").expect("valid");
        let base_pool_hash = pool.state_hash();
        pool.capture_pie_snapshot();

        let _ = pool.tick(0.5).expect("tick");
        let _ = pool.schedule_once(1.0, "temp").expect("valid");
        assert_ne!(pool.state_hash(), base_pool_hash);

        pool.reset_pie_state();
        pool.restore_pie_snapshot();
        assert_eq!(pool.state_hash(), base_pool_hash);
        assert_eq!(pool.len(), 1);

        let mut cds = CooldownPool::new();
        cds.register("dash", 1.5).expect("register");
        assert!(cds.try_use("dash").expect("use"));
        assert!(!cds.try_use("dash").expect("still cooling"));
        let base_cd_hash = cds.state_hash();
        cds.capture_pie_snapshot();

        let ready = cds.tick(2.0).expect("tick");
        assert_eq!(ready, vec!["dash".to_string()]);
        assert_ne!(cds.state_hash(), base_cd_hash);

        cds.reset_pie_state();
        cds.restore_pie_snapshot();
        assert_eq!(cds.state_hash(), base_cd_hash);
        assert!(!cds.is_ready("dash"));
    }
}

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const REVERB_IMPULSE_TAIL_BUDGETER_HASH_DOMAIN: &[u8] =
    b"unbound.audio.reverb_impulse_tail_budgeter.v1";
pub const RT60_DECAY_MDB: i32 = 60_000;
pub const DEFAULT_MAX_ACTIVE_TAILS: usize = 32;
pub const DEFAULT_SILENCE_FLOOR_MDB: i32 = -60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ReverbTailId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReverbTailBudgetConfig {
    pub max_active_tails: usize,
    pub silence_floor_mdb: i32,
}

impl Default for ReverbTailBudgetConfig {
    fn default() -> Self {
        Self {
            max_active_tails: DEFAULT_MAX_ACTIVE_TAILS,
            silence_floor_mdb: DEFAULT_SILENCE_FLOOR_MDB,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReverbTailRequest {
    pub id: ReverbTailId,
    pub priority: u8,
    pub initial_level_mdb: i32,
    pub rt60_ms: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveReverbTail {
    pub id: ReverbTailId,
    pub priority: u8,
    pub current_level_mdb: i32,
    pub elapsed_ms: u32,
    pub rt60_ms: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReverbBudgetError {
    InvalidConfig(&'static str),
    InvalidRequest(&'static str),
}

impl fmt::Display for ReverbBudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid reverb tail budget config: {msg}"),
            Self::InvalidRequest(msg) => write!(f, "invalid reverb tail request: {msg}"),
        }
    }
}

impl std::error::Error for ReverbBudgetError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReverbBudgeterPieSnapshot {
    config: ReverbTailBudgetConfig,
    active: BTreeMap<ReverbTailId, ActiveReverbTail>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReverbImpulseTailBudgeter {
    config: ReverbTailBudgetConfig,
    active: BTreeMap<ReverbTailId, ActiveReverbTail>,
    pie_snapshot: Option<ReverbBudgeterPieSnapshot>,
}

impl ReverbImpulseTailBudgeter {
    pub fn new(config: ReverbTailBudgetConfig) -> Result<Self, ReverbBudgetError> {
        if config.max_active_tails == 0 {
            return Err(ReverbBudgetError::InvalidConfig(
                "max_active_tails must be > 0",
            ));
        }
        Ok(Self {
            config,
            active: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &ReverbTailBudgetConfig {
        &self.config
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn spawn_tail(
        &mut self,
        req: ReverbTailRequest,
    ) -> Result<Option<ReverbTailId>, ReverbBudgetError> {
        if req.rt60_ms == 0 {
            return Err(ReverbBudgetError::InvalidRequest("rt60_ms must be > 0"));
        }

        if req.initial_level_mdb <= self.config.silence_floor_mdb {
            self.active.remove(&req.id);
            return Ok(None);
        }

        let tail = ActiveReverbTail {
            id: req.id,
            priority: req.priority,
            current_level_mdb: req.initial_level_mdb,
            elapsed_ms: 0,
            rt60_ms: req.rt60_ms,
        };

        if let Entry::Occupied(mut occupied) = self.active.entry(req.id) {
            occupied.insert(tail);
            return Ok(None);
        }

        if self.active.len() >= self.config.max_active_tails {
            let Some(victim) = self.select_weakest_tail() else {
                return Ok(None);
            };
            let req_strength = (req.priority, req.initial_level_mdb, req.id);
            let victim_strength = (victim.priority, victim.current_level_mdb, victim.id);
            if req_strength <= victim_strength {
                return Ok(None);
            }
            self.active.remove(&victim.id);
            self.active.insert(req.id, tail);
            return Ok(Some(victim.id));
        }

        self.active.insert(req.id, tail);
        Ok(None)
    }

    pub fn step(&mut self, dt_ms: u32) -> Vec<ReverbTailId> {
        let mut reclaimed = Vec::new();
        for tail in self.active.values_mut() {
            let decay_mdb =
                (i128::from(RT60_DECAY_MDB) * i128::from(dt_ms)) / i128::from(tail.rt60_ms);
            let next_level = (i128::from(tail.current_level_mdb) - decay_mdb)
                .clamp(i128::from(i32::MIN), i128::from(i32::MAX))
                as i32;
            tail.current_level_mdb = next_level;
            tail.elapsed_ms = tail.elapsed_ms.saturating_add(dt_ms);
            if tail.current_level_mdb <= self.config.silence_floor_mdb {
                reclaimed.push(tail.id);
            }
        }
        for id in &reclaimed {
            self.active.remove(id);
        }
        reclaimed
    }

    #[must_use]
    pub fn active_tails(&self) -> Vec<ActiveReverbTail> {
        self.active.values().copied().collect()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(REVERB_IMPULSE_TAIL_BUDGETER_HASH_DOMAIN);

        hasher.write_u64(self.config.max_active_tails as u64);
        hasher.write_i32(self.config.silence_floor_mdb);

        hasher.write_u64(self.active.len() as u64);
        for tail in self.active.values() {
            hasher.write_u64(tail.id.0);
            hasher.write_bytes(&[tail.priority]);
            hasher.write_i32(tail.current_level_mdb);
            hasher.write_u32(tail.elapsed_ms);
            hasher.write_u32(tail.rt60_ms);
        }

        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.active.clear();
    }

    #[must_use]
    fn select_weakest_tail(&self) -> Option<ActiveReverbTail> {
        self.active
            .values()
            .min_by_key(|tail| (tail.priority, tail.current_level_mdb, tail.id))
            .copied()
    }
}

impl PieParticipant for ReverbImpulseTailBudgeter {
    fn participant_name(&self) -> &'static str {
        "reverb_impulse_tail_budgeter"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ReverbBudgeterPieSnapshot {
            config: self.config,
            active: self.active.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.active = snapshot.active;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ActiveReverbTail, DEFAULT_MAX_ACTIVE_TAILS, DEFAULT_SILENCE_FLOOR_MDB,
        REVERB_IMPULSE_TAIL_BUDGETER_HASH_DOMAIN, RT60_DECAY_MDB, ReverbBudgetError,
        ReverbImpulseTailBudgeter, ReverbTailBudgetConfig, ReverbTailId, ReverbTailRequest,
    };
    use unbound_engine_core::PieParticipant;

    #[test]
    fn invalid_config_and_request_return_errors_without_panicking() {
        assert_eq!(
            ReverbImpulseTailBudgeter::new(ReverbTailBudgetConfig {
                max_active_tails: 0,
                silence_floor_mdb: DEFAULT_SILENCE_FLOOR_MDB,
            }),
            Err(ReverbBudgetError::InvalidConfig(
                "max_active_tails must be > 0"
            ))
        );

        let mut budgeter = ReverbImpulseTailBudgeter::default();
        assert_eq!(budgeter.config().max_active_tails, DEFAULT_MAX_ACTIVE_TAILS);
        assert_eq!(
            budgeter.spawn_tail(ReverbTailRequest {
                id: ReverbTailId(1),
                priority: 5,
                initial_level_mdb: 0,
                rt60_ms: 0,
            }),
            Err(ReverbBudgetError::InvalidRequest("rt60_ms must be > 0"))
        );
        assert!(budgeter.active_tails().is_empty());
    }

    #[test]
    fn rt60_integer_decay_and_silence_reclamation_follow_exact_math() {
        let mut budgeter = ReverbImpulseTailBudgeter::new(ReverbTailBudgetConfig {
            max_active_tails: 4,
            silence_floor_mdb: -60_000,
        })
        .expect("valid config");

        assert_eq!(
            budgeter.spawn_tail(ReverbTailRequest {
                id: ReverbTailId(10),
                priority: 1,
                initial_level_mdb: 0,
                rt60_ms: 2_000,
            }),
            Ok(None)
        );
        assert_eq!(
            budgeter.spawn_tail(ReverbTailRequest {
                id: ReverbTailId(20),
                priority: 1,
                initial_level_mdb: -30_000,
                rt60_ms: 1_000,
            }),
            Ok(None)
        );

        // After 500ms:
        // - id 10 decays (60_000 * 500) / 2_000 = 15_000 mdb -> -15_000 mdb
        // - id 20 decays (60_000 * 500) / 1_000 = 30_000 mdb -> -60_000 mdb (<= silence floor => reclaimed)
        let reclaimed = budgeter.step(500);
        assert_eq!(reclaimed, vec![ReverbTailId(20)]);
        assert_eq!(
            budgeter.active_tails(),
            vec![ActiveReverbTail {
                id: ReverbTailId(10),
                priority: 1,
                current_level_mdb: -15_000,
                elapsed_ms: 500,
                rt60_ms: 2_000,
            }]
        );

        // Remaining 1500ms decays 45_000 mdb -> -60_000 mdb => reclaimed.
        assert_eq!(budgeter.step(1_500), vec![ReverbTailId(10)]);
        assert!(budgeter.active_tails().is_empty());
    }

    #[test]
    fn deterministic_eviction_and_weak_request_rejection() {
        let mut budgeter = ReverbImpulseTailBudgeter::new(ReverbTailBudgetConfig {
            max_active_tails: 2,
            silence_floor_mdb: -60_000,
        })
        .expect("valid config");

        assert_eq!(
            budgeter.spawn_tail(ReverbTailRequest {
                id: ReverbTailId(5),
                priority: 2,
                initial_level_mdb: -10_000,
                rt60_ms: 1_000,
            }),
            Ok(None)
        );
        assert_eq!(
            budgeter.spawn_tail(ReverbTailRequest {
                id: ReverbTailId(3),
                priority: 2,
                initial_level_mdb: -10_000,
                rt60_ms: 1_000,
            }),
            Ok(None)
        );

        // Weaker than all active tails -> rejected cleanly.
        assert_eq!(
            budgeter.spawn_tail(ReverbTailRequest {
                id: ReverbTailId(1),
                priority: 2,
                initial_level_mdb: -10_000,
                rt60_ms: 1_000,
            }),
            Ok(None)
        );
        assert_eq!(budgeter.active_count(), 2);

        // Stronger tail evicts weakest by (priority ASC, level ASC, id ASC) -> id 3.
        assert_eq!(
            budgeter.spawn_tail(ReverbTailRequest {
                id: ReverbTailId(10),
                priority: 3,
                initial_level_mdb: -20_000,
                rt60_ms: 1_000,
            }),
            Ok(Some(ReverbTailId(3)))
        );
        let ids: Vec<ReverbTailId> = budgeter.active_tails().into_iter().map(|t| t.id).collect();
        assert_eq!(ids, vec![ReverbTailId(5), ReverbTailId(10)]);
    }

    #[test]
    fn extreme_overflow_boundaries_never_panic() {
        let mut budgeter = ReverbImpulseTailBudgeter::new(ReverbTailBudgetConfig {
            max_active_tails: 2,
            silence_floor_mdb: i32::MIN + 1,
        })
        .expect("valid config");

        assert_eq!(RT60_DECAY_MDB, 60_000);
        assert_eq!(
            budgeter.spawn_tail(ReverbTailRequest {
                id: ReverbTailId(u64::MAX),
                priority: u8::MAX,
                initial_level_mdb: i32::MAX,
                rt60_ms: 1,
            }),
            Ok(None)
        );

        // Extreme dt_ms = u32::MAX with rt60_ms = 1 uses i128 safely and clamps to i32::MIN.
        let reclaimed = budgeter.step(u32::MAX);
        assert_eq!(reclaimed, vec![ReverbTailId(u64::MAX)]);
        assert!(budgeter.active_tails().is_empty());

        // Request at or below silence floor is immediately culled without occupying a slot.
        assert_eq!(
            budgeter.spawn_tail(ReverbTailRequest {
                id: ReverbTailId(7),
                priority: 1,
                initial_level_mdb: i32::MIN,
                rt60_ms: 500,
            }),
            Ok(None)
        );
        assert!(budgeter.active_tails().is_empty());
    }

    #[test]
    fn state_hash_domain_and_pie_reset_zero_residue() {
        assert_eq!(
            REVERB_IMPULSE_TAIL_BUDGETER_HASH_DOMAIN,
            b"unbound.audio.reverb_impulse_tail_budgeter.v1"
        );

        let mut budgeter = ReverbImpulseTailBudgeter::new(ReverbTailBudgetConfig {
            max_active_tails: 4,
            silence_floor_mdb: -60_000,
        })
        .expect("valid config");

        let baseline = budgeter.state_hash();
        budgeter.capture_pie_snapshot();

        let _ = budgeter
            .spawn_tail(ReverbTailRequest {
                id: ReverbTailId(1),
                priority: 2,
                initial_level_mdb: -5_000,
                rt60_ms: 1_500,
            })
            .expect("spawn ok");
        assert_ne!(budgeter.state_hash(), baseline);

        budgeter.reset_for_pie();
        assert_eq!(budgeter.state_hash(), baseline);
        assert!(budgeter.active_tails().is_empty());

        budgeter.restore_pie_snapshot();
        assert_eq!(budgeter.state_hash(), baseline);
        assert_eq!(budgeter.participant_name(), "reverb_impulse_tail_budgeter");
    }
}

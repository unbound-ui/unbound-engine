use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, DeterministicHash, PieParticipant, hash_to_hex};

use crate::script_sandbox::{
    ScriptExecutionContext, ScriptHostBridge, ScriptInvocationResult, ScriptPolicy, ScriptProgram,
    ScriptSandboxError, ScriptValue,
};

pub const SCRIPT_EVENT_RUNTIME_SCHEMA_VERSION: u32 = 1;
pub const SCRIPT_EVENT_RUNTIME_PARTICIPANT_NAME: &str = "script_event_runtime";
pub const SCRIPT_EVENT_RUNTIME_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:script-event-runtime-state:v1\0";
pub const SCRIPT_EVENT_RUNTIME_DISPATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:script-event-runtime-dispatch:v1\0";
pub const SCRIPT_EVENT_RUNTIME_HOT_SWAP_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:script-event-runtime-hot-swap:v1\0";

pub const DEFAULT_MAX_SCRIPT_EVENT_BINDINGS_PER_TOPIC: usize = 64;
pub const DEFAULT_MAX_SCRIPT_EVENT_HISTORY_LEN: usize = 256;
pub const DEFAULT_MAX_SCRIPT_EVENT_ROLLBACK_STACK_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScriptEventSafepointPhase {
    AtSafepoint { last_tick: u64 },
    InStep { tick: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScriptEventRuntimeConfig {
    pub max_bindings_per_topic: usize,
    pub max_history_len: usize,
    pub max_rollback_stack_len: usize,
}

impl ScriptEventRuntimeConfig {
    #[must_use]
    pub const fn new(
        max_bindings_per_topic: usize,
        max_history_len: usize,
        max_rollback_stack_len: usize,
    ) -> Self {
        Self {
            max_bindings_per_topic,
            max_history_len,
            max_rollback_stack_len,
        }
    }

    pub fn validate(&self) -> Result<(), ScriptEventRuntimeError> {
        if self.max_bindings_per_topic == 0 {
            return Err(ScriptEventRuntimeError::InvalidConfig {
                reason: "max_bindings_per_topic must be greater than zero",
            });
        }
        if self.max_history_len == 0 {
            return Err(ScriptEventRuntimeError::InvalidConfig {
                reason: "max_history_len must be greater than zero",
            });
        }
        if self.max_rollback_stack_len == 0 {
            return Err(ScriptEventRuntimeError::InvalidConfig {
                reason: "max_rollback_stack_len must be greater than zero",
            });
        }
        Ok(())
    }
}

impl Default for ScriptEventRuntimeConfig {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_SCRIPT_EVENT_BINDINGS_PER_TOPIC,
            DEFAULT_MAX_SCRIPT_EVENT_HISTORY_LEN,
            DEFAULT_MAX_SCRIPT_EVENT_ROLLBACK_STACK_LEN,
        )
    }
}

impl DeterministicHash for ScriptEventRuntimeConfig {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.max_bindings_per_topic as u64);
        hasher.write_u64(self.max_history_len as u64);
        hasher.write_u64(self.max_rollback_stack_len as u64);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScriptEventBindingKey {
    pub priority: i32,
    pub binding_id: String,
}

impl ScriptEventBindingKey {
    #[must_use]
    pub fn new(priority: i32, binding_id: impl Into<String>) -> Self {
        Self {
            priority,
            binding_id: binding_id.into(),
        }
    }
}

impl DeterministicHash for ScriptEventBindingKey {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_i32(self.priority);
        hasher.write_str(&self.binding_id);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEventBinding {
    pub binding_id: String,
    pub topic: String,
    pub script_id: String,
    pub priority: i32,
    pub enabled: bool,
}

impl ScriptEventBinding {
    #[must_use]
    pub fn key(&self) -> ScriptEventBindingKey {
        ScriptEventBindingKey {
            priority: self.priority,
            binding_id: self.binding_id.clone(),
        }
    }
}

impl DeterministicHash for ScriptEventBinding {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.binding_id);
        hasher.write_str(&self.topic);
        hasher.write_str(&self.script_id);
        hasher.write_i32(self.priority);
        hasher.write_bool(self.enabled);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptVersionRecord {
    pub script_id: String,
    pub version: u64,
    pub program_hash: [u8; 32],
    pub program: ScriptProgram,
    pub policy: ScriptPolicy,
    pub activated_at_tick: u64,
}

impl ScriptVersionRecord {
    #[must_use]
    pub fn program_hash_hex(&self) -> String {
        hash_to_hex(&self.program_hash)
    }
}

impl DeterministicHash for ScriptVersionRecord {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.script_id);
        hasher.write_u64(self.version);
        hasher.write_bytes(&self.program_hash);
        self.program.deterministic_hash(hasher);
        self.policy.deterministic_hash(hasher);
        hasher.write_u64(self.activated_at_tick);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEventTrigger {
    pub topic: String,
    pub tick: u64,
    pub source_entity_id: Option<u64>,
    pub payload: ScriptValue,
}

impl ScriptEventTrigger {
    #[must_use]
    pub fn new(topic: impl Into<String>, tick: u64, payload: ScriptValue) -> Self {
        Self {
            topic: topic.into(),
            tick,
            source_entity_id: None,
            payload,
        }
    }

    #[must_use]
    pub const fn with_source_entity(mut self, entity_id: u64) -> Self {
        self.source_entity_id = Some(entity_id);
        self
    }
}

impl DeterministicHash for ScriptEventTrigger {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.topic);
        hasher.write_u64(self.tick);
        hasher.write_bool(self.source_entity_id.is_some());
        if let Some(entity_id) = self.source_entity_id {
            hasher.write_u64(entity_id);
        }
        self.payload.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptEventExecutionStatus {
    Succeeded(ScriptInvocationResult),
    FailedRolledBack(ScriptSandboxError),
}

impl DeterministicHash for ScriptEventExecutionStatus {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Succeeded(result) => {
                hasher.write_bytes(&[1]);
                result.deterministic_hash(hasher);
            }
            Self::FailedRolledBack(error) => {
                hasher.write_bytes(&[2]);
                hasher.write_str(&error.to_string());
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEventBindingOutcome {
    pub binding_id: String,
    pub priority: i32,
    pub script_id: String,
    pub script_version: u64,
    pub status: ScriptEventExecutionStatus,
}

impl DeterministicHash for ScriptEventBindingOutcome {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.binding_id);
        hasher.write_i32(self.priority);
        hasher.write_str(&self.script_id);
        hasher.write_u64(self.script_version);
        self.status.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEventDispatchReport {
    pub topic: String,
    pub tick: u64,
    pub source_entity_id: Option<u64>,
    pub matched_bindings: usize,
    pub executed_bindings: usize,
    pub succeeded_bindings: usize,
    pub failed_bindings: usize,
    pub skipped_bindings: usize,
    pub outcomes: Vec<ScriptEventBindingOutcome>,
    pub dispatch_digest_blake3: [u8; 32],
}

impl ScriptEventDispatchReport {
    #[must_use]
    pub fn dispatch_digest_hex(&self) -> String {
        hash_to_hex(&self.dispatch_digest_blake3)
    }
}

impl DeterministicHash for ScriptEventDispatchReport {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.topic);
        hasher.write_u64(self.tick);
        hasher.write_bool(self.source_entity_id.is_some());
        if let Some(entity_id) = self.source_entity_id {
            hasher.write_u64(entity_id);
        }
        hasher.write_u64(self.matched_bindings as u64);
        hasher.write_u64(self.executed_bindings as u64);
        hasher.write_u64(self.succeeded_bindings as u64);
        hasher.write_u64(self.failed_bindings as u64);
        hasher.write_u64(self.skipped_bindings as u64);
        hasher.write_u64(self.outcomes.len() as u64);
        for outcome in &self.outcomes {
            outcome.deterministic_hash(hasher);
        }
        hasher.write_bytes(&self.dispatch_digest_blake3);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptHotSwapCandidate {
    pub script_id: String,
    pub next_program: ScriptProgram,
    pub next_policy: Option<ScriptPolicy>,
    pub expected_current_version: Option<u64>,
    pub run_validation_probe: bool,
}

impl ScriptHotSwapCandidate {
    #[must_use]
    pub fn new(script_id: impl Into<String>, next_program: ScriptProgram) -> Self {
        Self {
            script_id: script_id.into(),
            next_program,
            next_policy: None,
            expected_current_version: None,
            run_validation_probe: true,
        }
    }

    #[must_use]
    pub fn with_policy(mut self, policy: ScriptPolicy) -> Self {
        self.next_policy = Some(policy);
        self
    }

    #[must_use]
    pub const fn with_expected_version(mut self, version: u64) -> Self {
        self.expected_current_version = Some(version);
        self
    }

    #[must_use]
    pub const fn with_validation_probe(mut self, enabled: bool) -> Self {
        self.run_validation_probe = enabled;
        self
    }
}

impl DeterministicHash for ScriptHotSwapCandidate {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.script_id);
        self.next_program.deterministic_hash(hasher);
        hasher.write_bool(self.next_policy.is_some());
        if let Some(policy) = &self.next_policy {
            policy.deterministic_hash(hasher);
        }
        hasher.write_bool(self.expected_current_version.is_some());
        if let Some(version) = self.expected_current_version {
            hasher.write_u64(version);
        }
        hasher.write_bool(self.run_validation_probe);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptHotSwapOutcome {
    pub script_id: String,
    pub version_before: u64,
    pub version_after: u64,
    pub restored_from_version: Option<u64>,
    pub previous_program_hash: [u8; 32],
    pub new_program_hash: [u8; 32],
    pub applied_at_tick: u64,
    pub probe_result: Option<ScriptInvocationResult>,
    pub transition_digest_blake3: [u8; 32],
}

impl ScriptHotSwapOutcome {
    #[must_use]
    pub fn transition_digest_hex(&self) -> String {
        hash_to_hex(&self.transition_digest_blake3)
    }
}

impl DeterministicHash for ScriptHotSwapOutcome {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.script_id);
        hasher.write_u64(self.version_before);
        hasher.write_u64(self.version_after);
        hasher.write_bool(self.restored_from_version.is_some());
        if let Some(restored) = self.restored_from_version {
            hasher.write_u64(restored);
        }
        hasher.write_bytes(&self.previous_program_hash);
        hasher.write_bytes(&self.new_program_hash);
        hasher.write_u64(self.applied_at_tick);
        hasher.write_bool(self.probe_result.is_some());
        if let Some(probe) = &self.probe_result {
            probe.deterministic_hash(hasher);
        }
        hasher.write_bytes(&self.transition_digest_blake3);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptEventRuntimeError {
    InvalidConfig {
        reason: &'static str,
    },
    InvalidBindingId,
    InvalidTopic,
    NotAtSafepoint {
        active_tick: u64,
    },
    AlreadyInStep {
        active_tick: u64,
    },
    StepTickMismatch {
        expected_tick: u64,
        found_tick: u64,
    },
    NotInStep,
    DuplicateScriptId {
        script_id: String,
    },
    ScriptNotFound {
        script_id: String,
    },
    ScriptIdMismatch {
        expected: String,
        found: String,
    },
    ScriptHasActiveBindings {
        script_id: String,
        binding_count: usize,
    },
    DuplicateBindingId {
        binding_id: String,
    },
    DuplicateTopicScriptSubscription {
        topic: String,
        script_id: String,
    },
    TopicBindingLimitExceeded {
        topic: String,
        limit: usize,
    },
    BindingNotFound {
        binding_id: String,
    },
    SubscriptionNotFound {
        topic: String,
        script_id: String,
    },
    NoStagedHotSwaps,
    VersionConflict {
        script_id: String,
        expected: u64,
        actual: u64,
    },
    HotSwapRolledBack {
        script_id: String,
        stable_version: u64,
        cause: ScriptSandboxError,
    },
    NoRollbackVersionAvailable {
        script_id: String,
    },
    Sandbox(ScriptSandboxError),
}

impl From<ScriptSandboxError> for ScriptEventRuntimeError {
    fn from(value: ScriptSandboxError) -> Self {
        Self::Sandbox(value)
    }
}

impl fmt::Display for ScriptEventRuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { reason } => {
                write!(f, "invalid script event runtime config: {reason}")
            }
            Self::InvalidBindingId => f.write_str("script event binding_id must not be empty"),
            Self::InvalidTopic => f.write_str("script event topic must not be empty"),
            Self::NotAtSafepoint { active_tick } => write!(
                f,
                "script hot-swap operation rejected mid-step at tick {active_tick}; must run at safepoint"
            ),
            Self::AlreadyInStep { active_tick } => {
                write!(f, "simulation step already active at tick {active_tick}")
            }
            Self::StepTickMismatch {
                expected_tick,
                found_tick,
            } => write!(
                f,
                "end_step tick mismatch: expected {expected_tick}, got {found_tick}"
            ),
            Self::NotInStep => f.write_str("end_step called while not inside a simulation step"),
            Self::DuplicateScriptId { script_id } => {
                write!(f, "script `{script_id}` is already registered")
            }
            Self::ScriptNotFound { script_id } => {
                write!(f, "script `{script_id}` is not registered")
            }
            Self::ScriptIdMismatch { expected, found } => write!(
                f,
                "hot-swap candidate script_id mismatch: expected `{expected}`, program declared `{found}`"
            ),
            Self::ScriptHasActiveBindings {
                script_id,
                binding_count,
            } => write!(
                f,
                "cannot unregister script `{script_id}` with {binding_count} active event binding(s)"
            ),
            Self::DuplicateBindingId { binding_id } => {
                write!(f, "script event binding `{binding_id}` already exists")
            }
            Self::DuplicateTopicScriptSubscription { topic, script_id } => write!(
                f,
                "script `{script_id}` is already subscribed to topic `{topic}`"
            ),
            Self::TopicBindingLimitExceeded { topic, limit } => write!(
                f,
                "topic `{topic}` reached maximum script binding limit ({limit})"
            ),
            Self::BindingNotFound { binding_id } => {
                write!(f, "script event binding `{binding_id}` not found")
            }
            Self::SubscriptionNotFound { topic, script_id } => write!(
                f,
                "no subscription found for script `{script_id}` on topic `{topic}`"
            ),
            Self::NoStagedHotSwaps => f.write_str("no staged script hot-swap candidates to commit"),
            Self::VersionConflict {
                script_id,
                expected,
                actual,
            } => write!(
                f,
                "script `{script_id}` version conflict: expected v{expected}, active v{actual}"
            ),
            Self::HotSwapRolledBack {
                script_id,
                stable_version,
                cause,
            } => write!(
                f,
                "script `{script_id}` hot-swap failed and rolled back to stable v{stable_version}: {cause}"
            ),
            Self::NoRollbackVersionAvailable { script_id } => {
                write!(
                    f,
                    "script `{script_id}` has no previous stable version to roll back to"
                )
            }
            Self::Sandbox(err) => write!(f, "script sandbox error: {err}"),
        }
    }
}

impl Error for ScriptEventRuntimeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RegisteredScriptSlot {
    active: ScriptVersionRecord,
    context: ScriptExecutionContext,
    rollback_stack: Vec<ScriptVersionRecord>,
}

impl DeterministicHash for RegisteredScriptSlot {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.active.deterministic_hash(hasher);
        self.context.deterministic_hash(hasher);
        hasher.write_u64(self.rollback_stack.len() as u64);
        for record in &self.rollback_stack {
            record.deterministic_hash(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScriptEventRuntimePieSnapshot {
    config: ScriptEventRuntimeConfig,
    current_tick: u64,
    scripts: BTreeMap<String, RegisteredScriptSlot>,
    bindings: BTreeMap<String, ScriptEventBinding>,
    topic_bindings: BTreeMap<String, BTreeSet<ScriptEventBindingKey>>,
    topic_script_index: BTreeMap<(String, String), String>,
    dispatch_history: Vec<ScriptEventDispatchReport>,
    hot_swap_history: Vec<ScriptHotSwapOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScriptEventRuntime {
    config: ScriptEventRuntimeConfig,
    current_tick: u64,
    in_step_tick: Option<u64>,
    scripts: BTreeMap<String, RegisteredScriptSlot>,
    bindings: BTreeMap<String, ScriptEventBinding>,
    topic_bindings: BTreeMap<String, BTreeSet<ScriptEventBindingKey>>,
    topic_script_index: BTreeMap<(String, String), String>,
    staged_hot_swaps: BTreeMap<String, ScriptHotSwapCandidate>,
    dispatch_history: Vec<ScriptEventDispatchReport>,
    hot_swap_history: Vec<ScriptHotSwapOutcome>,
    pie_snapshot: Option<ScriptEventRuntimePieSnapshot>,
}

impl ScriptEventRuntime {
    pub fn new(config: ScriptEventRuntimeConfig) -> Result<Self, ScriptEventRuntimeError> {
        config.validate()?;
        Ok(Self {
            config,
            current_tick: 0,
            in_step_tick: None,
            scripts: BTreeMap::new(),
            bindings: BTreeMap::new(),
            topic_bindings: BTreeMap::new(),
            topic_script_index: BTreeMap::new(),
            staged_hot_swaps: BTreeMap::new(),
            dispatch_history: Vec::new(),
            hot_swap_history: Vec::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> ScriptEventRuntimeConfig {
        self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn safepoint_phase(&self) -> ScriptEventSafepointPhase {
        match self.in_step_tick {
            Some(tick) => ScriptEventSafepointPhase::InStep { tick },
            None => ScriptEventSafepointPhase::AtSafepoint {
                last_tick: self.current_tick,
            },
        }
    }

    #[must_use]
    pub const fn is_at_safepoint(&self) -> bool {
        self.in_step_tick.is_none()
    }

    pub fn begin_step(&mut self, tick: u64) -> Result<(), ScriptEventRuntimeError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(ScriptEventRuntimeError::AlreadyInStep { active_tick });
        }
        self.in_step_tick = Some(tick);
        Ok(())
    }

    pub fn end_step(&mut self, tick: u64) -> Result<(), ScriptEventRuntimeError> {
        let Some(active_tick) = self.in_step_tick else {
            return Err(ScriptEventRuntimeError::NotInStep);
        };
        if active_tick != tick {
            return Err(ScriptEventRuntimeError::StepTickMismatch {
                expected_tick: active_tick,
                found_tick: tick,
            });
        }
        self.in_step_tick = None;
        self.current_tick = tick;
        Ok(())
    }

    pub fn register_script(
        &mut self,
        program: ScriptProgram,
        policy: ScriptPolicy,
    ) -> Result<ScriptVersionRecord, ScriptEventRuntimeError> {
        program.validate()?;
        policy.validate()?;
        if self.scripts.contains_key(&program.script_id) {
            return Err(ScriptEventRuntimeError::DuplicateScriptId {
                script_id: program.script_id,
            });
        }

        let mut context = ScriptExecutionContext::new(policy.clone())?;
        context.set_tick(self.current_tick);

        let record = ScriptVersionRecord {
            script_id: program.script_id.clone(),
            version: 1,
            program_hash: program.program_hash(),
            program,
            policy,
            activated_at_tick: self.current_tick,
        };

        self.scripts.insert(
            record.script_id.clone(),
            RegisteredScriptSlot {
                active: record.clone(),
                context,
                rollback_stack: Vec::new(),
            },
        );
        Ok(record)
    }

    pub fn unregister_script(
        &mut self,
        script_id: &str,
    ) -> Result<ScriptVersionRecord, ScriptEventRuntimeError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(ScriptEventRuntimeError::NotAtSafepoint { active_tick });
        }
        let active_bindings = self
            .bindings
            .values()
            .filter(|binding| binding.script_id == script_id)
            .count();
        if active_bindings > 0 {
            return Err(ScriptEventRuntimeError::ScriptHasActiveBindings {
                script_id: script_id.to_owned(),
                binding_count: active_bindings,
            });
        }
        let slot = self.scripts.remove(script_id).ok_or_else(|| {
            ScriptEventRuntimeError::ScriptNotFound {
                script_id: script_id.to_owned(),
            }
        })?;
        self.staged_hot_swaps.remove(script_id);
        Ok(slot.active)
    }

    #[must_use]
    pub fn script_version(&self, script_id: &str) -> Option<u64> {
        self.scripts.get(script_id).map(|slot| slot.active.version)
    }

    #[must_use]
    pub fn script_record(&self, script_id: &str) -> Option<&ScriptVersionRecord> {
        self.scripts.get(script_id).map(|slot| &slot.active)
    }

    #[must_use]
    pub fn script_context(&self, script_id: &str) -> Option<&ScriptExecutionContext> {
        self.scripts.get(script_id).map(|slot| &slot.context)
    }

    #[must_use]
    pub fn registered_script_ids(&self) -> Vec<String> {
        self.scripts.keys().cloned().collect()
    }

    #[must_use]
    pub fn rollback_history_len(&self, script_id: &str) -> usize {
        self.scripts
            .get(script_id)
            .map_or(0, |slot| slot.rollback_stack.len())
    }

    pub fn subscribe(
        &mut self,
        binding_id: impl Into<String>,
        topic: impl Into<String>,
        script_id: impl Into<String>,
        priority: i32,
    ) -> Result<ScriptEventBinding, ScriptEventRuntimeError> {
        let binding_id = binding_id.into();
        let topic = topic.into();
        let script_id = script_id.into();

        if binding_id.trim().is_empty() {
            return Err(ScriptEventRuntimeError::InvalidBindingId);
        }
        if topic.trim().is_empty() {
            return Err(ScriptEventRuntimeError::InvalidTopic);
        }
        if !self.scripts.contains_key(&script_id) {
            return Err(ScriptEventRuntimeError::ScriptNotFound { script_id });
        }
        if self.bindings.contains_key(&binding_id) {
            return Err(ScriptEventRuntimeError::DuplicateBindingId { binding_id });
        }
        let pair_key = (topic.clone(), script_id.clone());
        if self.topic_script_index.contains_key(&pair_key) {
            return Err(ScriptEventRuntimeError::DuplicateTopicScriptSubscription {
                topic,
                script_id,
            });
        }

        let current_topic_len = self.topic_bindings.get(&topic).map_or(0, BTreeSet::len);
        if current_topic_len >= self.config.max_bindings_per_topic {
            return Err(ScriptEventRuntimeError::TopicBindingLimitExceeded {
                topic,
                limit: self.config.max_bindings_per_topic,
            });
        }

        let binding = ScriptEventBinding {
            binding_id: binding_id.clone(),
            topic: topic.clone(),
            script_id,
            priority,
            enabled: true,
        };
        let key = binding.key();

        self.topic_bindings.entry(topic).or_default().insert(key);
        self.topic_script_index.insert(pair_key, binding_id.clone());
        self.bindings.insert(binding_id, binding.clone());
        Ok(binding)
    }

    pub fn unsubscribe(
        &mut self,
        binding_id: &str,
    ) -> Result<ScriptEventBinding, ScriptEventRuntimeError> {
        let Some(binding) = self.bindings.remove(binding_id) else {
            return Err(ScriptEventRuntimeError::BindingNotFound {
                binding_id: binding_id.to_owned(),
            });
        };
        let key = binding.key();
        if let Some(topic_set) = self.topic_bindings.get_mut(&binding.topic) {
            topic_set.remove(&key);
            if topic_set.is_empty() {
                self.topic_bindings.remove(&binding.topic);
            }
        }
        self.topic_script_index
            .remove(&(binding.topic.clone(), binding.script_id.clone()));
        Ok(binding)
    }

    pub fn unsubscribe_by_topic_and_script(
        &mut self,
        topic: &str,
        script_id: &str,
    ) -> Result<ScriptEventBinding, ScriptEventRuntimeError> {
        let pair_key = (topic.to_owned(), script_id.to_owned());
        let Some(binding_id) = self.topic_script_index.get(&pair_key).cloned() else {
            return Err(ScriptEventRuntimeError::SubscriptionNotFound {
                topic: topic.to_owned(),
                script_id: script_id.to_owned(),
            });
        };
        self.unsubscribe(&binding_id)
    }

    pub fn set_binding_enabled(
        &mut self,
        binding_id: &str,
        enabled: bool,
    ) -> Result<bool, ScriptEventRuntimeError> {
        let Some(binding) = self.bindings.get_mut(binding_id) else {
            return Err(ScriptEventRuntimeError::BindingNotFound {
                binding_id: binding_id.to_owned(),
            });
        };
        let previous = binding.enabled;
        binding.enabled = enabled;
        Ok(previous)
    }

    #[must_use]
    pub fn binding(&self, binding_id: &str) -> Option<&ScriptEventBinding> {
        self.bindings.get(binding_id)
    }

    #[must_use]
    pub fn total_bindings(&self) -> usize {
        self.bindings.len()
    }

    #[must_use]
    pub fn bindings_for_topic(&self, topic: &str) -> Vec<&ScriptEventBinding> {
        let Some(keys) = self.topic_bindings.get(topic) else {
            return Vec::new();
        };
        keys.iter()
            .filter_map(|key| self.bindings.get(&key.binding_id))
            .collect()
    }

    #[must_use]
    pub fn dispatch_history(&self) -> &[ScriptEventDispatchReport] {
        &self.dispatch_history
    }

    #[must_use]
    pub fn hot_swap_history(&self) -> &[ScriptHotSwapOutcome] {
        &self.hot_swap_history
    }

    #[must_use]
    pub fn staged_hot_swap_count(&self) -> usize {
        self.staged_hot_swaps.len()
    }

    pub fn stage_hot_swap(
        &mut self,
        candidate: ScriptHotSwapCandidate,
    ) -> Result<(), ScriptEventRuntimeError> {
        if !self.scripts.contains_key(&candidate.script_id) {
            return Err(ScriptEventRuntimeError::ScriptNotFound {
                script_id: candidate.script_id,
            });
        }
        if candidate.next_program.script_id != candidate.script_id {
            return Err(ScriptEventRuntimeError::ScriptIdMismatch {
                expected: candidate.script_id,
                found: candidate.next_program.script_id,
            });
        }
        self.staged_hot_swaps
            .insert(candidate.script_id.clone(), candidate);
        Ok(())
    }

    pub fn discard_staged_hot_swap(&mut self, script_id: &str) -> bool {
        self.staged_hot_swaps.remove(script_id).is_some()
    }

    pub fn dispatch_event<H: ScriptHostBridge>(
        &mut self,
        trigger: &ScriptEventTrigger,
        host: &mut H,
    ) -> Result<ScriptEventDispatchReport, ScriptEventRuntimeError> {
        if trigger.topic.trim().is_empty() {
            return Err(ScriptEventRuntimeError::InvalidTopic);
        }

        let ordered_binding_ids: Vec<String> = self
            .topic_bindings
            .get(&trigger.topic)
            .map(|keys| keys.iter().map(|key| key.binding_id.clone()).collect())
            .unwrap_or_default();

        let matched_bindings = ordered_binding_ids.len();
        let mut executed_bindings = 0usize;
        let mut succeeded_bindings = 0usize;
        let mut failed_bindings = 0usize;
        let mut skipped_bindings = 0usize;
        let mut outcomes = Vec::with_capacity(matched_bindings);

        for binding_id in ordered_binding_ids {
            let Some(binding) = self.bindings.get(&binding_id).cloned() else {
                continue;
            };
            if !binding.enabled {
                skipped_bindings = skipped_bindings.saturating_add(1);
                continue;
            }
            let Some(slot) = self.scripts.get_mut(&binding.script_id) else {
                continue;
            };

            executed_bindings = executed_bindings.saturating_add(1);
            let pre_invocation_context = slot.context.clone();
            slot.context.set_tick(trigger.tick);

            let status = match slot.context.execute(&slot.active.program, host) {
                Ok(result) => {
                    succeeded_bindings = succeeded_bindings.saturating_add(1);
                    ScriptEventExecutionStatus::Succeeded(result)
                }
                Err(error) => {
                    slot.context = pre_invocation_context;
                    failed_bindings = failed_bindings.saturating_add(1);
                    ScriptEventExecutionStatus::FailedRolledBack(error)
                }
            };

            outcomes.push(ScriptEventBindingOutcome {
                binding_id: binding.binding_id,
                priority: binding.priority,
                script_id: binding.script_id,
                script_version: slot.active.version,
                status,
            });
        }

        let dispatch_digest_blake3 = compute_dispatch_digest(
            trigger,
            matched_bindings,
            executed_bindings,
            succeeded_bindings,
            failed_bindings,
            skipped_bindings,
            &outcomes,
        );

        let report = ScriptEventDispatchReport {
            topic: trigger.topic.clone(),
            tick: trigger.tick,
            source_entity_id: trigger.source_entity_id,
            matched_bindings,
            executed_bindings,
            succeeded_bindings,
            failed_bindings,
            skipped_bindings,
            outcomes,
            dispatch_digest_blake3,
        };

        push_bounded(
            &mut self.dispatch_history,
            report.clone(),
            self.config.max_history_len,
        );
        Ok(report)
    }

    pub fn hot_swap_script_at_safepoint<H: ScriptHostBridge>(
        &mut self,
        candidate: ScriptHotSwapCandidate,
        probe_host: &mut H,
    ) -> Result<ScriptHotSwapOutcome, ScriptEventRuntimeError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(ScriptEventRuntimeError::NotAtSafepoint { active_tick });
        }

        let Some(slot) = self.scripts.get(&candidate.script_id) else {
            return Err(ScriptEventRuntimeError::ScriptNotFound {
                script_id: candidate.script_id,
            });
        };

        let stable_version = slot.active.version;
        if let Some(expected) = candidate.expected_current_version
            && expected != stable_version
        {
            return Err(ScriptEventRuntimeError::VersionConflict {
                script_id: candidate.script_id,
                expected,
                actual: stable_version,
            });
        }
        if candidate.next_program.script_id != candidate.script_id {
            return Err(ScriptEventRuntimeError::ScriptIdMismatch {
                expected: candidate.script_id,
                found: candidate.next_program.script_id,
            });
        }

        if let Err(cause) = candidate.next_program.validate() {
            return Err(ScriptEventRuntimeError::HotSwapRolledBack {
                script_id: candidate.script_id,
                stable_version,
                cause,
            });
        }

        let effective_policy = candidate
            .next_policy
            .clone()
            .unwrap_or_else(|| slot.active.policy.clone());
        if let Err(cause) = effective_policy.validate() {
            return Err(ScriptEventRuntimeError::HotSwapRolledBack {
                script_id: candidate.script_id,
                stable_version,
                cause,
            });
        }

        let mut next_context = match ScriptExecutionContext::new(effective_policy.clone()) {
            Ok(ctx) => ctx,
            Err(cause) => {
                return Err(ScriptEventRuntimeError::HotSwapRolledBack {
                    script_id: candidate.script_id,
                    stable_version,
                    cause,
                });
            }
        };
        next_context.set_tick(self.current_tick);

        let probe_result = if candidate.run_validation_probe {
            let mut shadow_context = next_context.clone();
            match shadow_context.execute(&candidate.next_program, probe_host) {
                Ok(result) => Some(result),
                Err(cause) => {
                    return Err(ScriptEventRuntimeError::HotSwapRolledBack {
                        script_id: candidate.script_id,
                        stable_version,
                        cause,
                    });
                }
            }
        } else {
            None
        };

        let version_before = stable_version;
        let version_after = version_before.saturating_add(1);
        let previous_program_hash = slot.active.program_hash;
        let new_program_hash = candidate.next_program.program_hash();
        let applied_at_tick = self.current_tick;

        let transition_digest_blake3 = compute_hot_swap_digest(
            &candidate.script_id,
            version_before,
            version_after,
            None,
            &previous_program_hash,
            &new_program_hash,
            applied_at_tick,
            probe_result.as_ref(),
        );

        let next_record = ScriptVersionRecord {
            script_id: candidate.script_id.clone(),
            version: version_after,
            program_hash: new_program_hash,
            program: candidate.next_program,
            policy: effective_policy,
            activated_at_tick: applied_at_tick,
        };

        let outcome = ScriptHotSwapOutcome {
            script_id: candidate.script_id.clone(),
            version_before,
            version_after,
            restored_from_version: None,
            previous_program_hash,
            new_program_hash,
            applied_at_tick,
            probe_result,
            transition_digest_blake3,
        };

        if let Some(live_slot) = self.scripts.get_mut(&candidate.script_id) {
            let previous_record = std::mem::replace(&mut live_slot.active, next_record);
            push_bounded(
                &mut live_slot.rollback_stack,
                previous_record,
                self.config.max_rollback_stack_len,
            );
            live_slot.context = next_context;
        }
        push_bounded(
            &mut self.hot_swap_history,
            outcome.clone(),
            self.config.max_history_len,
        );
        Ok(outcome)
    }

    pub fn commit_staged_hot_swaps_at_safepoint<H: ScriptHostBridge>(
        &mut self,
        probe_host: &mut H,
    ) -> Result<Vec<ScriptHotSwapOutcome>, ScriptEventRuntimeError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(ScriptEventRuntimeError::NotAtSafepoint { active_tick });
        }
        if self.staged_hot_swaps.is_empty() {
            return Err(ScriptEventRuntimeError::NoStagedHotSwaps);
        }

        let candidates: Vec<ScriptHotSwapCandidate> =
            self.staged_hot_swaps.values().cloned().collect();
        let mut shadow_runtime = self.clone();
        shadow_runtime.staged_hot_swaps.clear();

        let mut outcomes = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            let outcome = shadow_runtime.hot_swap_script_at_safepoint(candidate, probe_host)?;
            outcomes.push(outcome);
        }

        self.scripts = shadow_runtime.scripts;
        self.hot_swap_history = shadow_runtime.hot_swap_history;
        self.staged_hot_swaps.clear();
        Ok(outcomes)
    }

    pub fn rollback_script_at_safepoint(
        &mut self,
        script_id: &str,
    ) -> Result<ScriptHotSwapOutcome, ScriptEventRuntimeError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(ScriptEventRuntimeError::NotAtSafepoint { active_tick });
        }
        let Some(slot) = self.scripts.get_mut(script_id) else {
            return Err(ScriptEventRuntimeError::ScriptNotFound {
                script_id: script_id.to_owned(),
            });
        };
        let Some(previous_stable) = slot.rollback_stack.pop() else {
            return Err(ScriptEventRuntimeError::NoRollbackVersionAvailable {
                script_id: script_id.to_owned(),
            });
        };

        let mut restored_context = ScriptExecutionContext::new(previous_stable.policy.clone())?;
        restored_context.set_tick(self.current_tick);

        let version_before = slot.active.version;
        let version_after = version_before.saturating_add(1);
        let restored_from_version = Some(previous_stable.version);
        let previous_program_hash = slot.active.program_hash;
        let new_program_hash = previous_stable.program_hash;
        let applied_at_tick = self.current_tick;

        let transition_digest_blake3 = compute_hot_swap_digest(
            script_id,
            version_before,
            version_after,
            restored_from_version,
            &previous_program_hash,
            &new_program_hash,
            applied_at_tick,
            None,
        );

        slot.active = ScriptVersionRecord {
            script_id: script_id.to_owned(),
            version: version_after,
            program_hash: new_program_hash,
            program: previous_stable.program,
            policy: previous_stable.policy,
            activated_at_tick: applied_at_tick,
        };
        slot.context = restored_context;

        let outcome = ScriptHotSwapOutcome {
            script_id: script_id.to_owned(),
            version_before,
            version_after,
            restored_from_version,
            previous_program_hash,
            new_program_hash,
            applied_at_tick,
            probe_result: None,
            transition_digest_blake3,
        };

        push_bounded(
            &mut self.hot_swap_history,
            outcome.clone(),
            self.config.max_history_len,
        );
        Ok(outcome)
    }

    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SCRIPT_EVENT_RUNTIME_STATE_DIGEST_DOMAIN);
        hasher.write_u32(SCRIPT_EVENT_RUNTIME_SCHEMA_VERSION);
        self.config.deterministic_hash(&mut hasher);
        hasher.write_u64(self.current_tick);
        hasher.write_bool(self.in_step_tick.is_some());
        if let Some(tick) = self.in_step_tick {
            hasher.write_u64(tick);
        }

        hasher.write_u64(self.scripts.len() as u64);
        for (script_id, slot) in &self.scripts {
            hasher.write_str(script_id);
            slot.deterministic_hash(&mut hasher);
        }

        hasher.write_u64(self.bindings.len() as u64);
        for (binding_id, binding) in &self.bindings {
            hasher.write_str(binding_id);
            binding.deterministic_hash(&mut hasher);
        }

        hasher.write_u64(self.topic_bindings.len() as u64);
        for (topic, keys) in &self.topic_bindings {
            hasher.write_str(topic);
            hasher.write_u64(keys.len() as u64);
            for key in keys {
                key.deterministic_hash(&mut hasher);
            }
        }

        hasher.write_u64(self.staged_hot_swaps.len() as u64);
        for (script_id, candidate) in &self.staged_hot_swaps {
            hasher.write_str(script_id);
            candidate.deterministic_hash(&mut hasher);
        }

        hasher.write_u64(self.dispatch_history.len() as u64);
        for report in &self.dispatch_history {
            report.deterministic_hash(&mut hasher);
        }

        hasher.write_u64(self.hot_swap_history.len() as u64);
        for outcome in &self.hot_swap_history {
            outcome.deterministic_hash(&mut hasher);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.compute_state_hash())
    }
}

impl DeterministicHash for ScriptEventRuntime {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&self.compute_state_hash());
    }
}

impl PieParticipant for ScriptEventRuntime {
    fn participant_name(&self) -> &'static str {
        SCRIPT_EVENT_RUNTIME_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ScriptEventRuntimePieSnapshot {
            config: self.config,
            current_tick: self.current_tick,
            scripts: self.scripts.clone(),
            bindings: self.bindings.clone(),
            topic_bindings: self.topic_bindings.clone(),
            topic_script_index: self.topic_script_index.clone(),
            dispatch_history: self.dispatch_history.clone(),
            hot_swap_history: self.hot_swap_history.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.staged_hot_swaps.clear();
        self.in_step_tick = None;
    }

    fn restore_pie_snapshot(&mut self) {
        self.staged_hot_swaps.clear();
        self.in_step_tick = None;
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.current_tick = snapshot.current_tick;
            self.scripts = snapshot.scripts;
            self.bindings = snapshot.bindings;
            self.topic_bindings = snapshot.topic_bindings;
            self.topic_script_index = snapshot.topic_script_index;
            self.dispatch_history = snapshot.dispatch_history;
            self.hot_swap_history = snapshot.hot_swap_history;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.compute_state_hash()
    }
}

fn push_bounded<T>(buffer: &mut Vec<T>, item: T, max_len: usize) {
    if buffer.len() >= max_len {
        let overflow = buffer.len().saturating_sub(max_len).saturating_add(1);
        let drain_count = overflow.min(buffer.len());
        buffer.drain(0..drain_count);
    }
    buffer.push(item);
}

fn compute_dispatch_digest(
    trigger: &ScriptEventTrigger,
    matched_bindings: usize,
    executed_bindings: usize,
    succeeded_bindings: usize,
    failed_bindings: usize,
    skipped_bindings: usize,
    outcomes: &[ScriptEventBindingOutcome],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(SCRIPT_EVENT_RUNTIME_DISPATCH_DIGEST_DOMAIN);
    hasher.write_u32(SCRIPT_EVENT_RUNTIME_SCHEMA_VERSION);
    trigger.deterministic_hash(&mut hasher);
    hasher.write_u64(matched_bindings as u64);
    hasher.write_u64(executed_bindings as u64);
    hasher.write_u64(succeeded_bindings as u64);
    hasher.write_u64(failed_bindings as u64);
    hasher.write_u64(skipped_bindings as u64);
    hasher.write_u64(outcomes.len() as u64);
    for outcome in outcomes {
        outcome.deterministic_hash(&mut hasher);
    }
    hasher.finalize()
}

#[allow(clippy::too_many_arguments)]
fn compute_hot_swap_digest(
    script_id: &str,
    version_before: u64,
    version_after: u64,
    restored_from_version: Option<u64>,
    previous_program_hash: &[u8; 32],
    new_program_hash: &[u8; 32],
    applied_at_tick: u64,
    probe_result: Option<&ScriptInvocationResult>,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(SCRIPT_EVENT_RUNTIME_HOT_SWAP_DIGEST_DOMAIN);
    hasher.write_u32(SCRIPT_EVENT_RUNTIME_SCHEMA_VERSION);
    hasher.write_str(script_id);
    hasher.write_u64(version_before);
    hasher.write_u64(version_after);
    hasher.write_bool(restored_from_version.is_some());
    if let Some(restored) = restored_from_version {
        hasher.write_u64(restored);
    }
    hasher.write_bytes(previous_program_hash);
    hasher.write_bytes(new_program_hash);
    hasher.write_u64(applied_at_tick);
    hasher.write_bool(probe_result.is_some());
    if let Some(probe) = probe_result {
        probe.deterministic_hash(&mut hasher);
    }
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script_sandbox::{
        InMemoryScriptHostBridge, ScriptBudget, ScriptBudgetKind, ScriptCapability,
        ScriptCapabilitySet, ScriptInstruction,
    };

    fn emit_int_program(script_id: &str, channel: &str, value: i64) -> ScriptProgram {
        ScriptProgram::new(
            script_id,
            vec![
                ScriptInstruction::SetLocal {
                    name: String::from("out"),
                    value: ScriptValue::Int(value),
                },
                ScriptInstruction::EmitEvent {
                    channel: channel.to_owned(),
                    value_local: String::from("out"),
                },
                ScriptInstruction::ReturnLocal {
                    name: String::from("out"),
                },
            ],
        )
    }

    #[test]
    fn config_rejects_zero_limits() {
        assert!(ScriptEventRuntimeConfig::new(0, 16, 4).validate().is_err());
        assert!(ScriptEventRuntimeConfig::new(16, 0, 4).validate().is_err());
        assert!(ScriptEventRuntimeConfig::new(16, 16, 0).validate().is_err());
        assert!(ScriptEventRuntimeConfig::default().validate().is_ok());
    }

    #[test]
    fn dispatch_executes_bound_scripts_in_deterministic_priority_and_id_order() {
        let mut runtime_a = ScriptEventRuntime::default();
        let mut runtime_b = ScriptEventRuntime::default();

        let scripts = [
            ("script.c", 30),
            ("script.a", 10),
            ("script.b", 20),
            ("script.d", 40),
        ];

        for (id, val) in scripts {
            runtime_a
                .register_script(emit_int_program(id, "combat", val), ScriptPolicy::default())
                .expect("register script in runtime_a");
            runtime_b
                .register_script(emit_int_program(id, "combat", val), ScriptPolicy::default())
                .expect("register script in runtime_b");
        }

        runtime_a
            .subscribe("bind.z", "on_hit", "script.c", 10)
            .expect("subscribe z");
        runtime_a
            .subscribe("bind.b", "on_hit", "script.b", 5)
            .expect("subscribe b");
        runtime_a
            .subscribe("bind.a", "on_hit", "script.a", 5)
            .expect("subscribe a");
        runtime_a
            .subscribe("bind.first", "on_hit", "script.d", -1)
            .expect("subscribe first");

        runtime_b
            .subscribe("bind.first", "on_hit", "script.d", -1)
            .expect("subscribe first");
        runtime_b
            .subscribe("bind.a", "on_hit", "script.a", 5)
            .expect("subscribe a");
        runtime_b
            .subscribe("bind.z", "on_hit", "script.c", 10)
            .expect("subscribe z");
        runtime_b
            .subscribe("bind.b", "on_hit", "script.b", 5)
            .expect("subscribe b");

        let trigger = ScriptEventTrigger::new("on_hit", 7, ScriptValue::Int(99));
        let mut host_a = InMemoryScriptHostBridge::new();
        let mut host_b = InMemoryScriptHostBridge::new();

        let report_a = runtime_a
            .dispatch_event(&trigger, &mut host_a)
            .expect("dispatch runtime_a");
        let report_b = runtime_b
            .dispatch_event(&trigger, &mut host_b)
            .expect("dispatch runtime_b");

        let order_a: Vec<&str> = report_a
            .outcomes
            .iter()
            .map(|o| o.binding_id.as_str())
            .collect();
        assert_eq!(order_a, vec!["bind.first", "bind.a", "bind.b", "bind.z"]);
        assert_eq!(report_a, report_b);
        assert_eq!(
            report_a.dispatch_digest_blake3,
            report_b.dispatch_digest_blake3
        );
        assert_eq!(host_a.emitted_events(), host_b.emitted_events());
    }

    #[test]
    fn duplicate_and_missing_subscription_boundaries_fail_fast_without_panic() {
        let mut runtime = ScriptEventRuntime::new(ScriptEventRuntimeConfig::new(2, 16, 4))
            .expect("valid runtime");
        runtime
            .register_script(emit_int_program("s1", "ch", 1), ScriptPolicy::default())
            .expect("register s1");
        runtime
            .register_script(emit_int_program("s2", "ch", 2), ScriptPolicy::default())
            .expect("register s2");
        runtime
            .register_script(emit_int_program("s3", "ch", 3), ScriptPolicy::default())
            .expect("register s3");

        assert_eq!(
            runtime.subscribe("", "topic.a", "s1", 0),
            Err(ScriptEventRuntimeError::InvalidBindingId)
        );
        assert_eq!(
            runtime.subscribe("b1", "  ", "s1", 0),
            Err(ScriptEventRuntimeError::InvalidTopic)
        );
        assert_eq!(
            runtime.subscribe("b1", "topic.a", "missing", 0),
            Err(ScriptEventRuntimeError::ScriptNotFound {
                script_id: String::from("missing"),
            })
        );

        runtime
            .subscribe("b1", "topic.a", "s1", 0)
            .expect("first subscribe");
        assert_eq!(
            runtime.subscribe("b1", "topic.b", "s2", 0),
            Err(ScriptEventRuntimeError::DuplicateBindingId {
                binding_id: String::from("b1"),
            })
        );
        assert_eq!(
            runtime.subscribe("b1_dup", "topic.a", "s1", 1),
            Err(ScriptEventRuntimeError::DuplicateTopicScriptSubscription {
                topic: String::from("topic.a"),
                script_id: String::from("s1"),
            })
        );

        runtime
            .subscribe("b2", "topic.a", "s2", 1)
            .expect("second subscribe");
        assert_eq!(
            runtime.subscribe("b3", "topic.a", "s3", 2),
            Err(ScriptEventRuntimeError::TopicBindingLimitExceeded {
                topic: String::from("topic.a"),
                limit: 2,
            })
        );

        assert_eq!(
            runtime.unsubscribe("nonexistent"),
            Err(ScriptEventRuntimeError::BindingNotFound {
                binding_id: String::from("nonexistent"),
            })
        );
        assert_eq!(
            runtime.unsubscribe_by_topic_and_script("topic.a", "s3"),
            Err(ScriptEventRuntimeError::SubscriptionNotFound {
                topic: String::from("topic.a"),
                script_id: String::from("s3"),
            })
        );

        let mut host = InMemoryScriptHostBridge::new();
        let empty_report = runtime
            .dispatch_event(
                &ScriptEventTrigger::new("topic.unsubscribed", 1, ScriptValue::Unit),
                &mut host,
            )
            .expect("missing topic subscription dispatches cleanly");
        assert_eq!(empty_report.matched_bindings, 0);
        assert_eq!(empty_report.executed_bindings, 0);
        assert!(empty_report.outcomes.is_empty());

        runtime.unsubscribe("b1").expect("unsubscribe b1");
        assert_eq!(
            runtime.unsubscribe("b1"),
            Err(ScriptEventRuntimeError::BindingNotFound {
                binding_id: String::from("b1"),
            })
        );
    }

    #[test]
    fn hot_swap_increments_version_and_rolls_back_on_budget_or_validation_failure() {
        let mut runtime = ScriptEventRuntime::default();
        let tight_policy = ScriptPolicy::new(
            ScriptBudget::new(4, 4, 1024, 2),
            ScriptCapabilitySet::all_safe(),
        );
        let v1 = runtime
            .register_script(emit_int_program("alpha", "evt", 10), tight_policy)
            .expect("register v1");
        assert_eq!(v1.version, 1);

        let mut probe_host = InMemoryScriptHostBridge::new();
        let v2_outcome = runtime
            .hot_swap_script_at_safepoint(
                ScriptHotSwapCandidate::new("alpha", emit_int_program("alpha", "evt", 20))
                    .with_expected_version(1),
                &mut probe_host,
            )
            .expect("hot swap to v2");
        assert_eq!(v2_outcome.version_before, 1);
        assert_eq!(v2_outcome.version_after, 2);
        assert_eq!(runtime.script_version("alpha"), Some(2));
        assert_eq!(runtime.rollback_history_len("alpha"), 1);

        let stable_hash_before_failure = runtime.compute_state_hash();

        let over_budget_program = ScriptProgram::new(
            "alpha",
            vec![
                ScriptInstruction::SetLocal {
                    name: String::from("a"),
                    value: ScriptValue::Int(1),
                },
                ScriptInstruction::AddInt {
                    dst: String::from("a"),
                    lhs: String::from("a"),
                    delta: 1,
                },
                ScriptInstruction::AddInt {
                    dst: String::from("a"),
                    lhs: String::from("a"),
                    delta: 1,
                },
                ScriptInstruction::AddInt {
                    dst: String::from("a"),
                    lhs: String::from("a"),
                    delta: 1,
                },
                ScriptInstruction::ReturnLocal {
                    name: String::from("a"),
                },
            ],
        );
        let budget_err = runtime.hot_swap_script_at_safepoint(
            ScriptHotSwapCandidate::new("alpha", over_budget_program).with_expected_version(2),
            &mut probe_host,
        );
        assert!(matches!(
            budget_err,
            Err(ScriptEventRuntimeError::HotSwapRolledBack {
                ref script_id,
                stable_version: 2,
                cause: ScriptSandboxError::BudgetExceeded {
                    kind: ScriptBudgetKind::Instructions,
                    ..
                },
            }) if script_id == "alpha"
        ));
        assert_eq!(runtime.script_version("alpha"), Some(2));
        assert_eq!(runtime.compute_state_hash(), stable_hash_before_failure);

        let forbidden_policy = ScriptPolicy::new(
            ScriptBudget::strict(),
            ScriptCapabilitySet::empty().with(ScriptCapability::FilesystemAccess),
        );
        let policy_err = runtime.hot_swap_script_at_safepoint(
            ScriptHotSwapCandidate::new("alpha", emit_int_program("alpha", "evt", 30))
                .with_policy(forbidden_policy),
            &mut probe_host,
        );
        assert!(matches!(
            policy_err,
            Err(ScriptEventRuntimeError::HotSwapRolledBack {
                stable_version: 2,
                cause: ScriptSandboxError::ForbiddenCapabilityInPolicy {
                    capability: ScriptCapability::FilesystemAccess,
                },
                ..
            })
        ));
        assert_eq!(runtime.script_version("alpha"), Some(2));
        assert_eq!(runtime.compute_state_hash(), stable_hash_before_failure);

        let rollback = runtime
            .rollback_script_at_safepoint("alpha")
            .expect("explicit rollback to v1");
        assert_eq!(rollback.version_before, 2);
        assert_eq!(rollback.version_after, 3);
        assert_eq!(rollback.restored_from_version, Some(1));
        assert_eq!(rollback.new_program_hash, v1.program_hash);
        assert_eq!(runtime.script_version("alpha"), Some(3));
    }
}

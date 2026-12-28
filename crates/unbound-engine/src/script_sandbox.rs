use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{
    Blake3Hasher, DeterministicHash, PieParticipant, canonical_f64_bits, hash_to_hex,
};

pub const SCRIPT_SANDBOX_SCHEMA_VERSION: u32 = 1;
pub const SCRIPT_SANDBOX_PARTICIPANT_NAME: &str = "script_sandbox";
pub const SCRIPT_SANDBOX_STATE_DIGEST_DOMAIN: &[u8] = b"unbound-engine:script-sandbox-state:v1\0";
pub const SCRIPT_SANDBOX_OUTPUT_DIGEST_DOMAIN: &[u8] = b"unbound-engine:script-sandbox-output:v1\0";
pub const SCRIPT_SANDBOX_PROGRAM_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:script-sandbox-program:v1\0";

pub const DEFAULT_SCRIPT_MAX_INSTRUCTIONS: u64 = 10_000;
pub const DEFAULT_SCRIPT_MAX_CALL_DEPTH: u32 = 16;
pub const DEFAULT_SCRIPT_MAX_MEMORY_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_SCRIPT_MAX_EVENTS_PER_TICK: u32 = 64;
pub const DEFAULT_SCRIPT_MAX_AUDIT_ENTRIES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScriptBudgetKind {
    Instructions,
    CallDepth,
    MemoryBytes,
    EventsPerTick,
}

impl ScriptBudgetKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Instructions => "instructions",
            Self::CallDepth => "call_depth",
            Self::MemoryBytes => "memory_bytes",
            Self::EventsPerTick => "events_per_tick",
        }
    }
}

impl fmt::Display for ScriptBudgetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl DeterministicHash for ScriptBudgetKind {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        let tag: u8 = match self {
            Self::Instructions => 1,
            Self::CallDepth => 2,
            Self::MemoryBytes => 3,
            Self::EventsPerTick => 4,
        };
        hasher.write_bytes(&[tag]);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScriptBudget {
    pub max_instructions: u64,
    pub max_call_depth: u32,
    pub max_memory_bytes: u64,
    pub max_events_per_tick: u32,
}

impl ScriptBudget {
    #[must_use]
    pub const fn new(
        max_instructions: u64,
        max_call_depth: u32,
        max_memory_bytes: u64,
        max_events_per_tick: u32,
    ) -> Self {
        Self {
            max_instructions,
            max_call_depth,
            max_memory_bytes,
            max_events_per_tick,
        }
    }

    #[must_use]
    pub const fn strict() -> Self {
        Self {
            max_instructions: 2_000,
            max_call_depth: 8,
            max_memory_bytes: 256 * 1024,
            max_events_per_tick: 16,
        }
    }

    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_instructions: DEFAULT_SCRIPT_MAX_INSTRUCTIONS,
            max_call_depth: DEFAULT_SCRIPT_MAX_CALL_DEPTH,
            max_memory_bytes: DEFAULT_SCRIPT_MAX_MEMORY_BYTES,
            max_events_per_tick: DEFAULT_SCRIPT_MAX_EVENTS_PER_TICK,
        }
    }

    pub fn validate(&self) -> Result<(), ScriptSandboxError> {
        if self.max_instructions == 0 {
            return Err(ScriptSandboxError::InvalidBudget {
                kind: ScriptBudgetKind::Instructions,
                reason: "max_instructions must be greater than zero",
            });
        }
        if self.max_call_depth == 0 {
            return Err(ScriptSandboxError::InvalidBudget {
                kind: ScriptBudgetKind::CallDepth,
                reason: "max_call_depth must be greater than zero",
            });
        }
        if self.max_memory_bytes == 0 {
            return Err(ScriptSandboxError::InvalidBudget {
                kind: ScriptBudgetKind::MemoryBytes,
                reason: "max_memory_bytes must be greater than zero",
            });
        }
        Ok(())
    }
}

impl Default for ScriptBudget {
    fn default() -> Self {
        Self::standard()
    }
}

impl DeterministicHash for ScriptBudget {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.max_instructions);
        hasher.write_u32(self.max_call_depth);
        hasher.write_u64(self.max_memory_bytes);
        hasher.write_u32(self.max_events_per_tick);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ScriptBudgetUsage {
    pub instructions_executed: u64,
    pub current_call_depth: u32,
    pub peak_call_depth: u32,
    pub allocated_memory_bytes: u64,
    pub peak_memory_bytes: u64,
    pub events_emitted_in_tick: u32,
}

impl DeterministicHash for ScriptBudgetUsage {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.instructions_executed);
        hasher.write_u32(self.current_call_depth);
        hasher.write_u32(self.peak_call_depth);
        hasher.write_u64(self.allocated_memory_bytes);
        hasher.write_u64(self.peak_memory_bytes);
        hasher.write_u32(self.events_emitted_in_tick);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptBudgetMeter {
    budget: ScriptBudget,
    usage: ScriptBudgetUsage,
}

impl ScriptBudgetMeter {
    pub fn new(budget: ScriptBudget) -> Result<Self, ScriptSandboxError> {
        budget.validate()?;
        Ok(Self {
            budget,
            usage: ScriptBudgetUsage::default(),
        })
    }

    #[must_use]
    pub const fn budget(&self) -> ScriptBudget {
        self.budget
    }

    #[must_use]
    pub const fn usage(&self) -> ScriptBudgetUsage {
        self.usage
    }

    pub fn charge_instructions(&mut self, steps: u64) -> Result<u64, ScriptSandboxError> {
        let next = self.usage.instructions_executed.checked_add(steps).ok_or(
            ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::Instructions,
                limit: self.budget.max_instructions,
                attempted: u64::MAX,
            },
        )?;
        if next > self.budget.max_instructions {
            return Err(ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::Instructions,
                limit: self.budget.max_instructions,
                attempted: next,
            });
        }
        self.usage.instructions_executed = next;
        Ok(next)
    }

    pub fn enter_call_frame(&mut self) -> Result<u32, ScriptSandboxError> {
        let next = self.usage.current_call_depth.checked_add(1).ok_or(
            ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::CallDepth,
                limit: u64::from(self.budget.max_call_depth),
                attempted: u64::from(u32::MAX),
            },
        )?;
        if next > self.budget.max_call_depth {
            return Err(ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::CallDepth,
                limit: u64::from(self.budget.max_call_depth),
                attempted: u64::from(next),
            });
        }
        self.usage.current_call_depth = next;
        if next > self.usage.peak_call_depth {
            self.usage.peak_call_depth = next;
        }
        Ok(next)
    }

    pub fn exit_call_frame(&mut self) -> Result<u32, ScriptSandboxError> {
        if self.usage.current_call_depth == 0 {
            return Err(ScriptSandboxError::CallStackUnderflow);
        }
        self.usage.current_call_depth -= 1;
        Ok(self.usage.current_call_depth)
    }

    pub fn allocate_memory(&mut self, bytes: u64) -> Result<u64, ScriptSandboxError> {
        let next = self.usage.allocated_memory_bytes.checked_add(bytes).ok_or(
            ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::MemoryBytes,
                limit: self.budget.max_memory_bytes,
                attempted: u64::MAX,
            },
        )?;
        if next > self.budget.max_memory_bytes {
            return Err(ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::MemoryBytes,
                limit: self.budget.max_memory_bytes,
                attempted: next,
            });
        }
        self.usage.allocated_memory_bytes = next;
        if next > self.usage.peak_memory_bytes {
            self.usage.peak_memory_bytes = next;
        }
        Ok(next)
    }

    pub fn release_memory(&mut self, bytes: u64) -> u64 {
        self.usage.allocated_memory_bytes = self.usage.allocated_memory_bytes.saturating_sub(bytes);
        self.usage.allocated_memory_bytes
    }

    pub fn charge_event(&mut self) -> Result<u32, ScriptSandboxError> {
        let next = self.usage.events_emitted_in_tick.checked_add(1).ok_or(
            ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::EventsPerTick,
                limit: u64::from(self.budget.max_events_per_tick),
                attempted: u64::from(u32::MAX),
            },
        )?;
        if next > self.budget.max_events_per_tick {
            return Err(ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::EventsPerTick,
                limit: u64::from(self.budget.max_events_per_tick),
                attempted: u64::from(next),
            });
        }
        self.usage.events_emitted_in_tick = next;
        Ok(next)
    }

    pub fn reset_for_tick(&mut self) {
        self.usage.instructions_executed = 0;
        self.usage.current_call_depth = 0;
        self.usage.peak_call_depth = 0;
        self.usage.events_emitted_in_tick = 0;
    }

    pub fn reset_all(&mut self) {
        self.usage = ScriptBudgetUsage::default();
    }
}

impl DeterministicHash for ScriptBudgetMeter {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.budget.deterministic_hash(hasher);
        self.usage.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScriptCapability {
    ReadWorldQuery,
    EmitDeterministicEvent,
    ReadLocalizationKey,
    ReadRestrictedComponent,
    FilesystemAccess,
    NetworkAccess,
    SystemClockAccess,
    NonDeterministicRandom,
}

impl ScriptCapability {
    pub const ALL: [Self; 8] = [
        Self::ReadWorldQuery,
        Self::EmitDeterministicEvent,
        Self::ReadLocalizationKey,
        Self::ReadRestrictedComponent,
        Self::FilesystemAccess,
        Self::NetworkAccess,
        Self::SystemClockAccess,
        Self::NonDeterministicRandom,
    ];

    pub const SANDBOX_GRANTABLE: [Self; 4] = [
        Self::ReadWorldQuery,
        Self::EmitDeterministicEvent,
        Self::ReadLocalizationKey,
        Self::ReadRestrictedComponent,
    ];

    pub const PERMANENTLY_FORBIDDEN: [Self; 4] = [
        Self::FilesystemAccess,
        Self::NetworkAccess,
        Self::SystemClockAccess,
        Self::NonDeterministicRandom,
    ];

    #[must_use]
    pub const fn bit(self) -> u32 {
        match self {
            Self::ReadWorldQuery => 1 << 0,
            Self::EmitDeterministicEvent => 1 << 1,
            Self::ReadLocalizationKey => 1 << 2,
            Self::ReadRestrictedComponent => 1 << 3,
            Self::FilesystemAccess => 1 << 4,
            Self::NetworkAccess => 1 << 5,
            Self::SystemClockAccess => 1 << 6,
            Self::NonDeterministicRandom => 1 << 7,
        }
    }

    #[must_use]
    pub const fn is_permanently_forbidden(self) -> bool {
        matches!(
            self,
            Self::FilesystemAccess
                | Self::NetworkAccess
                | Self::SystemClockAccess
                | Self::NonDeterministicRandom
        )
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadWorldQuery => "read_world_query",
            Self::EmitDeterministicEvent => "emit_deterministic_event",
            Self::ReadLocalizationKey => "read_localization_key",
            Self::ReadRestrictedComponent => "read_restricted_component",
            Self::FilesystemAccess => "filesystem_access",
            Self::NetworkAccess => "network_access",
            Self::SystemClockAccess => "system_clock_access",
            Self::NonDeterministicRandom => "non_deterministic_random",
        }
    }
}

impl fmt::Display for ScriptCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl DeterministicHash for ScriptCapability {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.bit());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ScriptCapabilitySet {
    bits: u32,
}

impl ScriptCapabilitySet {
    #[must_use]
    pub const fn empty() -> Self {
        Self { bits: 0 }
    }

    #[must_use]
    pub const fn all_safe() -> Self {
        Self {
            bits: ScriptCapability::ReadWorldQuery.bit()
                | ScriptCapability::EmitDeterministicEvent.bit()
                | ScriptCapability::ReadLocalizationKey.bit()
                | ScriptCapability::ReadRestrictedComponent.bit(),
        }
    }

    #[must_use]
    pub fn from_capabilities(capabilities: impl IntoIterator<Item = ScriptCapability>) -> Self {
        let mut set = Self::empty();
        for cap in capabilities {
            set.insert(cap);
        }
        set
    }

    pub fn insert(&mut self, capability: ScriptCapability) {
        self.bits |= capability.bit();
    }

    pub fn remove(&mut self, capability: ScriptCapability) {
        self.bits &= !capability.bit();
    }

    #[must_use]
    pub const fn with(mut self, capability: ScriptCapability) -> Self {
        self.bits |= capability.bit();
        self
    }

    #[must_use]
    pub const fn contains(self, capability: ScriptCapability) -> bool {
        (self.bits & capability.bit()) != 0
    }

    #[must_use]
    pub const fn bits(self) -> u32 {
        self.bits
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.bits == 0
    }

    #[must_use]
    pub fn to_ordered_set(self) -> BTreeSet<ScriptCapability> {
        let mut out = BTreeSet::new();
        for cap in ScriptCapability::ALL {
            if self.contains(cap) {
                out.insert(cap);
            }
        }
        out
    }

    #[must_use]
    pub fn first_forbidden(self) -> Option<ScriptCapability> {
        ScriptCapability::PERMANENTLY_FORBIDDEN
            .into_iter()
            .find(|&cap| self.contains(cap))
    }
}

impl DeterministicHash for ScriptCapabilitySet {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.bits);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptPolicy {
    pub budget: ScriptBudget,
    pub granted_capabilities: ScriptCapabilitySet,
    pub allowed_component_types: BTreeSet<String>,
    pub allowed_event_channels: BTreeSet<String>,
    pub max_audit_entries: usize,
}

impl ScriptPolicy {
    #[must_use]
    pub fn new(budget: ScriptBudget, granted_capabilities: ScriptCapabilitySet) -> Self {
        Self {
            budget,
            granted_capabilities,
            allowed_component_types: BTreeSet::new(),
            allowed_event_channels: BTreeSet::new(),
            max_audit_entries: DEFAULT_SCRIPT_MAX_AUDIT_ENTRIES,
        }
    }

    #[must_use]
    pub fn restrictive() -> Self {
        Self::new(ScriptBudget::strict(), ScriptCapabilitySet::empty())
    }

    #[must_use]
    pub fn with_allowed_component(mut self, component_name: impl Into<String>) -> Self {
        self.allowed_component_types.insert(component_name.into());
        self
    }

    #[must_use]
    pub fn with_allowed_event_channel(mut self, channel: impl Into<String>) -> Self {
        self.allowed_event_channels.insert(channel.into());
        self
    }

    #[must_use]
    pub const fn with_max_audit_entries(mut self, max_audit_entries: usize) -> Self {
        self.max_audit_entries = max_audit_entries;
        self
    }

    pub fn validate(&self) -> Result<(), ScriptSandboxError> {
        self.budget.validate()?;
        if let Some(forbidden) = self.granted_capabilities.first_forbidden() {
            return Err(ScriptSandboxError::ForbiddenCapabilityInPolicy {
                capability: forbidden,
            });
        }
        if self.max_audit_entries == 0 {
            return Err(ScriptSandboxError::InvalidPolicy {
                reason: "max_audit_entries must be greater than zero",
            });
        }
        Ok(())
    }

    pub fn check_capability(
        &self,
        capability: ScriptCapability,
        target: &str,
    ) -> Result<(), ScriptSandboxError> {
        if capability.is_permanently_forbidden() {
            return Err(ScriptSandboxError::ForbiddenCapability {
                capability,
                target: target.to_string(),
            });
        }
        if !self.granted_capabilities.contains(capability) {
            return Err(ScriptSandboxError::CapabilityDenied {
                capability,
                target: target.to_string(),
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn is_component_allowed(&self, component_name: &str) -> bool {
        self.allowed_component_types.is_empty()
            || self.allowed_component_types.contains(component_name)
    }

    #[must_use]
    pub fn is_event_channel_allowed(&self, channel: &str) -> bool {
        self.allowed_event_channels.is_empty() || self.allowed_event_channels.contains(channel)
    }
}

impl Default for ScriptPolicy {
    fn default() -> Self {
        Self::new(ScriptBudget::standard(), ScriptCapabilitySet::all_safe())
    }
}

impl DeterministicHash for ScriptPolicy {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.budget.deterministic_hash(hasher);
        self.granted_capabilities.deterministic_hash(hasher);
        hasher.write_u64(self.allowed_component_types.len() as u64);
        for item in &self.allowed_component_types {
            hasher.write_str(item);
        }
        hasher.write_u64(self.allowed_event_channels.len() as u64);
        for item in &self.allowed_event_channels {
            hasher.write_str(item);
        }
        hasher.write_u64(self.max_audit_entries as u64);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScriptAuditDecision {
    Allowed,
    DeniedCapability,
    DeniedForbiddenCapability,
    DeniedAllowlist,
    DeniedBudgetExceeded,
}

impl ScriptAuditDecision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::DeniedCapability => "denied_capability",
            Self::DeniedForbiddenCapability => "denied_forbidden_capability",
            Self::DeniedAllowlist => "denied_allowlist",
            Self::DeniedBudgetExceeded => "denied_budget_exceeded",
        }
    }
}

impl DeterministicHash for ScriptAuditDecision {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        let tag: u8 = match self {
            Self::Allowed => 1,
            Self::DeniedCapability => 2,
            Self::DeniedForbiddenCapability => 3,
            Self::DeniedAllowlist => 4,
            Self::DeniedBudgetExceeded => 5,
        };
        hasher.write_bytes(&[tag]);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptAuditEntry {
    pub sequence: u64,
    pub tick: u64,
    pub script_id: String,
    pub capability: ScriptCapability,
    pub target: String,
    pub decision: ScriptAuditDecision,
}

impl DeterministicHash for ScriptAuditEntry {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.sequence);
        hasher.write_u64(self.tick);
        hasher.write_str(&self.script_id);
        self.capability.deterministic_hash(hasher);
        hasher.write_str(&self.target);
        self.decision.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ScriptFloat {
    bits: u64,
}

impl ScriptFloat {
    pub fn new(value: f64) -> Result<Self, ScriptSandboxError> {
        if !value.is_finite() {
            return Err(ScriptSandboxError::NonFiniteFloat);
        }
        Ok(Self {
            bits: canonical_f64_bits(value),
        })
    }

    #[must_use]
    pub const fn zero() -> Self {
        Self { bits: 0 }
    }

    #[must_use]
    pub const fn to_bits(self) -> u64 {
        self.bits
    }

    #[must_use]
    pub fn get(self) -> f64 {
        f64::from_bits(self.bits)
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, ScriptSandboxError> {
        Self::new(self.get() + rhs.get())
    }
}

impl PartialEq for ScriptFloat {
    fn eq(&self, other: &Self) -> bool {
        self.bits == other.bits
    }
}

impl Eq for ScriptFloat {}

impl PartialOrd for ScriptFloat {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScriptFloat {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.get().total_cmp(&other.get())
    }
}

impl std::hash::Hash for ScriptFloat {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.bits.hash(state);
    }
}

impl DeterministicHash for ScriptFloat {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.bits);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ScriptValue {
    #[default]
    Unit,
    Bool(bool),
    Int(i64),
    Float(ScriptFloat),
    Text(String),
    List(Vec<ScriptValue>),
    Map(BTreeMap<String, ScriptValue>),
}

impl ScriptValue {
    pub fn float(value: f64) -> Result<Self, ScriptSandboxError> {
        Ok(Self::Float(ScriptFloat::new(value)?))
    }

    #[must_use]
    pub fn estimated_memory_bytes(&self) -> u64 {
        match self {
            Self::Unit => 8,
            Self::Bool(_) => 8,
            Self::Int(_) | Self::Float(_) => 16,
            Self::Text(text) => 24_u64.saturating_add(text.len() as u64),
            Self::List(items) => items.iter().fold(24_u64, |acc, item| {
                acc.saturating_add(item.estimated_memory_bytes())
            }),
            Self::Map(entries) => entries.iter().fold(32_u64, |acc, (k, v)| {
                acc.saturating_add(24_u64)
                    .saturating_add(k.len() as u64)
                    .saturating_add(v.estimated_memory_bytes())
            }),
        }
    }
}

impl DeterministicHash for ScriptValue {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Unit => hasher.write_bytes(&[0]),
            Self::Bool(v) => {
                hasher.write_bytes(&[1]);
                hasher.write_bool(*v);
            }
            Self::Int(v) => {
                hasher.write_bytes(&[2]);
                hasher.write_i64(*v);
            }
            Self::Float(v) => {
                hasher.write_bytes(&[3]);
                v.deterministic_hash(hasher);
            }
            Self::Text(v) => {
                hasher.write_bytes(&[4]);
                hasher.write_str(v);
            }
            Self::List(items) => {
                hasher.write_bytes(&[5]);
                hasher.write_u64(items.len() as u64);
                for item in items {
                    item.deterministic_hash(hasher);
                }
            }
            Self::Map(entries) => {
                hasher.write_bytes(&[6]);
                hasher.write_u64(entries.len() as u64);
                for (key, value) in entries {
                    hasher.write_str(key);
                    value.deterministic_hash(hasher);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEmittedEvent {
    pub tick: u64,
    pub script_id: String,
    pub channel: String,
    pub payload: ScriptValue,
}

impl DeterministicHash for ScriptEmittedEvent {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick);
        hasher.write_str(&self.script_id);
        hasher.write_str(&self.channel);
        self.payload.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptSandboxError {
    InvalidBudget {
        kind: ScriptBudgetKind,
        reason: &'static str,
    },
    InvalidPolicy {
        reason: &'static str,
    },
    InvalidProgram {
        reason: &'static str,
    },
    ForbiddenCapabilityInPolicy {
        capability: ScriptCapability,
    },
    BudgetExceeded {
        kind: ScriptBudgetKind,
        limit: u64,
        attempted: u64,
    },
    CapabilityDenied {
        capability: ScriptCapability,
        target: String,
    },
    ForbiddenCapability {
        capability: ScriptCapability,
        target: String,
    },
    AllowlistDenied {
        capability: ScriptCapability,
        target: String,
    },
    CallStackUnderflow,
    NonFiniteFloat,
    IntegerOverflow,
    MissingLocal {
        name: String,
    },
    TypeMismatch {
        expected: &'static str,
        local: String,
    },
    HostResourceNotFound {
        resource: String,
    },
    PieSessionAlreadyActive,
    PieSessionNotActive,
}

impl fmt::Display for ScriptSandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBudget { kind, reason } => {
                write!(f, "invalid script budget for {kind}: {reason}")
            }
            Self::InvalidPolicy { reason } => write!(f, "invalid script policy: {reason}"),
            Self::InvalidProgram { reason } => write!(f, "invalid script program: {reason}"),
            Self::ForbiddenCapabilityInPolicy { capability } => {
                write!(
                    f,
                    "script policy cannot grant permanently forbidden capability `{capability}`"
                )
            }
            Self::BudgetExceeded {
                kind,
                limit,
                attempted,
            } => write!(
                f,
                "script budget `{kind}` exceeded: attempted {attempted}, limit {limit}"
            ),
            Self::CapabilityDenied { capability, target } => write!(
                f,
                "script capability `{capability}` denied for target `{target}`"
            ),
            Self::ForbiddenCapability { capability, target } => write!(
                f,
                "permanently forbidden capability `{capability}` blocked for target `{target}`"
            ),
            Self::AllowlistDenied { capability, target } => write!(
                f,
                "script target `{target}` is not in allowlist for `{capability}`"
            ),
            Self::CallStackUnderflow => f.write_str("script call stack underflow"),
            Self::NonFiniteFloat => f.write_str("non-finite floating point value is forbidden"),
            Self::IntegerOverflow => f.write_str("deterministic integer overflow in script"),
            Self::MissingLocal { name } => write!(f, "script local `{name}` does not exist"),
            Self::TypeMismatch { expected, local } => {
                write!(f, "script local `{local}` expected type `{expected}`")
            }
            Self::HostResourceNotFound { resource } => {
                write!(f, "host resource `{resource}` not found")
            }
            Self::PieSessionAlreadyActive => f.write_str("script PIE session is already active"),
            Self::PieSessionNotActive => f.write_str("script PIE session is not active"),
        }
    }
}

impl Error for ScriptSandboxError {}

pub trait ScriptHostBridge {
    fn query_world(&self, query_key: &str) -> Result<ScriptValue, ScriptSandboxError>;

    fn emit_event(
        &mut self,
        channel: &str,
        payload: &ScriptValue,
    ) -> Result<(), ScriptSandboxError>;

    fn read_localization_key(&self, locale_key: &str) -> Result<String, ScriptSandboxError>;

    fn read_restricted_component(
        &self,
        entity_id: u64,
        component_name: &str,
    ) -> Result<ScriptValue, ScriptSandboxError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InMemoryScriptHostBridge {
    world_queries: BTreeMap<String, ScriptValue>,
    localization_keys: BTreeMap<String, String>,
    restricted_components: BTreeMap<(u64, String), ScriptValue>,
    emitted_events: Vec<(String, ScriptValue)>,
}

impl InMemoryScriptHostBridge {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_world_query(
        &mut self,
        query_key: impl Into<String>,
        value: ScriptValue,
    ) -> &mut Self {
        self.world_queries.insert(query_key.into(), value);
        self
    }

    pub fn insert_localization_key(
        &mut self,
        locale_key: impl Into<String>,
        text: impl Into<String>,
    ) -> &mut Self {
        self.localization_keys
            .insert(locale_key.into(), text.into());
        self
    }

    pub fn insert_restricted_component(
        &mut self,
        entity_id: u64,
        component_name: impl Into<String>,
        value: ScriptValue,
    ) -> &mut Self {
        self.restricted_components
            .insert((entity_id, component_name.into()), value);
        self
    }

    #[must_use]
    pub fn emitted_events(&self) -> &[(String, ScriptValue)] {
        &self.emitted_events
    }

    pub fn clear_emitted_events(&mut self) {
        self.emitted_events.clear();
    }
}

impl ScriptHostBridge for InMemoryScriptHostBridge {
    fn query_world(&self, query_key: &str) -> Result<ScriptValue, ScriptSandboxError> {
        self.world_queries.get(query_key).cloned().ok_or_else(|| {
            ScriptSandboxError::HostResourceNotFound {
                resource: format!("world_query:{query_key}"),
            }
        })
    }

    fn emit_event(
        &mut self,
        channel: &str,
        payload: &ScriptValue,
    ) -> Result<(), ScriptSandboxError> {
        self.emitted_events
            .push((channel.to_string(), payload.clone()));
        Ok(())
    }

    fn read_localization_key(&self, locale_key: &str) -> Result<String, ScriptSandboxError> {
        self.localization_keys
            .get(locale_key)
            .cloned()
            .ok_or_else(|| ScriptSandboxError::HostResourceNotFound {
                resource: format!("locale:{locale_key}"),
            })
    }

    fn read_restricted_component(
        &self,
        entity_id: u64,
        component_name: &str,
    ) -> Result<ScriptValue, ScriptSandboxError> {
        self.restricted_components
            .get(&(entity_id, component_name.to_string()))
            .cloned()
            .ok_or_else(|| ScriptSandboxError::HostResourceNotFound {
                resource: format!("component:{entity_id}:{component_name}"),
            })
    }
}

impl DeterministicHash for InMemoryScriptHostBridge {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.world_queries.len() as u64);
        for (k, v) in &self.world_queries {
            hasher.write_str(k);
            v.deterministic_hash(hasher);
        }
        hasher.write_u64(self.localization_keys.len() as u64);
        for (k, v) in &self.localization_keys {
            hasher.write_str(k);
            hasher.write_str(v);
        }
        hasher.write_u64(self.restricted_components.len() as u64);
        for ((entity_id, name), v) in &self.restricted_components {
            hasher.write_u64(*entity_id);
            hasher.write_str(name);
            v.deterministic_hash(hasher);
        }
        hasher.write_u64(self.emitted_events.len() as u64);
        for (channel, payload) in &self.emitted_events {
            hasher.write_str(channel);
            payload.deterministic_hash(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptInstruction {
    SetLocal {
        name: String,
        value: ScriptValue,
    },
    AddInt {
        dst: String,
        lhs: String,
        delta: i64,
    },
    AddFloat {
        dst: String,
        lhs: String,
        delta: ScriptFloat,
    },
    QueryWorld {
        dst: String,
        query_key: String,
    },
    ReadLocalization {
        dst: String,
        locale_key: String,
    },
    ReadRestrictedComponent {
        dst: String,
        entity_id: u64,
        component_name: String,
    },
    EmitEvent {
        channel: String,
        value_local: String,
    },
    AllocateBytes {
        bytes: u64,
    },
    ReleaseBytes {
        bytes: u64,
    },
    CallSubroutine {
        instructions: Vec<ScriptInstruction>,
    },
    RequestCapabilityProbe {
        capability: ScriptCapability,
        target: String,
    },
    ReturnLocal {
        name: String,
    },
}

impl DeterministicHash for ScriptInstruction {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::SetLocal { name, value } => {
                hasher.write_bytes(&[1]);
                hasher.write_str(name);
                value.deterministic_hash(hasher);
            }
            Self::AddInt { dst, lhs, delta } => {
                hasher.write_bytes(&[2]);
                hasher.write_str(dst);
                hasher.write_str(lhs);
                hasher.write_i64(*delta);
            }
            Self::AddFloat { dst, lhs, delta } => {
                hasher.write_bytes(&[3]);
                hasher.write_str(dst);
                hasher.write_str(lhs);
                delta.deterministic_hash(hasher);
            }
            Self::QueryWorld { dst, query_key } => {
                hasher.write_bytes(&[4]);
                hasher.write_str(dst);
                hasher.write_str(query_key);
            }
            Self::ReadLocalization { dst, locale_key } => {
                hasher.write_bytes(&[5]);
                hasher.write_str(dst);
                hasher.write_str(locale_key);
            }
            Self::ReadRestrictedComponent {
                dst,
                entity_id,
                component_name,
            } => {
                hasher.write_bytes(&[6]);
                hasher.write_str(dst);
                hasher.write_u64(*entity_id);
                hasher.write_str(component_name);
            }
            Self::EmitEvent {
                channel,
                value_local,
            } => {
                hasher.write_bytes(&[7]);
                hasher.write_str(channel);
                hasher.write_str(value_local);
            }
            Self::AllocateBytes { bytes } => {
                hasher.write_bytes(&[8]);
                hasher.write_u64(*bytes);
            }
            Self::ReleaseBytes { bytes } => {
                hasher.write_bytes(&[9]);
                hasher.write_u64(*bytes);
            }
            Self::CallSubroutine { instructions } => {
                hasher.write_bytes(&[10]);
                hasher.write_u64(instructions.len() as u64);
                for inst in instructions {
                    inst.deterministic_hash(hasher);
                }
            }
            Self::RequestCapabilityProbe { capability, target } => {
                hasher.write_bytes(&[11]);
                capability.deterministic_hash(hasher);
                hasher.write_str(target);
            }
            Self::ReturnLocal { name } => {
                hasher.write_bytes(&[12]);
                hasher.write_str(name);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptProgram {
    pub script_id: String,
    pub instructions: Vec<ScriptInstruction>,
}

impl ScriptProgram {
    #[must_use]
    pub fn new(script_id: impl Into<String>, instructions: Vec<ScriptInstruction>) -> Self {
        Self {
            script_id: script_id.into(),
            instructions,
        }
    }

    pub fn validate(&self) -> Result<(), ScriptSandboxError> {
        if self.script_id.trim().is_empty() {
            return Err(ScriptSandboxError::InvalidProgram {
                reason: "script_id must not be empty",
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn program_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SCRIPT_SANDBOX_PROGRAM_DIGEST_DOMAIN);
        self.deterministic_hash(&mut hasher);
        hasher.finalize()
    }
}

impl DeterministicHash for ScriptProgram {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(SCRIPT_SANDBOX_SCHEMA_VERSION);
        hasher.write_str(&self.script_id);
        hasher.write_u64(self.instructions.len() as u64);
        for inst in &self.instructions {
            inst.deterministic_hash(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptInvocationResult {
    pub script_id: String,
    pub tick: u64,
    pub return_value: ScriptValue,
    pub usage: ScriptBudgetUsage,
    pub emitted_events: Vec<ScriptEmittedEvent>,
    pub audit_entries_recorded: usize,
    pub output_hash: [u8; 32],
    pub state_hash: [u8; 32],
}

impl ScriptInvocationResult {
    #[must_use]
    pub fn output_hash_hex(&self) -> String {
        hash_to_hex(&self.output_hash)
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash)
    }
}

impl DeterministicHash for ScriptInvocationResult {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(SCRIPT_SANDBOX_SCHEMA_VERSION);
        hasher.write_str(&self.script_id);
        hasher.write_u64(self.tick);
        self.return_value.deterministic_hash(hasher);
        self.usage.deterministic_hash(hasher);
        hasher.write_u64(self.emitted_events.len() as u64);
        for event in &self.emitted_events {
            event.deterministic_hash(hasher);
        }
        hasher.write_u64(self.audit_entries_recorded as u64);
        hasher.write_bytes(&self.output_hash);
        hasher.write_bytes(&self.state_hash);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptPieRollbackReport {
    pub pre_pie_hash: [u8; 32],
    pub post_pie_hash: [u8; 32],
    pub zero_leak: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScriptSandboxPieSnapshot {
    policy: ScriptPolicy,
    meter: ScriptBudgetMeter,
    tick: u64,
    locals: BTreeMap<String, ScriptValue>,
    emitted_events: Vec<ScriptEmittedEvent>,
    audit_log: Vec<ScriptAuditEntry>,
    next_audit_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptExecutionContext {
    policy: ScriptPolicy,
    meter: ScriptBudgetMeter,
    tick: u64,
    locals: BTreeMap<String, ScriptValue>,
    emitted_events: Vec<ScriptEmittedEvent>,
    audit_log: Vec<ScriptAuditEntry>,
    next_audit_sequence: u64,
    pie_snapshot: Option<ScriptSandboxPieSnapshot>,
    in_pie_session: bool,
}

impl ScriptExecutionContext {
    pub fn new(policy: ScriptPolicy) -> Result<Self, ScriptSandboxError> {
        policy.validate()?;
        let meter = ScriptBudgetMeter::new(policy.budget)?;
        Ok(Self {
            policy,
            meter,
            tick: 0,
            locals: BTreeMap::new(),
            emitted_events: Vec::new(),
            audit_log: Vec::new(),
            next_audit_sequence: 1,
            pie_snapshot: None,
            in_pie_session: false,
        })
    }

    #[must_use]
    pub const fn policy(&self) -> &ScriptPolicy {
        &self.policy
    }

    #[must_use]
    pub const fn meter(&self) -> &ScriptBudgetMeter {
        &self.meter
    }

    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.tick
    }

    #[must_use]
    pub const fn locals(&self) -> &BTreeMap<String, ScriptValue> {
        &self.locals
    }

    #[must_use]
    pub fn emitted_events(&self) -> &[ScriptEmittedEvent] {
        &self.emitted_events
    }

    #[must_use]
    pub fn audit_log(&self) -> &[ScriptAuditEntry] {
        &self.audit_log
    }

    #[must_use]
    pub const fn is_pie_session_active(&self) -> bool {
        self.in_pie_session
    }

    pub fn set_tick(&mut self, tick: u64) {
        self.tick = tick;
        self.meter.reset_for_tick();
    }

    pub fn advance_tick(&mut self) -> u64 {
        self.tick = self.tick.saturating_add(1);
        self.meter.reset_for_tick();
        self.tick
    }

    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], ScriptSandboxError> {
        if self.in_pie_session {
            return Err(ScriptSandboxError::PieSessionAlreadyActive);
        }
        let baseline_hash = self.compute_state_hash();
        self.capture_pie_snapshot();
        Ok(baseline_hash)
    }

    pub fn exit_pie_session(&mut self) -> Result<ScriptPieRollbackReport, ScriptSandboxError> {
        if !self.in_pie_session {
            return Err(ScriptSandboxError::PieSessionNotActive);
        }
        let pre_pie_hash = match &self.pie_snapshot {
            Some(snapshot) => Self::hash_snapshot(snapshot),
            None => return Err(ScriptSandboxError::PieSessionNotActive),
        };
        self.reset_pie_state();
        self.restore_pie_snapshot();
        let post_pie_hash = self.compute_state_hash();
        Ok(ScriptPieRollbackReport {
            pre_pie_hash,
            post_pie_hash,
            zero_leak: pre_pie_hash == post_pie_hash,
        })
    }

    pub fn execute<H: ScriptHostBridge>(
        &mut self,
        program: &ScriptProgram,
        host: &mut H,
    ) -> Result<ScriptInvocationResult, ScriptSandboxError> {
        self.policy.validate()?;
        program.validate()?;
        self.meter.reset_for_tick();

        let audit_start = self.audit_log.len();
        let event_start = self.emitted_events.len();

        self.meter.enter_call_frame()?;
        let exec_outcome = self.execute_block(&program.script_id, &program.instructions, host);
        let _ = self.meter.exit_call_frame();

        let return_value = exec_outcome?;
        let emitted_events = self.emitted_events[event_start..].to_vec();
        let audit_entries_recorded = self.audit_log.len().saturating_sub(audit_start);
        let state_hash = self.compute_state_hash();
        let output_hash = Self::compute_output_hash(
            &program.script_id,
            self.tick,
            &return_value,
            &emitted_events,
        );

        Ok(ScriptInvocationResult {
            script_id: program.script_id.clone(),
            tick: self.tick,
            return_value,
            usage: self.meter.usage(),
            emitted_events,
            audit_entries_recorded,
            output_hash,
            state_hash,
        })
    }

    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SCRIPT_SANDBOX_STATE_DIGEST_DOMAIN);
        hasher.write_u32(SCRIPT_SANDBOX_SCHEMA_VERSION);
        self.policy.deterministic_hash(&mut hasher);
        self.meter.deterministic_hash(&mut hasher);
        hasher.write_u64(self.tick);
        hasher.write_u64(self.locals.len() as u64);
        for (name, value) in &self.locals {
            hasher.write_str(name);
            value.deterministic_hash(&mut hasher);
        }
        hasher.write_u64(self.emitted_events.len() as u64);
        for event in &self.emitted_events {
            event.deterministic_hash(&mut hasher);
        }
        hasher.write_u64(self.audit_log.len() as u64);
        for entry in &self.audit_log {
            entry.deterministic_hash(&mut hasher);
        }
        hasher.write_u64(self.next_audit_sequence);
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.compute_state_hash())
    }

    fn hash_snapshot(snapshot: &ScriptSandboxPieSnapshot) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SCRIPT_SANDBOX_STATE_DIGEST_DOMAIN);
        hasher.write_u32(SCRIPT_SANDBOX_SCHEMA_VERSION);
        snapshot.policy.deterministic_hash(&mut hasher);
        snapshot.meter.deterministic_hash(&mut hasher);
        hasher.write_u64(snapshot.tick);
        hasher.write_u64(snapshot.locals.len() as u64);
        for (name, value) in &snapshot.locals {
            hasher.write_str(name);
            value.deterministic_hash(&mut hasher);
        }
        hasher.write_u64(snapshot.emitted_events.len() as u64);
        for event in &snapshot.emitted_events {
            event.deterministic_hash(&mut hasher);
        }
        hasher.write_u64(snapshot.audit_log.len() as u64);
        for entry in &snapshot.audit_log {
            entry.deterministic_hash(&mut hasher);
        }
        hasher.write_u64(snapshot.next_audit_sequence);
        hasher.finalize()
    }

    fn compute_output_hash(
        script_id: &str,
        tick: u64,
        return_value: &ScriptValue,
        emitted_events: &[ScriptEmittedEvent],
    ) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SCRIPT_SANDBOX_OUTPUT_DIGEST_DOMAIN);
        hasher.write_u32(SCRIPT_SANDBOX_SCHEMA_VERSION);
        hasher.write_str(script_id);
        hasher.write_u64(tick);
        return_value.deterministic_hash(&mut hasher);
        hasher.write_u64(emitted_events.len() as u64);
        for event in emitted_events {
            event.deterministic_hash(&mut hasher);
        }
        hasher.finalize()
    }

    fn record_audit(
        &mut self,
        script_id: &str,
        capability: ScriptCapability,
        target: &str,
        decision: ScriptAuditDecision,
    ) {
        if self.audit_log.len() >= self.policy.max_audit_entries {
            let overflow = self
                .audit_log
                .len()
                .saturating_sub(self.policy.max_audit_entries)
                .saturating_add(1);
            let drain_count = overflow.min(self.audit_log.len());
            self.audit_log.drain(0..drain_count);
        }
        let sequence = self.next_audit_sequence;
        self.next_audit_sequence = self.next_audit_sequence.saturating_add(1);
        self.audit_log.push(ScriptAuditEntry {
            sequence,
            tick: self.tick,
            script_id: script_id.to_string(),
            capability,
            target: target.to_string(),
            decision,
        });
    }

    fn authorize_capability(
        &mut self,
        script_id: &str,
        capability: ScriptCapability,
        target: &str,
    ) -> Result<(), ScriptSandboxError> {
        match self.policy.check_capability(capability, target) {
            Ok(()) => Ok(()),
            Err(err @ ScriptSandboxError::ForbiddenCapability { .. }) => {
                self.record_audit(
                    script_id,
                    capability,
                    target,
                    ScriptAuditDecision::DeniedForbiddenCapability,
                );
                Err(err)
            }
            Err(err) => {
                self.record_audit(
                    script_id,
                    capability,
                    target,
                    ScriptAuditDecision::DeniedCapability,
                );
                Err(err)
            }
        }
    }

    fn store_local(&mut self, name: &str, value: ScriptValue) -> Result<(), ScriptSandboxError> {
        let new_bytes = value
            .estimated_memory_bytes()
            .saturating_add(name.len() as u64);
        let old_bytes = self.locals.get(name).map_or(0, |prev| {
            prev.estimated_memory_bytes()
                .saturating_add(name.len() as u64)
        });
        if new_bytes > old_bytes {
            self.meter.allocate_memory(new_bytes - old_bytes)?;
        } else if old_bytes > new_bytes {
            self.meter.release_memory(old_bytes - new_bytes);
        }
        self.locals.insert(name.to_string(), value);
        Ok(())
    }

    fn execute_block<H: ScriptHostBridge>(
        &mut self,
        script_id: &str,
        instructions: &[ScriptInstruction],
        host: &mut H,
    ) -> Result<ScriptValue, ScriptSandboxError> {
        let mut last_return = ScriptValue::Unit;
        for instruction in instructions {
            self.meter.charge_instructions(1)?;
            match instruction {
                ScriptInstruction::SetLocal { name, value } => {
                    self.store_local(name, value.clone())?;
                }
                ScriptInstruction::AddInt { dst, lhs, delta } => {
                    let current = self
                        .locals
                        .get(lhs)
                        .ok_or_else(|| ScriptSandboxError::MissingLocal { name: lhs.clone() })?;
                    let ScriptValue::Int(base) = current else {
                        return Err(ScriptSandboxError::TypeMismatch {
                            expected: "Int",
                            local: lhs.clone(),
                        });
                    };
                    let sum = base
                        .checked_add(*delta)
                        .ok_or(ScriptSandboxError::IntegerOverflow)?;
                    self.store_local(dst, ScriptValue::Int(sum))?;
                }
                ScriptInstruction::AddFloat { dst, lhs, delta } => {
                    let current = self
                        .locals
                        .get(lhs)
                        .ok_or_else(|| ScriptSandboxError::MissingLocal { name: lhs.clone() })?;
                    let ScriptValue::Float(base) = current else {
                        return Err(ScriptSandboxError::TypeMismatch {
                            expected: "Float",
                            local: lhs.clone(),
                        });
                    };
                    let sum = base.checked_add(*delta)?;
                    self.store_local(dst, ScriptValue::Float(sum))?;
                }
                ScriptInstruction::QueryWorld { dst, query_key } => {
                    self.authorize_capability(
                        script_id,
                        ScriptCapability::ReadWorldQuery,
                        query_key,
                    )?;
                    let value = host.query_world(query_key)?;
                    self.record_audit(
                        script_id,
                        ScriptCapability::ReadWorldQuery,
                        query_key,
                        ScriptAuditDecision::Allowed,
                    );
                    self.store_local(dst, value)?;
                }
                ScriptInstruction::ReadLocalization { dst, locale_key } => {
                    self.authorize_capability(
                        script_id,
                        ScriptCapability::ReadLocalizationKey,
                        locale_key,
                    )?;
                    let localized = host.read_localization_key(locale_key)?;
                    self.record_audit(
                        script_id,
                        ScriptCapability::ReadLocalizationKey,
                        locale_key,
                        ScriptAuditDecision::Allowed,
                    );
                    self.store_local(dst, ScriptValue::Text(localized))?;
                }
                ScriptInstruction::ReadRestrictedComponent {
                    dst,
                    entity_id,
                    component_name,
                } => {
                    self.authorize_capability(
                        script_id,
                        ScriptCapability::ReadRestrictedComponent,
                        component_name,
                    )?;
                    if !self.policy.is_component_allowed(component_name) {
                        self.record_audit(
                            script_id,
                            ScriptCapability::ReadRestrictedComponent,
                            component_name,
                            ScriptAuditDecision::DeniedAllowlist,
                        );
                        return Err(ScriptSandboxError::AllowlistDenied {
                            capability: ScriptCapability::ReadRestrictedComponent,
                            target: component_name.clone(),
                        });
                    }
                    let value = host.read_restricted_component(*entity_id, component_name)?;
                    self.record_audit(
                        script_id,
                        ScriptCapability::ReadRestrictedComponent,
                        component_name,
                        ScriptAuditDecision::Allowed,
                    );
                    self.store_local(dst, value)?;
                }
                ScriptInstruction::EmitEvent {
                    channel,
                    value_local,
                } => {
                    self.authorize_capability(
                        script_id,
                        ScriptCapability::EmitDeterministicEvent,
                        channel,
                    )?;
                    if !self.policy.is_event_channel_allowed(channel) {
                        self.record_audit(
                            script_id,
                            ScriptCapability::EmitDeterministicEvent,
                            channel,
                            ScriptAuditDecision::DeniedAllowlist,
                        );
                        return Err(ScriptSandboxError::AllowlistDenied {
                            capability: ScriptCapability::EmitDeterministicEvent,
                            target: channel.clone(),
                        });
                    }
                    if let Err(err) = self.meter.charge_event() {
                        self.record_audit(
                            script_id,
                            ScriptCapability::EmitDeterministicEvent,
                            channel,
                            ScriptAuditDecision::DeniedBudgetExceeded,
                        );
                        return Err(err);
                    }
                    let payload = self.locals.get(value_local).cloned().ok_or_else(|| {
                        ScriptSandboxError::MissingLocal {
                            name: value_local.clone(),
                        }
                    })?;
                    host.emit_event(channel, &payload)?;
                    self.record_audit(
                        script_id,
                        ScriptCapability::EmitDeterministicEvent,
                        channel,
                        ScriptAuditDecision::Allowed,
                    );
                    self.emitted_events.push(ScriptEmittedEvent {
                        tick: self.tick,
                        script_id: script_id.to_string(),
                        channel: channel.clone(),
                        payload,
                    });
                }
                ScriptInstruction::AllocateBytes { bytes } => {
                    self.meter.allocate_memory(*bytes)?;
                }
                ScriptInstruction::ReleaseBytes { bytes } => {
                    self.meter.release_memory(*bytes);
                }
                ScriptInstruction::CallSubroutine {
                    instructions: nested,
                } => {
                    self.meter.enter_call_frame()?;
                    let nested_res = self.execute_block(script_id, nested, host);
                    let _ = self.meter.exit_call_frame();
                    last_return = nested_res?;
                }
                ScriptInstruction::RequestCapabilityProbe { capability, target } => {
                    self.authorize_capability(script_id, *capability, target)?;
                    self.record_audit(script_id, *capability, target, ScriptAuditDecision::Allowed);
                }
                ScriptInstruction::ReturnLocal { name } => {
                    let value =
                        self.locals.get(name).cloned().ok_or_else(|| {
                            ScriptSandboxError::MissingLocal { name: name.clone() }
                        })?;
                    return Ok(value);
                }
            }
        }
        Ok(last_return)
    }
}

impl DeterministicHash for ScriptExecutionContext {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&self.compute_state_hash());
    }
}

impl PieParticipant for ScriptExecutionContext {
    fn participant_name(&self) -> &'static str {
        "script_sandbox"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ScriptSandboxPieSnapshot {
            policy: self.policy.clone(),
            meter: self.meter.clone(),
            tick: self.tick,
            locals: self.locals.clone(),
            emitted_events: self.emitted_events.clone(),
            audit_log: self.audit_log.clone(),
            next_audit_sequence: self.next_audit_sequence,
        });
        self.in_pie_session = true;
    }

    fn reset_pie_state(&mut self) {
        self.locals.clear();
        self.emitted_events.clear();
        self.audit_log.clear();
        self.meter.reset_all();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.policy = snapshot.policy;
            self.meter = snapshot.meter;
            self.tick = snapshot.tick;
            self.locals = snapshot.locals;
            self.emitted_events = snapshot.emitted_events;
            self.audit_log = snapshot.audit_log;
            self.next_audit_sequence = snapshot.next_audit_sequence;
        }
        self.in_pie_session = false;
    }

    fn state_hash(&self) -> [u8; 32] {
        self.compute_state_hash()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_meter_enforces_exact_instruction_memory_depth_and_event_limits() {
        let budget = ScriptBudget::new(3, 2, 64, 1);
        let mut meter = ScriptBudgetMeter::new(budget).expect("valid budget");

        assert_eq!(meter.charge_instructions(2), Ok(2));
        assert_eq!(meter.charge_instructions(1), Ok(3));
        assert_eq!(
            meter.charge_instructions(1),
            Err(ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::Instructions,
                limit: 3,
                attempted: 4,
            })
        );

        assert_eq!(meter.enter_call_frame(), Ok(1));
        assert_eq!(meter.enter_call_frame(), Ok(2));
        assert_eq!(
            meter.enter_call_frame(),
            Err(ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::CallDepth,
                limit: 2,
                attempted: 3,
            })
        );
        assert_eq!(meter.exit_call_frame(), Ok(1));
        assert_eq!(meter.exit_call_frame(), Ok(0));
        assert_eq!(
            meter.exit_call_frame(),
            Err(ScriptSandboxError::CallStackUnderflow)
        );

        assert_eq!(meter.allocate_memory(40), Ok(40));
        assert_eq!(
            meter.allocate_memory(25),
            Err(ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::MemoryBytes,
                limit: 64,
                attempted: 65,
            })
        );
        assert_eq!(meter.release_memory(10), 30);
        assert_eq!(meter.allocate_memory(34), Ok(64));

        assert_eq!(meter.charge_event(), Ok(1));
        assert_eq!(
            meter.charge_event(),
            Err(ScriptSandboxError::BudgetExceeded {
                kind: ScriptBudgetKind::EventsPerTick,
                limit: 1,
                attempted: 2,
            })
        );
    }

    #[test]
    fn script_float_rejects_nan_and_normalizes_negative_zero() {
        assert_eq!(
            ScriptFloat::new(f64::NAN),
            Err(ScriptSandboxError::NonFiniteFloat)
        );
        assert_eq!(
            ScriptFloat::new(f64::INFINITY),
            Err(ScriptSandboxError::NonFiniteFloat)
        );
        assert_eq!(
            ScriptFloat::new(f64::NEG_INFINITY),
            Err(ScriptSandboxError::NonFiniteFloat)
        );

        let pos_zero = ScriptFloat::new(0.0).expect("positive zero");
        let neg_zero = ScriptFloat::new(-0.0).expect("negative zero");
        assert_eq!(pos_zero, neg_zero);
        assert_eq!(pos_zero.to_bits(), neg_zero.to_bits());
        assert_eq!(
            pos_zero.deterministic_digest(),
            neg_zero.deterministic_digest()
        );
    }

    #[test]
    fn policy_rejects_permanently_forbidden_capabilities() {
        for forbidden in ScriptCapability::PERMANENTLY_FORBIDDEN {
            let caps = ScriptCapabilitySet::empty().with(forbidden);
            let policy = ScriptPolicy::new(ScriptBudget::strict(), caps);
            assert_eq!(
                policy.validate(),
                Err(ScriptSandboxError::ForbiddenCapabilityInPolicy {
                    capability: forbidden,
                })
            );
        }
    }

    #[test]
    fn invalid_zero_budget_rejected_without_panic() {
        assert!(ScriptBudget::new(0, 4, 1024, 4).validate().is_err());
        assert!(ScriptBudget::new(10, 0, 1024, 4).validate().is_err());
        assert!(ScriptBudget::new(10, 4, 0, 4).validate().is_err());
        assert!(ScriptBudget::new(10, 4, 1024, 0).validate().is_ok());
    }
}

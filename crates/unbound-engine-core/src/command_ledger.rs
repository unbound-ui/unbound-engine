use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::det_hash::DeterministicHash;
use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

const COMMAND_LEDGER_STATE_HASH_DOMAIN: &str = "unbound.core.command_ledger.state.v1";
const COMMAND_LEDGER_RECEIPT_HASH_DOMAIN: &str = "unbound.core.command_ledger.receipt.v1";

pub const DEFAULT_MAX_COMMANDS_PER_TICK: usize = 4096;
pub const DEFAULT_MAX_AUDIT_HISTORY: usize = 256;
pub const DEFAULT_MAX_TX_DEPTH: usize = 16;
pub const MAX_CUSTOM_STAGE_BARRIER: u16 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StageBarrier {
    PreSimulation,
    FixedSimulation,
    PostSimulation,
    PreRenderExtract,
    EndOfTick,
    Custom(u16),
}

impl StageBarrier {
    pub fn custom(slot: u16) -> Result<Self, CommandLedgerError> {
        let barrier = Self::Custom(slot);
        barrier.validate()?;
        Ok(barrier)
    }

    pub fn validate(self) -> Result<(), CommandLedgerError> {
        match self {
            Self::Custom(slot) if slot == 0 || slot > MAX_CUSTOM_STAGE_BARRIER => {
                Err(CommandLedgerError::InvalidStageBarrier { barrier: self })
            }
            _ => Ok(()),
        }
    }

    #[must_use]
    pub const fn stable_code(self) -> (u8, u16) {
        match self {
            Self::PreSimulation => (1, 0),
            Self::FixedSimulation => (2, 0),
            Self::PostSimulation => (3, 0),
            Self::PreRenderExtract => (4, 0),
            Self::EndOfTick => (5, 0),
            Self::Custom(slot) => (6, slot),
        }
    }
}

impl fmt::Display for StageBarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::PreSimulation => f.write_str("PreSimulation"),
            Self::FixedSimulation => f.write_str("FixedSimulation"),
            Self::PostSimulation => f.write_str("PostSimulation"),
            Self::PreRenderExtract => f.write_str("PreRenderExtract"),
            Self::EndOfTick => f.write_str("EndOfTick"),
            Self::Custom(slot) => write!(f, "Custom({slot})"),
        }
    }
}

impl DeterministicHash for StageBarrier {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        let (tag, slot) = self.stable_code();
        tag.deterministic_hash(hasher);
        slot.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CommandPriority(i32);

impl CommandPriority {
    pub const CRITICAL: Self = Self(-1000);
    pub const HIGH: Self = Self(-100);
    pub const NORMAL: Self = Self(0);
    pub const LOW: Self = Self(100);

    #[must_use]
    pub const fn new(value: i32) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn raw(self) -> i32 {
        self.0
    }
}

impl fmt::Display for CommandPriority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl DeterministicHash for CommandPriority {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.0.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum CommandConflictPolicy {
    #[default]
    LastWriterWins,
    FirstWriterWins,
    DestroyDominates,
    RejectConflict,
}

impl CommandConflictPolicy {
    #[must_use]
    pub const fn stable_code(self) -> u8 {
        match self {
            Self::LastWriterWins => 1,
            Self::FirstWriterWins => 2,
            Self::DestroyDominates => 3,
            Self::RejectConflict => 4,
        }
    }
}

impl fmt::Display for CommandConflictPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::LastWriterWins => f.write_str("LastWriterWins"),
            Self::FirstWriterWins => f.write_str("FirstWriterWins"),
            Self::DestroyDominates => f.write_str("DestroyDominates"),
            Self::RejectConflict => f.write_str("RejectConflict"),
        }
    }
}

impl DeterministicHash for CommandConflictPolicy {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.stable_code().deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommandLedgerKey {
    pub stage_barrier: StageBarrier,
    pub priority: CommandPriority,
    pub issuer_id: String,
    pub seq: u64,
}

impl CommandLedgerKey {
    pub fn new(
        stage_barrier: StageBarrier,
        priority: CommandPriority,
        issuer_id: impl Into<String>,
        seq: u64,
    ) -> Result<Self, CommandLedgerError> {
        stage_barrier.validate()?;
        let issuer_id = issuer_id.into();
        if issuer_id.trim().is_empty() {
            return Err(CommandLedgerError::EmptyIssuerId);
        }
        Ok(Self {
            stage_barrier,
            priority,
            issuer_id,
            seq,
        })
    }

    pub fn validate(&self) -> Result<(), CommandLedgerError> {
        self.stage_barrier.validate()?;
        if self.issuer_id.trim().is_empty() {
            return Err(CommandLedgerError::EmptyIssuerId);
        }
        Ok(())
    }
}

impl fmt::Display for CommandLedgerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "({}, prio={}, issuer={}, seq={})",
            self.stage_barrier, self.priority, self.issuer_id, self.seq
        )
    }
}

impl DeterministicHash for CommandLedgerKey {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.stage_barrier.deterministic_hash(hasher);
        self.priority.deterministic_hash(hasher);
        self.issuer_id.deterministic_hash(hasher);
        self.seq.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CommandTarget {
    Entity(u64),
    Named(String),
}

impl CommandTarget {
    pub fn entity(id: u64) -> Result<Self, CommandLedgerError> {
        if id == 0 {
            return Err(CommandLedgerError::EmptyTarget);
        }
        Ok(Self::Entity(id))
    }

    pub fn named(name: impl Into<String>) -> Result<Self, CommandLedgerError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(CommandLedgerError::EmptyTarget);
        }
        Ok(Self::Named(name))
    }

    pub fn validate(&self) -> Result<(), CommandLedgerError> {
        match self {
            Self::Entity(0) => Err(CommandLedgerError::EmptyTarget),
            Self::Named(name) if name.trim().is_empty() => Err(CommandLedgerError::EmptyTarget),
            _ => Ok(()),
        }
    }
}

impl fmt::Display for CommandTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entity(id) => write!(f, "entity:{id}"),
            Self::Named(name) => write!(f, "named:{name}"),
        }
    }
}

impl DeterministicHash for CommandTarget {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Entity(id) => {
                1_u8.deterministic_hash(hasher);
                id.deterministic_hash(hasher);
            }
            Self::Named(name) => {
                2_u8.deterministic_hash(hasher);
                name.deterministic_hash(hasher);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CommandValue {
    Bool(bool),
    Int(i64),
    FixedMilli(i64),
    Text(String),
    Bytes(Vec<u8>),
}

impl DeterministicHash for CommandValue {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Bool(v) => {
                1_u8.deterministic_hash(hasher);
                v.deterministic_hash(hasher);
            }
            Self::Int(v) => {
                2_u8.deterministic_hash(hasher);
                v.deterministic_hash(hasher);
            }
            Self::FixedMilli(v) => {
                3_u8.deterministic_hash(hasher);
                v.deterministic_hash(hasher);
            }
            Self::Text(v) => {
                4_u8.deterministic_hash(hasher);
                v.deterministic_hash(hasher);
            }
            Self::Bytes(v) => {
                5_u8.deterministic_hash(hasher);
                v.deterministic_hash(hasher);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CommandOperation {
    SpawnEntity {
        archetype: String,
    },
    DestroyEntity,
    SetComponent {
        component: String,
        payload: CommandValue,
    },
    RemoveComponent {
        component: String,
    },
    AddTag {
        tag: String,
    },
    RemoveTag {
        tag: String,
    },
    SetAttribute {
        attribute: String,
        value: CommandValue,
    },
    Custom {
        kind: String,
        payload: CommandValue,
    },
}

impl CommandOperation {
    pub fn validate(&self) -> Result<(), CommandLedgerError> {
        match self {
            Self::SpawnEntity { archetype } if archetype.trim().is_empty() => {
                Err(CommandLedgerError::EmptyOperationField { field: "archetype" })
            }
            Self::SetComponent { component, .. } | Self::RemoveComponent { component }
                if component.trim().is_empty() =>
            {
                Err(CommandLedgerError::EmptyOperationField { field: "component" })
            }
            Self::AddTag { tag } | Self::RemoveTag { tag } if tag.trim().is_empty() => {
                Err(CommandLedgerError::EmptyOperationField { field: "tag" })
            }
            Self::SetAttribute { attribute, .. } if attribute.trim().is_empty() => {
                Err(CommandLedgerError::EmptyOperationField { field: "attribute" })
            }
            Self::Custom { kind, .. } if kind.trim().is_empty() => {
                Err(CommandLedgerError::EmptyOperationField { field: "kind" })
            }
            _ => Ok(()),
        }
    }

    #[must_use]
    pub const fn is_destroy(&self) -> bool {
        matches!(self, Self::DestroyEntity)
    }

    #[must_use]
    pub fn conflict_slot(&self) -> String {
        match self {
            Self::SpawnEntity { .. } => "__lifecycle__".to_string(),
            Self::DestroyEntity => "__destroy__".to_string(),
            Self::SetComponent { component, .. } | Self::RemoveComponent { component } => {
                format!("component:{component}")
            }
            Self::AddTag { tag } | Self::RemoveTag { tag } => format!("tag:{tag}"),
            Self::SetAttribute { attribute, .. } => format!("attr:{attribute}"),
            Self::Custom { kind, .. } => format!("custom:{kind}"),
        }
    }
}

impl DeterministicHash for CommandOperation {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::SpawnEntity { archetype } => {
                1_u8.deterministic_hash(hasher);
                archetype.deterministic_hash(hasher);
            }
            Self::DestroyEntity => {
                2_u8.deterministic_hash(hasher);
            }
            Self::SetComponent { component, payload } => {
                3_u8.deterministic_hash(hasher);
                component.deterministic_hash(hasher);
                payload.deterministic_hash(hasher);
            }
            Self::RemoveComponent { component } => {
                4_u8.deterministic_hash(hasher);
                component.deterministic_hash(hasher);
            }
            Self::AddTag { tag } => {
                5_u8.deterministic_hash(hasher);
                tag.deterministic_hash(hasher);
            }
            Self::RemoveTag { tag } => {
                6_u8.deterministic_hash(hasher);
                tag.deterministic_hash(hasher);
            }
            Self::SetAttribute { attribute, value } => {
                7_u8.deterministic_hash(hasher);
                attribute.deterministic_hash(hasher);
                value.deterministic_hash(hasher);
            }
            Self::Custom { kind, payload } => {
                8_u8.deterministic_hash(hasher);
                kind.deterministic_hash(hasher);
                payload.deterministic_hash(hasher);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerCommand {
    pub key: CommandLedgerKey,
    pub target: CommandTarget,
    pub operation: CommandOperation,
}

impl LedgerCommand {
    pub fn new(
        key: CommandLedgerKey,
        target: CommandTarget,
        operation: CommandOperation,
    ) -> Result<Self, CommandLedgerError> {
        let cmd = Self {
            key,
            target,
            operation,
        };
        cmd.validate()?;
        Ok(cmd)
    }

    pub fn validate(&self) -> Result<(), CommandLedgerError> {
        self.key.validate()?;
        self.target.validate()?;
        self.operation.validate()?;
        Ok(())
    }
}

impl DeterministicHash for LedgerCommand {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.key.deterministic_hash(hasher);
        self.target.deterministic_hash(hasher);
        self.operation.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CommandOutcome {
    Applied,
    Superseded,
    DroppedByFirstWriter,
    DroppedByDestroy,
}

impl CommandOutcome {
    #[must_use]
    pub const fn stable_code(self) -> u8 {
        match self {
            Self::Applied => 1,
            Self::Superseded => 2,
            Self::DroppedByFirstWriter => 3,
            Self::DroppedByDestroy => 4,
        }
    }
}

impl DeterministicHash for CommandOutcome {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.stable_code().deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedCommandRecord {
    pub command: LedgerCommand,
    pub outcome: CommandOutcome,
}

impl DeterministicHash for CommittedCommandRecord {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.command.deterministic_hash(hasher);
        self.outcome.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictResolutionRecord {
    pub target: CommandTarget,
    pub slot: String,
    pub policy: CommandConflictPolicy,
    pub winner_key: CommandLedgerKey,
    pub dropped_key: CommandLedgerKey,
    pub dropped_outcome: CommandOutcome,
}

impl DeterministicHash for ConflictResolutionRecord {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.target.deterministic_hash(hasher);
        self.slot.deterministic_hash(hasher);
        self.policy.deterministic_hash(hasher);
        self.winner_key.deterministic_hash(hasher);
        self.dropped_key.deterministic_hash(hasher);
        self.dropped_outcome.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitReceipt {
    pub commit_id: u64,
    pub tick: u64,
    pub stage_barrier: StageBarrier,
    pub policy: CommandConflictPolicy,
    pub submitted_count: usize,
    pub applied_commands: Vec<CommittedCommandRecord>,
    pub dropped_commands: Vec<CommittedCommandRecord>,
    pub conflicts: Vec<ConflictResolutionRecord>,
}

impl CommitReceipt {
    #[must_use]
    pub fn receipt_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        COMMAND_LEDGER_RECEIPT_HASH_DOMAIN.deterministic_hash(&mut hasher);
        self.commit_id.deterministic_hash(&mut hasher);
        self.tick.deterministic_hash(&mut hasher);
        self.stage_barrier.deterministic_hash(&mut hasher);
        self.policy.deterministic_hash(&mut hasher);
        self.submitted_count.deterministic_hash(&mut hasher);
        self.applied_commands.deterministic_hash(&mut hasher);
        self.dropped_commands.deterministic_hash(&mut hasher);
        self.conflicts.deterministic_hash(&mut hasher);
        hasher.finalize()
    }

    #[must_use]
    pub fn receipt_hash_hex(&self) -> String {
        hash_to_hex(&self.receipt_hash())
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.submitted_count == 0
    }
}

impl DeterministicHash for CommitReceipt {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&self.receipt_hash());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandLedgerConfig {
    pub max_commands_per_tick: usize,
    pub conflict_policy: CommandConflictPolicy,
    pub max_audit_history: usize,
    pub max_tx_depth: usize,
}

impl Default for CommandLedgerConfig {
    fn default() -> Self {
        Self {
            max_commands_per_tick: DEFAULT_MAX_COMMANDS_PER_TICK,
            conflict_policy: CommandConflictPolicy::LastWriterWins,
            max_audit_history: DEFAULT_MAX_AUDIT_HISTORY,
            max_tx_depth: DEFAULT_MAX_TX_DEPTH,
        }
    }
}

impl CommandLedgerConfig {
    pub fn validate(&self) -> Result<(), CommandLedgerError> {
        if self.max_commands_per_tick == 0 {
            return Err(CommandLedgerError::ZeroMaxCommandsPerTick);
        }
        if self.max_tx_depth == 0 {
            return Err(CommandLedgerError::ZeroMaxTxDepth);
        }
        Ok(())
    }
}

impl DeterministicHash for CommandLedgerConfig {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.max_commands_per_tick.deterministic_hash(hasher);
        self.conflict_policy.deterministic_hash(hasher);
        self.max_audit_history.deterministic_hash(hasher);
        self.max_tx_depth.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandConflictDiagnostic {
    pub tick: u64,
    pub barrier: StageBarrier,
    pub target: CommandTarget,
    pub slot: String,
    pub existing_key: CommandLedgerKey,
    pub incoming_key: CommandLedgerKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandLedgerError {
    ZeroMaxCommandsPerTick,
    ZeroMaxTxDepth,
    EmptyIssuerId,
    EmptyTarget,
    EmptyOperationField {
        field: &'static str,
    },
    InvalidStageBarrier {
        barrier: StageBarrier,
    },
    OutOfOrderStageBarrier {
        tick: u64,
        requested: StageBarrier,
        last_committed: StageBarrier,
    },
    DuplicateCommandKey {
        key: CommandLedgerKey,
    },
    TickCapacityExceeded {
        tick: u64,
        limit: usize,
        attempted: usize,
    },
    ConflictRejected(Box<CommandConflictDiagnostic>),
    NoActiveTransaction,
    TransactionDepthExceeded {
        limit: usize,
    },
    UncommittedTransactionActive {
        depth: usize,
    },
}

impl fmt::Display for CommandLedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroMaxCommandsPerTick => {
                f.write_str("max_commands_per_tick must be greater than zero")
            }
            Self::ZeroMaxTxDepth => f.write_str("max_tx_depth must be greater than zero"),
            Self::EmptyIssuerId => f.write_str("command issuer_id must not be empty"),
            Self::EmptyTarget => f.write_str("command target must not be empty or zero"),
            Self::EmptyOperationField { field } => {
                write!(f, "command operation field `{field}` must not be empty")
            }
            Self::InvalidStageBarrier { barrier } => {
                write!(f, "invalid stage barrier: {barrier}")
            }
            Self::OutOfOrderStageBarrier {
                tick,
                requested,
                last_committed,
            } => write!(
                f,
                "stage barrier {requested} cannot be committed after {last_committed} on tick {tick}"
            ),
            Self::DuplicateCommandKey { key } => {
                write!(f, "duplicate command ledger key: {key}")
            }
            Self::TickCapacityExceeded {
                tick,
                limit,
                attempted,
            } => write!(
                f,
                "tick {tick} command capacity exceeded: attempted {attempted}, limit {limit}"
            ),
            Self::ConflictRejected(diag) => write!(
                f,
                "conflict rejected on tick {} barrier {} target {} slot `{}`: existing {} vs incoming {}",
                diag.tick,
                diag.barrier,
                diag.target,
                diag.slot,
                diag.existing_key,
                diag.incoming_key
            ),
            Self::NoActiveTransaction => f.write_str("no active command ledger transaction"),
            Self::TransactionDepthExceeded { limit } => {
                write!(f, "transaction nesting depth exceeded limit {limit}")
            }
            Self::UncommittedTransactionActive { depth } => write!(
                f,
                "cannot advance tick while {depth} uncommitted transaction(s) remain active"
            ),
        }
    }
}

impl Error for CommandLedgerError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LedgerStateSnapshot {
    config: CommandLedgerConfig,
    current_tick: u64,
    last_committed_barrier: Option<StageBarrier>,
    pending: BTreeMap<CommandLedgerKey, LedgerCommand>,
    seen_keys_in_tick: BTreeSet<CommandLedgerKey>,
    enqueued_in_tick: usize,
    commit_sequence: u64,
    audit_history: Vec<CommitReceipt>,
}

impl DeterministicHash for LedgerStateSnapshot {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.config.deterministic_hash(hasher);
        self.current_tick.deterministic_hash(hasher);
        self.last_committed_barrier.deterministic_hash(hasher);
        self.pending.deterministic_hash(hasher);
        self.seen_keys_in_tick.deterministic_hash(hasher);
        self.enqueued_in_tick.deterministic_hash(hasher);
        self.commit_sequence.deterministic_hash(hasher);
        self.audit_history.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone)]
struct LedgerPieSnapshot {
    state: LedgerStateSnapshot,
    tx_stack: Vec<LedgerStateSnapshot>,
}

#[derive(Debug, Clone)]
pub struct CommandLedger {
    config: CommandLedgerConfig,
    current_tick: u64,
    last_committed_barrier: Option<StageBarrier>,
    pending: BTreeMap<CommandLedgerKey, LedgerCommand>,
    seen_keys_in_tick: BTreeSet<CommandLedgerKey>,
    enqueued_in_tick: usize,
    commit_sequence: u64,
    audit_history: Vec<CommitReceipt>,
    tx_stack: Vec<LedgerStateSnapshot>,
    pie_snapshot: Option<LedgerPieSnapshot>,
}

impl Default for CommandLedger {
    fn default() -> Self {
        Self::with_default_config()
    }
}

impl CommandLedger {
    pub fn new(config: CommandLedgerConfig) -> Result<Self, CommandLedgerError> {
        config.validate()?;
        Ok(Self {
            config,
            current_tick: 0,
            last_committed_barrier: None,
            pending: BTreeMap::new(),
            seen_keys_in_tick: BTreeSet::new(),
            enqueued_in_tick: 0,
            commit_sequence: 0,
            audit_history: Vec::new(),
            tx_stack: Vec::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub fn with_default_config() -> Self {
        Self {
            config: CommandLedgerConfig::default(),
            current_tick: 0,
            last_committed_barrier: None,
            pending: BTreeMap::new(),
            seen_keys_in_tick: BTreeSet::new(),
            enqueued_in_tick: 0,
            commit_sequence: 0,
            audit_history: Vec::new(),
            tx_stack: Vec::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> CommandLedgerConfig {
        self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn last_committed_barrier(&self) -> Option<StageBarrier> {
        self.last_committed_barrier
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub fn pending_for_barrier(&self, barrier: StageBarrier) -> usize {
        self.pending
            .keys()
            .filter(|key| key.stage_barrier == barrier)
            .count()
    }

    #[must_use]
    pub const fn enqueued_in_tick(&self) -> usize {
        self.enqueued_in_tick
    }

    #[must_use]
    pub fn tx_depth(&self) -> usize {
        self.tx_stack.len()
    }

    #[must_use]
    pub const fn commit_sequence(&self) -> u64 {
        self.commit_sequence
    }

    #[must_use]
    pub fn audit_history(&self) -> &[CommitReceipt] {
        &self.audit_history
    }

    #[must_use]
    pub fn last_receipt(&self) -> Option<&CommitReceipt> {
        self.audit_history.last()
    }

    pub fn set_conflict_policy(&mut self, policy: CommandConflictPolicy) {
        self.config.conflict_policy = policy;
    }

    pub fn enqueue(&mut self, command: LedgerCommand) -> Result<(), CommandLedgerError> {
        command.validate()?;
        if let Some(last_committed) = self.last_committed_barrier
            && command.key.stage_barrier < last_committed
        {
            return Err(CommandLedgerError::OutOfOrderStageBarrier {
                tick: self.current_tick,
                requested: command.key.stage_barrier,
                last_committed,
            });
        }
        if self.seen_keys_in_tick.contains(&command.key) {
            return Err(CommandLedgerError::DuplicateCommandKey { key: command.key });
        }
        let attempted = self.enqueued_in_tick.saturating_add(1);
        if attempted > self.config.max_commands_per_tick {
            return Err(CommandLedgerError::TickCapacityExceeded {
                tick: self.current_tick,
                limit: self.config.max_commands_per_tick,
                attempted,
            });
        }
        self.seen_keys_in_tick.insert(command.key.clone());
        self.pending.insert(command.key.clone(), command);
        self.enqueued_in_tick = attempted;
        Ok(())
    }

    pub fn enqueue_batch<I>(&mut self, commands: I) -> Result<usize, CommandLedgerError>
    where
        I: IntoIterator<Item = LedgerCommand>,
    {
        let snapshot = self.capture_state_snapshot();
        let mut count = 0_usize;
        for command in commands {
            if let Err(err) = self.enqueue(command) {
                self.restore_state_snapshot(snapshot);
                return Err(err);
            }
            count += 1;
        }
        Ok(count)
    }

    pub fn begin_tx(&mut self) -> Result<usize, CommandLedgerError> {
        if self.tx_stack.len() >= self.config.max_tx_depth {
            return Err(CommandLedgerError::TransactionDepthExceeded {
                limit: self.config.max_tx_depth,
            });
        }
        let snapshot = self.capture_state_snapshot();
        self.tx_stack.push(snapshot);
        Ok(self.tx_stack.len())
    }

    pub fn commit_tx(&mut self) -> Result<usize, CommandLedgerError> {
        if self.tx_stack.pop().is_none() {
            return Err(CommandLedgerError::NoActiveTransaction);
        }
        Ok(self.tx_stack.len())
    }

    pub fn rollback_tx(&mut self) -> Result<usize, CommandLedgerError> {
        let Some(snapshot) = self.tx_stack.pop() else {
            return Err(CommandLedgerError::NoActiveTransaction);
        };
        self.restore_state_snapshot(snapshot);
        Ok(self.tx_stack.len())
    }

    pub fn commit_barrier(
        &mut self,
        barrier: StageBarrier,
    ) -> Result<CommitReceipt, CommandLedgerError> {
        barrier.validate()?;
        if let Some(last_committed) = self.last_committed_barrier
            && barrier < last_committed
        {
            return Err(CommandLedgerError::OutOfOrderStageBarrier {
                tick: self.current_tick,
                requested: barrier,
                last_committed,
            });
        }

        let batch_keys: Vec<CommandLedgerKey> = self
            .pending
            .keys()
            .filter(|key| key.stage_barrier == barrier)
            .cloned()
            .collect();

        let mut grouped: BTreeMap<CommandTarget, Vec<LedgerCommand>> = BTreeMap::new();
        for key in &batch_keys {
            if let Some(cmd) = self.pending.get(key) {
                grouped
                    .entry(cmd.target.clone())
                    .or_default()
                    .push(cmd.clone());
            }
        }

        let mut buffers = ArbitrationBuffers::default();

        for (target, commands) in grouped {
            arbitrate_target_commands(
                self.current_tick,
                barrier,
                self.config.conflict_policy,
                &target,
                commands,
                &mut buffers,
            )?;
        }

        buffers
            .applied
            .sort_by(|a, b| a.command.key.cmp(&b.command.key));
        buffers
            .dropped
            .sort_by(|a, b| a.command.key.cmp(&b.command.key));
        buffers.conflicts.sort_by(|a, b| {
            a.winner_key
                .cmp(&b.winner_key)
                .then_with(|| a.dropped_key.cmp(&b.dropped_key))
        });

        for key in &batch_keys {
            self.pending.remove(key);
        }
        self.last_committed_barrier = Some(barrier);
        self.commit_sequence = self.commit_sequence.saturating_add(1);

        let receipt = CommitReceipt {
            commit_id: self.commit_sequence,
            tick: self.current_tick,
            stage_barrier: barrier,
            policy: self.config.conflict_policy,
            submitted_count: batch_keys.len(),
            applied_commands: buffers.applied,
            dropped_commands: buffers.dropped,
            conflicts: buffers.conflicts,
        };

        self.push_audit_receipt(receipt.clone());
        Ok(receipt)
    }

    pub fn commit_all_pending(&mut self) -> Result<Vec<CommitReceipt>, CommandLedgerError> {
        let barriers: BTreeSet<StageBarrier> =
            self.pending.keys().map(|key| key.stage_barrier).collect();
        let snapshot = self.capture_state_snapshot();
        let mut receipts = Vec::with_capacity(barriers.len());
        for barrier in barriers {
            match self.commit_barrier(barrier) {
                Ok(receipt) => receipts.push(receipt),
                Err(err) => {
                    self.restore_state_snapshot(snapshot);
                    return Err(err);
                }
            }
        }
        Ok(receipts)
    }

    pub fn advance_tick(&mut self) -> Result<u64, CommandLedgerError> {
        if !self.tx_stack.is_empty() {
            return Err(CommandLedgerError::UncommittedTransactionActive {
                depth: self.tx_stack.len(),
            });
        }
        self.current_tick = self.current_tick.saturating_add(1);
        self.last_committed_barrier = None;
        self.seen_keys_in_tick.clear();
        self.enqueued_in_tick = 0;
        Ok(self.current_tick)
    }

    pub fn clear_runtime_state(&mut self) {
        self.current_tick = 0;
        self.last_committed_barrier = None;
        self.pending.clear();
        self.seen_keys_in_tick.clear();
        self.enqueued_in_tick = 0;
        self.commit_sequence = 0;
        self.audit_history.clear();
        self.tx_stack.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        COMMAND_LEDGER_STATE_HASH_DOMAIN.deterministic_hash(&mut hasher);
        self.config.deterministic_hash(&mut hasher);
        self.current_tick.deterministic_hash(&mut hasher);
        self.last_committed_barrier.deterministic_hash(&mut hasher);
        self.pending.deterministic_hash(&mut hasher);
        self.seen_keys_in_tick.deterministic_hash(&mut hasher);
        self.enqueued_in_tick.deterministic_hash(&mut hasher);
        self.commit_sequence.deterministic_hash(&mut hasher);
        self.audit_history.deterministic_hash(&mut hasher);
        self.tx_stack.deterministic_hash(&mut hasher);
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn push_audit_receipt(&mut self, receipt: CommitReceipt) {
        if self.config.max_audit_history == 0 {
            return;
        }
        if self.audit_history.len() >= self.config.max_audit_history {
            let overflow = self
                .audit_history
                .len()
                .saturating_sub(self.config.max_audit_history)
                .saturating_add(1);
            self.audit_history.drain(0..overflow);
        }
        self.audit_history.push(receipt);
    }

    fn capture_state_snapshot(&self) -> LedgerStateSnapshot {
        LedgerStateSnapshot {
            config: self.config,
            current_tick: self.current_tick,
            last_committed_barrier: self.last_committed_barrier,
            pending: self.pending.clone(),
            seen_keys_in_tick: self.seen_keys_in_tick.clone(),
            enqueued_in_tick: self.enqueued_in_tick,
            commit_sequence: self.commit_sequence,
            audit_history: self.audit_history.clone(),
        }
    }

    fn restore_state_snapshot(&mut self, snapshot: LedgerStateSnapshot) {
        self.config = snapshot.config;
        self.current_tick = snapshot.current_tick;
        self.last_committed_barrier = snapshot.last_committed_barrier;
        self.pending = snapshot.pending;
        self.seen_keys_in_tick = snapshot.seen_keys_in_tick;
        self.enqueued_in_tick = snapshot.enqueued_in_tick;
        self.commit_sequence = snapshot.commit_sequence;
        self.audit_history = snapshot.audit_history;
    }
}

impl PieParticipant for CommandLedger {
    fn participant_name(&self) -> &'static str {
        "command_ledger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(LedgerPieSnapshot {
            state: self.capture_state_snapshot(),
            tx_stack: self.tx_stack.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.restore_state_snapshot(saved.state);
            self.tx_stack = saved.tx_stack;
        } else {
            self.clear_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[derive(Default)]
struct ArbitrationBuffers {
    applied: Vec<CommittedCommandRecord>,
    dropped: Vec<CommittedCommandRecord>,
    conflicts: Vec<ConflictResolutionRecord>,
}

fn arbitrate_target_commands(
    tick: u64,
    barrier: StageBarrier,
    policy: CommandConflictPolicy,
    target: &CommandTarget,
    commands: Vec<LedgerCommand>,
    buffers: &mut ArbitrationBuffers,
) -> Result<(), CommandLedgerError> {
    match policy {
        CommandConflictPolicy::DestroyDominates => {
            arbitrate_destroy_dominates(
                target,
                commands,
                &mut buffers.applied,
                &mut buffers.dropped,
                &mut buffers.conflicts,
            );
            Ok(())
        }
        CommandConflictPolicy::LastWriterWins => {
            arbitrate_last_writer_wins(
                target,
                commands,
                &mut buffers.applied,
                &mut buffers.dropped,
                &mut buffers.conflicts,
            );
            Ok(())
        }
        CommandConflictPolicy::FirstWriterWins => {
            arbitrate_first_writer_wins(
                target,
                commands,
                &mut buffers.applied,
                &mut buffers.dropped,
                &mut buffers.conflicts,
            );
            Ok(())
        }
        CommandConflictPolicy::RejectConflict => {
            arbitrate_reject_conflict(tick, barrier, target, commands, &mut buffers.applied)
        }
    }
}

fn arbitrate_destroy_dominates(
    target: &CommandTarget,
    commands: Vec<LedgerCommand>,
    applied_out: &mut Vec<CommittedCommandRecord>,
    dropped_out: &mut Vec<CommittedCommandRecord>,
    conflicts_out: &mut Vec<ConflictResolutionRecord>,
) {
    let first_destroy_idx = commands.iter().position(|cmd| cmd.operation.is_destroy());
    if let Some(destroy_idx) = first_destroy_idx {
        let winner_key = commands[destroy_idx].key.clone();
        for (idx, cmd) in commands.into_iter().enumerate() {
            if idx == destroy_idx {
                applied_out.push(CommittedCommandRecord {
                    command: cmd,
                    outcome: CommandOutcome::Applied,
                });
            } else {
                let slot = cmd.operation.conflict_slot();
                let dropped_key = cmd.key.clone();
                conflicts_out.push(ConflictResolutionRecord {
                    target: target.clone(),
                    slot,
                    policy: CommandConflictPolicy::DestroyDominates,
                    winner_key: winner_key.clone(),
                    dropped_key,
                    dropped_outcome: CommandOutcome::DroppedByDestroy,
                });
                dropped_out.push(CommittedCommandRecord {
                    command: cmd,
                    outcome: CommandOutcome::DroppedByDestroy,
                });
            }
        }
        return;
    }

    let mut active_by_slot: BTreeMap<String, LedgerCommand> = BTreeMap::new();
    for cmd in commands {
        let slot = cmd.operation.conflict_slot();
        if let Some(prev) = active_by_slot.insert(slot.clone(), cmd.clone()) {
            conflicts_out.push(ConflictResolutionRecord {
                target: target.clone(),
                slot,
                policy: CommandConflictPolicy::DestroyDominates,
                winner_key: cmd.key.clone(),
                dropped_key: prev.key.clone(),
                dropped_outcome: CommandOutcome::Superseded,
            });
            dropped_out.push(CommittedCommandRecord {
                command: prev,
                outcome: CommandOutcome::Superseded,
            });
        }
    }
    for (_, cmd) in active_by_slot {
        applied_out.push(CommittedCommandRecord {
            command: cmd,
            outcome: CommandOutcome::Applied,
        });
    }
}

fn arbitrate_last_writer_wins(
    target: &CommandTarget,
    commands: Vec<LedgerCommand>,
    applied_out: &mut Vec<CommittedCommandRecord>,
    dropped_out: &mut Vec<CommittedCommandRecord>,
    conflicts_out: &mut Vec<ConflictResolutionRecord>,
) {
    let mut active_by_slot: BTreeMap<String, LedgerCommand> = BTreeMap::new();
    let mut active_destroy: Option<LedgerCommand> = None;

    for cmd in commands {
        if cmd.operation.is_destroy() {
            if let Some(prev_destroy) = active_destroy.replace(cmd.clone()) {
                conflicts_out.push(ConflictResolutionRecord {
                    target: target.clone(),
                    slot: prev_destroy.operation.conflict_slot(),
                    policy: CommandConflictPolicy::LastWriterWins,
                    winner_key: cmd.key.clone(),
                    dropped_key: prev_destroy.key.clone(),
                    dropped_outcome: CommandOutcome::Superseded,
                });
                dropped_out.push(CommittedCommandRecord {
                    command: prev_destroy,
                    outcome: CommandOutcome::Superseded,
                });
            }
            for (slot, prev) in std::mem::take(&mut active_by_slot) {
                conflicts_out.push(ConflictResolutionRecord {
                    target: target.clone(),
                    slot,
                    policy: CommandConflictPolicy::LastWriterWins,
                    winner_key: cmd.key.clone(),
                    dropped_key: prev.key.clone(),
                    dropped_outcome: CommandOutcome::Superseded,
                });
                dropped_out.push(CommittedCommandRecord {
                    command: prev,
                    outcome: CommandOutcome::Superseded,
                });
            }
        } else {
            let slot = cmd.operation.conflict_slot();
            if let Some(prev_destroy) = active_destroy.take() {
                conflicts_out.push(ConflictResolutionRecord {
                    target: target.clone(),
                    slot: prev_destroy.operation.conflict_slot(),
                    policy: CommandConflictPolicy::LastWriterWins,
                    winner_key: cmd.key.clone(),
                    dropped_key: prev_destroy.key.clone(),
                    dropped_outcome: CommandOutcome::Superseded,
                });
                dropped_out.push(CommittedCommandRecord {
                    command: prev_destroy,
                    outcome: CommandOutcome::Superseded,
                });
            }
            if let Some(prev) = active_by_slot.insert(slot.clone(), cmd.clone()) {
                conflicts_out.push(ConflictResolutionRecord {
                    target: target.clone(),
                    slot,
                    policy: CommandConflictPolicy::LastWriterWins,
                    winner_key: cmd.key.clone(),
                    dropped_key: prev.key.clone(),
                    dropped_outcome: CommandOutcome::Superseded,
                });
                dropped_out.push(CommittedCommandRecord {
                    command: prev,
                    outcome: CommandOutcome::Superseded,
                });
            }
        }
    }

    if let Some(destroy_cmd) = active_destroy {
        applied_out.push(CommittedCommandRecord {
            command: destroy_cmd,
            outcome: CommandOutcome::Applied,
        });
    }
    for (_, cmd) in active_by_slot {
        applied_out.push(CommittedCommandRecord {
            command: cmd,
            outcome: CommandOutcome::Applied,
        });
    }
}

fn arbitrate_first_writer_wins(
    target: &CommandTarget,
    commands: Vec<LedgerCommand>,
    applied_out: &mut Vec<CommittedCommandRecord>,
    dropped_out: &mut Vec<CommittedCommandRecord>,
    conflicts_out: &mut Vec<ConflictResolutionRecord>,
) {
    let mut active_by_slot: BTreeMap<String, LedgerCommand> = BTreeMap::new();
    let mut active_destroy: Option<LedgerCommand> = None;

    for cmd in commands {
        if cmd.operation.is_destroy() {
            if let Some(existing_destroy) = &active_destroy {
                conflicts_out.push(ConflictResolutionRecord {
                    target: target.clone(),
                    slot: cmd.operation.conflict_slot(),
                    policy: CommandConflictPolicy::FirstWriterWins,
                    winner_key: existing_destroy.key.clone(),
                    dropped_key: cmd.key.clone(),
                    dropped_outcome: CommandOutcome::DroppedByFirstWriter,
                });
                dropped_out.push(CommittedCommandRecord {
                    command: cmd,
                    outcome: CommandOutcome::DroppedByFirstWriter,
                });
            } else if let Some(earliest_winner) =
                active_by_slot.values().map(|c| &c.key).min().cloned()
            {
                conflicts_out.push(ConflictResolutionRecord {
                    target: target.clone(),
                    slot: cmd.operation.conflict_slot(),
                    policy: CommandConflictPolicy::FirstWriterWins,
                    winner_key: earliest_winner,
                    dropped_key: cmd.key.clone(),
                    dropped_outcome: CommandOutcome::DroppedByFirstWriter,
                });
                dropped_out.push(CommittedCommandRecord {
                    command: cmd,
                    outcome: CommandOutcome::DroppedByFirstWriter,
                });
            } else {
                active_destroy = Some(cmd);
            }
        } else {
            let slot = cmd.operation.conflict_slot();
            if let Some(existing_destroy) = &active_destroy {
                conflicts_out.push(ConflictResolutionRecord {
                    target: target.clone(),
                    slot,
                    policy: CommandConflictPolicy::FirstWriterWins,
                    winner_key: existing_destroy.key.clone(),
                    dropped_key: cmd.key.clone(),
                    dropped_outcome: CommandOutcome::DroppedByFirstWriter,
                });
                dropped_out.push(CommittedCommandRecord {
                    command: cmd,
                    outcome: CommandOutcome::DroppedByFirstWriter,
                });
            } else if let Some(existing) = active_by_slot.get(&slot) {
                conflicts_out.push(ConflictResolutionRecord {
                    target: target.clone(),
                    slot,
                    policy: CommandConflictPolicy::FirstWriterWins,
                    winner_key: existing.key.clone(),
                    dropped_key: cmd.key.clone(),
                    dropped_outcome: CommandOutcome::DroppedByFirstWriter,
                });
                dropped_out.push(CommittedCommandRecord {
                    command: cmd,
                    outcome: CommandOutcome::DroppedByFirstWriter,
                });
            } else {
                active_by_slot.insert(slot, cmd);
            }
        }
    }

    if let Some(destroy_cmd) = active_destroy {
        applied_out.push(CommittedCommandRecord {
            command: destroy_cmd,
            outcome: CommandOutcome::Applied,
        });
    }
    for (_, cmd) in active_by_slot {
        applied_out.push(CommittedCommandRecord {
            command: cmd,
            outcome: CommandOutcome::Applied,
        });
    }
}

fn arbitrate_reject_conflict(
    tick: u64,
    barrier: StageBarrier,
    target: &CommandTarget,
    commands: Vec<LedgerCommand>,
    applied_out: &mut Vec<CommittedCommandRecord>,
) -> Result<(), CommandLedgerError> {
    let mut active_by_slot: BTreeMap<String, LedgerCommand> = BTreeMap::new();
    let mut active_destroy: Option<LedgerCommand> = None;

    for cmd in commands {
        if cmd.operation.is_destroy() {
            if let Some(existing_destroy) = &active_destroy {
                return Err(CommandLedgerError::ConflictRejected(Box::new(
                    CommandConflictDiagnostic {
                        tick,
                        barrier,
                        target: target.clone(),
                        slot: cmd.operation.conflict_slot(),
                        existing_key: existing_destroy.key.clone(),
                        incoming_key: cmd.key,
                    },
                )));
            }
            if let Some(earliest_existing) = active_by_slot.values().map(|c| &c.key).min().cloned()
            {
                return Err(CommandLedgerError::ConflictRejected(Box::new(
                    CommandConflictDiagnostic {
                        tick,
                        barrier,
                        target: target.clone(),
                        slot: cmd.operation.conflict_slot(),
                        existing_key: earliest_existing,
                        incoming_key: cmd.key,
                    },
                )));
            }
            active_destroy = Some(cmd);
        } else {
            let slot = cmd.operation.conflict_slot();
            if let Some(existing_destroy) = &active_destroy {
                return Err(CommandLedgerError::ConflictRejected(Box::new(
                    CommandConflictDiagnostic {
                        tick,
                        barrier,
                        target: target.clone(),
                        slot,
                        existing_key: existing_destroy.key.clone(),
                        incoming_key: cmd.key,
                    },
                )));
            }
            if let Some(existing) = active_by_slot.get(&slot) {
                return Err(CommandLedgerError::ConflictRejected(Box::new(
                    CommandConflictDiagnostic {
                        tick,
                        barrier,
                        target: target.clone(),
                        slot,
                        existing_key: existing.key.clone(),
                        incoming_key: cmd.key,
                    },
                )));
            }
            active_by_slot.insert(slot, cmd);
        }
    }

    if let Some(destroy_cmd) = active_destroy {
        applied_out.push(CommittedCommandRecord {
            command: destroy_cmd,
            outcome: CommandOutcome::Applied,
        });
    }
    for (_, cmd) in active_by_slot {
        applied_out.push(CommittedCommandRecord {
            command: cmd,
            outcome: CommandOutcome::Applied,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        CommandConflictPolicy, CommandLedger, CommandLedgerConfig, CommandLedgerError,
        CommandLedgerKey, CommandOperation, CommandOutcome, CommandPriority, CommandTarget,
        CommandValue, LedgerCommand, MAX_CUSTOM_STAGE_BARRIER, StageBarrier,
    };
    use crate::pie::PieParticipant;

    fn make_attr_cmd(
        barrier: StageBarrier,
        prio: i32,
        issuer: &str,
        seq: u64,
        entity: u64,
        attr: &str,
        val: i64,
    ) -> LedgerCommand {
        LedgerCommand::new(
            CommandLedgerKey::new(barrier, CommandPriority::new(prio), issuer, seq)
                .expect("valid key"),
            CommandTarget::entity(entity).expect("valid entity"),
            CommandOperation::SetAttribute {
                attribute: attr.to_string(),
                value: CommandValue::Int(val),
            },
        )
        .expect("valid command")
    }

    fn make_destroy_cmd(
        barrier: StageBarrier,
        prio: i32,
        issuer: &str,
        seq: u64,
        entity: u64,
    ) -> LedgerCommand {
        LedgerCommand::new(
            CommandLedgerKey::new(barrier, CommandPriority::new(prio), issuer, seq)
                .expect("valid key"),
            CommandTarget::entity(entity).expect("valid entity"),
            CommandOperation::DestroyEntity,
        )
        .expect("valid command")
    }

    #[test]
    fn total_order_merges_by_barrier_priority_issuer_and_seq() {
        let mut ledger = CommandLedger::with_default_config();
        let commands = vec![
            make_attr_cmd(StageBarrier::FixedSimulation, 10, "b", 2, 1, "a", 1),
            make_attr_cmd(StageBarrier::FixedSimulation, -5, "z", 9, 2, "b", 2),
            make_attr_cmd(StageBarrier::FixedSimulation, 0, "b", 1, 3, "c", 3),
            make_attr_cmd(StageBarrier::FixedSimulation, 0, "a", 5, 4, "d", 4),
            make_attr_cmd(StageBarrier::FixedSimulation, 0, "a", 1, 5, "e", 5),
        ];
        for cmd in commands {
            ledger.enqueue(cmd).expect("enqueue");
        }

        let receipt = ledger
            .commit_barrier(StageBarrier::FixedSimulation)
            .expect("commit");
        let ordered: Vec<(i32, &str, u64)> = receipt
            .applied_commands
            .iter()
            .map(|r| {
                (
                    r.command.key.priority.raw(),
                    r.command.key.issuer_id.as_str(),
                    r.command.key.seq,
                )
            })
            .collect();
        assert_eq!(
            ordered,
            vec![
                (-5, "z", 9),
                (0, "a", 1),
                (0, "a", 5),
                (0, "b", 1),
                (10, "b", 2),
            ]
        );
    }

    #[test]
    fn boundary_defense_rejects_empty_target_dup_seq_capacity_and_bad_barrier() {
        assert_eq!(
            CommandTarget::entity(0),
            Err(CommandLedgerError::EmptyTarget)
        );
        assert_eq!(
            CommandTarget::named("   "),
            Err(CommandLedgerError::EmptyTarget)
        );
        assert_eq!(
            StageBarrier::custom(0),
            Err(CommandLedgerError::InvalidStageBarrier {
                barrier: StageBarrier::Custom(0),
            })
        );
        assert_eq!(
            StageBarrier::custom(MAX_CUSTOM_STAGE_BARRIER + 1),
            Err(CommandLedgerError::InvalidStageBarrier {
                barrier: StageBarrier::Custom(MAX_CUSTOM_STAGE_BARRIER + 1),
            })
        );

        let mut ledger = CommandLedger::new(CommandLedgerConfig {
            max_commands_per_tick: 2,
            ..CommandLedgerConfig::default()
        })
        .expect("valid config");

        let c1 = make_attr_cmd(StageBarrier::PreSimulation, 0, "ai", 1, 10, "hp", 100);
        ledger.enqueue(c1.clone()).expect("first enqueue");
        assert!(matches!(
            ledger.enqueue(c1),
            Err(CommandLedgerError::DuplicateCommandKey { .. })
        ));

        let c2 = make_attr_cmd(StageBarrier::PreSimulation, 0, "ai", 2, 10, "mp", 50);
        ledger.enqueue(c2).expect("second enqueue");

        let c3 = make_attr_cmd(StageBarrier::PreSimulation, 0, "ai", 3, 10, "sp", 25);
        assert_eq!(
            ledger.enqueue(c3),
            Err(CommandLedgerError::TickCapacityExceeded {
                tick: 0,
                limit: 2,
                attempted: 3,
            })
        );
    }

    #[test]
    fn all_four_conflict_policies_behave_deterministically() {
        let make_pair = || {
            vec![
                make_destroy_cmd(StageBarrier::FixedSimulation, 0, "physics", 1, 42),
                make_attr_cmd(StageBarrier::FixedSimulation, 0, "script", 2, 42, "hp", 99),
            ]
        };

        let mut lww = CommandLedger::new(CommandLedgerConfig {
            conflict_policy: CommandConflictPolicy::LastWriterWins,
            ..CommandLedgerConfig::default()
        })
        .expect("cfg");
        lww.enqueue_batch(make_pair()).expect("batch");
        let r_lww = lww
            .commit_barrier(StageBarrier::FixedSimulation)
            .expect("commit");
        assert_eq!(r_lww.applied_commands.len(), 1);
        assert_eq!(r_lww.applied_commands[0].command.key.issuer_id, "script");
        assert_eq!(
            r_lww.dropped_commands[0].outcome,
            CommandOutcome::Superseded
        );

        let mut fww = CommandLedger::new(CommandLedgerConfig {
            conflict_policy: CommandConflictPolicy::FirstWriterWins,
            ..CommandLedgerConfig::default()
        })
        .expect("cfg");
        fww.enqueue_batch(make_pair()).expect("batch");
        let r_fww = fww
            .commit_barrier(StageBarrier::FixedSimulation)
            .expect("commit");
        assert_eq!(r_fww.applied_commands.len(), 1);
        assert_eq!(r_fww.applied_commands[0].command.key.issuer_id, "physics");
        assert_eq!(
            r_fww.dropped_commands[0].outcome,
            CommandOutcome::DroppedByFirstWriter
        );

        let mut dd = CommandLedger::new(CommandLedgerConfig {
            conflict_policy: CommandConflictPolicy::DestroyDominates,
            ..CommandLedgerConfig::default()
        })
        .expect("cfg");
        dd.enqueue(make_attr_cmd(
            StageBarrier::FixedSimulation,
            -10,
            "script",
            1,
            42,
            "hp",
            99,
        ))
        .expect("attr");
        dd.enqueue(make_destroy_cmd(
            StageBarrier::FixedSimulation,
            10,
            "physics",
            2,
            42,
        ))
        .expect("destroy");
        let r_dd = dd
            .commit_barrier(StageBarrier::FixedSimulation)
            .expect("commit");
        assert_eq!(r_dd.applied_commands.len(), 1);
        assert!(r_dd.applied_commands[0].command.operation.is_destroy());
        assert_eq!(
            r_dd.dropped_commands[0].outcome,
            CommandOutcome::DroppedByDestroy
        );

        let mut rej = CommandLedger::new(CommandLedgerConfig {
            conflict_policy: CommandConflictPolicy::RejectConflict,
            ..CommandLedgerConfig::default()
        })
        .expect("cfg");
        rej.enqueue_batch(make_pair()).expect("batch");
        let before_hash = rej.state_hash();
        let err = rej
            .commit_barrier(StageBarrier::FixedSimulation)
            .expect_err("must reject conflict");
        assert!(matches!(err, CommandLedgerError::ConflictRejected(_)));
        assert_eq!(rej.state_hash(), before_hash);
        assert_eq!(rej.pending_len(), 2);
    }

    #[test]
    fn tx_rollback_and_pie_participant_leave_zero_residual_state() {
        let mut ledger = CommandLedger::with_default_config();
        let baseline = ledger.state_hash();
        ledger.capture_pie_snapshot();

        ledger.begin_tx().expect("begin tx");
        ledger
            .enqueue(make_attr_cmd(
                StageBarrier::PreSimulation,
                0,
                "ai",
                1,
                7,
                "stamina",
                10,
            ))
            .expect("enqueue in tx");
        assert_ne!(ledger.state_hash(), baseline);
        ledger.rollback_tx().expect("rollback tx");
        assert_eq!(ledger.state_hash(), baseline);
        assert_eq!(ledger.pending_len(), 0);

        ledger.begin_tx().expect("tx 1");
        ledger
            .enqueue(make_attr_cmd(
                StageBarrier::PreSimulation,
                0,
                "ai",
                1,
                7,
                "stamina",
                20,
            ))
            .expect("enqueue");
        ledger.commit_tx().expect("commit tx");
        let _ = ledger
            .commit_barrier(StageBarrier::PreSimulation)
            .expect("commit barrier");
        ledger.begin_tx().expect("uncommitted tx during pie");
        assert_ne!(ledger.state_hash(), baseline);

        ledger.reset_pie_state();
        ledger.restore_pie_snapshot();
        assert_eq!(ledger.participant_name(), "command_ledger");
        assert_eq!(ledger.state_hash(), baseline);
        assert_eq!(ledger.pending_len(), 0);
        assert_eq!(ledger.tx_depth(), 0);
        assert!(ledger.audit_history().is_empty());
    }
}

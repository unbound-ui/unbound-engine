use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::InputRuntime;
use crate::action_map::{
    ActionBinding, ActionKind, ActionMap, BindingConflict, BindingPatch, BindingSource,
    DigitalBinding, InputContext, InputContextId, InputContextStack, PhysicalInput,
};
use crate::error::InputError;
use crate::remap_profile::RemapProfile;
use crate::replay_mod_fingerprint::format_digest_hex_32;
use crate::types::{ActionId, InputSourceKind};

pub const DEFAULT_REMAP_AUDIT_CAPACITY: usize = 256;

const DOMAIN_CONTEXT_ARBITER: &[u8] = b"unbound-engine-input::remapping_solver::arbiter::v1";
const DOMAIN_ARBITRATION_RESULT: &[u8] = b"unbound-engine-input::remapping_solver::arbitration::v1";
const DOMAIN_CONFLICT_REPORT: &[u8] = b"unbound-engine-input::remapping_solver::report::v1";
const DOMAIN_SOLVER_STATE: &[u8] = b"unbound-engine-input::remapping_solver::state::v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RemapConflictPolicy {
    RejectOnConflict,
    SwapSameContext,
    ClearConflicting,
    AllowWithWarning,
}

impl RemapConflictPolicy {
    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::RejectOnConflict => 0,
            Self::SwapSameContext => 1,
            Self::ClearConflicting => 2,
            Self::AllowWithWarning => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConflictSeverity {
    Info,
    Warning,
    Error,
}

impl ConflictSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RemapConflictKind {
    IntraContextDeviceConflict,
    CrossContextInputOverlap,
    ModalBlockedShadow,
    ConsumedInputShadow,
    ActionOverrideShadow,
    MixedDeviceCompositeSource,
}

impl RemapConflictKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntraContextDeviceConflict => "intra_context_device_conflict",
            Self::CrossContextInputOverlap => "cross_context_input_overlap",
            Self::ModalBlockedShadow => "modal_blocked_shadow",
            Self::ConsumedInputShadow => "consumed_input_shadow",
            Self::ActionOverrideShadow => "action_override_shadow",
            Self::MixedDeviceCompositeSource => "mixed_device_composite_source",
        }
    }

    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::IntraContextDeviceConflict => 0,
            Self::CrossContextInputOverlap => 1,
            Self::ModalBlockedShadow => 2,
            Self::ConsumedInputShadow => 3,
            Self::ActionOverrideShadow => 4,
            Self::MixedDeviceCompositeSource => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShadowReason {
    DisabledContext,
    BlockedByModalContext,
    ConsumedByHigherContext,
    ActionClaimedByHigherContext,
}

impl ShadowReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisabledContext => "disabled_context",
            Self::BlockedByModalContext => "blocked_by_modal_context",
            Self::ConsumedByHigherContext => "consumed_by_higher_context",
            Self::ActionClaimedByHigherContext => "action_claimed_by_higher_context",
        }
    }

    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::DisabledContext => 0,
            Self::BlockedByModalContext => 1,
            Self::ConsumedByHigherContext => 2,
            Self::ActionClaimedByHigherContext => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConflictResolutionSuggestion {
    SwapWithExisting {
        context_id: InputContextId,
        action: ActionId,
        slot: usize,
    },
    UnbindConflicting {
        context_id: InputContextId,
        action: ActionId,
        slot: usize,
    },
    SplitToSeparateDevice {
        recommended_device: InputSourceKind,
    },
    KeepScopedToHigherPriorityContext {
        dominant_context: InputContextId,
    },
}

impl ConflictResolutionSuggestion {
    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::SwapWithExisting {
                context_id,
                action,
                slot,
            } => {
                hasher.write_bytes(&[0]);
                hasher.write_u32(context_id.0);
                hasher.write_u32(action.0);
                hasher.write_u64(slot as u64);
            }
            Self::UnbindConflicting {
                context_id,
                action,
                slot,
            } => {
                hasher.write_bytes(&[1]);
                hasher.write_u32(context_id.0);
                hasher.write_u32(action.0);
                hasher.write_u64(slot as u64);
            }
            Self::SplitToSeparateDevice { recommended_device } => {
                hasher.write_bytes(&[2, input_source_kind_to_u8(recommended_device)]);
            }
            Self::KeepScopedToHigherPriorityContext { dominant_context } => {
                hasher.write_bytes(&[3]);
                hasher.write_u32(dominant_context.0);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RemapAuditAction {
    ContextPushed {
        context_id: InputContextId,
        consume_shared_inputs: bool,
    },
    ContextPopped {
        context_id: InputContextId,
    },
    ContextRemoved {
        context_id: InputContextId,
    },
    ContextEnabledChanged {
        context_id: InputContextId,
        enabled: bool,
    },
    ActionRebound {
        context_id: InputContextId,
        action: ActionId,
        slot: usize,
        policy: RemapConflictPolicy,
        conflicts_detected: usize,
    },
    ActionUnbound {
        context_id: InputContextId,
        action: ActionId,
        slot: usize,
    },
    BatchApplied {
        count: usize,
        policy: RemapConflictPolicy,
    },
    DefaultsRestored {
        scope_context: Option<InputContextId>,
        scope_device: Option<InputSourceKind>,
    },
    PieStateReset,
}

impl RemapAuditAction {
    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::ContextPushed {
                context_id,
                consume_shared_inputs,
            } => {
                hasher.write_bytes(&[0]);
                hasher.write_u32(context_id.0);
                hasher.write_bool(consume_shared_inputs);
            }
            Self::ContextPopped { context_id } => {
                hasher.write_bytes(&[1]);
                hasher.write_u32(context_id.0);
            }
            Self::ContextRemoved { context_id } => {
                hasher.write_bytes(&[2]);
                hasher.write_u32(context_id.0);
            }
            Self::ContextEnabledChanged {
                context_id,
                enabled,
            } => {
                hasher.write_bytes(&[3]);
                hasher.write_u32(context_id.0);
                hasher.write_bool(enabled);
            }
            Self::ActionRebound {
                context_id,
                action,
                slot,
                policy,
                conflicts_detected,
            } => {
                hasher.write_bytes(&[4, policy.to_u8()]);
                hasher.write_u32(context_id.0);
                hasher.write_u32(action.0);
                hasher.write_u64(slot as u64);
                hasher.write_u64(conflicts_detected as u64);
            }
            Self::ActionUnbound {
                context_id,
                action,
                slot,
            } => {
                hasher.write_bytes(&[5]);
                hasher.write_u32(context_id.0);
                hasher.write_u32(action.0);
                hasher.write_u64(slot as u64);
            }
            Self::BatchApplied { count, policy } => {
                hasher.write_bytes(&[6, policy.to_u8()]);
                hasher.write_u64(count as u64);
            }
            Self::DefaultsRestored {
                scope_context,
                scope_device,
            } => {
                hasher.write_bytes(&[7]);
                match scope_context {
                    None => hasher.write_bytes(&[0]),
                    Some(id) => {
                        hasher.write_bytes(&[1]);
                        hasher.write_u32(id.0);
                    }
                }
                match scope_device {
                    None => hasher.write_bytes(&[0]),
                    Some(dev) => hasher.write_bytes(&[1, input_source_kind_to_u8(dev)]),
                }
            }
            Self::PieStateReset => {
                hasher.write_bytes(&[8]);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemapAuditEntry {
    pub sequence: u64,
    pub action: RemapAuditAction,
    pub state_digest: [u8; 32],
}

impl RemapAuditEntry {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.sequence);
        self.action.write_blake3(hasher);
        hasher.write_bytes(&self.state_digest);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ContextStackEntry {
    pub context_id: InputContextId,
    pub consume_shared_inputs: bool,
    pub enabled: bool,
    pub push_order: u64,
}

impl ContextStackEntry {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.context_id.0);
        hasher.write_bool(self.consume_shared_inputs);
        hasher.write_bool(self.enabled);
        hasher.write_u64(self.push_order);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ArbitratedBinding {
    pub context_id: InputContextId,
    pub context_name: String,
    pub priority: i32,
    pub push_order: u64,
    pub blocks_lower_contexts: bool,
    pub consume_shared_inputs: bool,
    pub action: ActionId,
    pub kind: ActionKind,
    pub slot: usize,
    pub source: BindingSource,
    pub device: InputSourceKind,
}

impl ArbitratedBinding {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.context_id.0);
        hasher.write_str(&self.context_name);
        hasher.write_i32(self.priority);
        hasher.write_u64(self.push_order);
        hasher.write_bool(self.blocks_lower_contexts);
        hasher.write_bool(self.consume_shared_inputs);
        hasher.write_u32(self.action.0);
        hasher.write_bytes(&[action_kind_to_u8(self.kind)]);
        hasher.write_u64(self.slot as u64);
        write_binding_source_blake3(self.source, hasher);
        hasher.write_bytes(&[input_source_kind_to_u8(self.device)]);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ShadowedBinding {
    pub reason: ShadowReason,
    pub physical_input: Option<PhysicalInput>,
    pub dominant_context: Option<InputContextId>,
    pub dominant_action: Option<ActionId>,
    pub shadowed: ArbitratedBinding,
}

impl ShadowedBinding {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[self.reason.to_u8()]);
        write_opt_physical_input_blake3(self.physical_input, hasher);
        match self.dominant_context {
            None => hasher.write_bytes(&[0]),
            Some(ctx_id) => {
                hasher.write_bytes(&[1]);
                hasher.write_u32(ctx_id.0);
            }
        }
        match self.dominant_action {
            None => hasher.write_bytes(&[0]),
            Some(action) => {
                hasher.write_bytes(&[1]);
                hasher.write_u32(action.0);
            }
        }
        self.shadowed.write_blake3(hasher);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextArbitrationResult {
    pub evaluated_order: Vec<InputContextId>,
    pub active_contexts: Vec<InputContextId>,
    pub disabled_contexts: BTreeSet<InputContextId>,
    pub blocked_contexts: BTreeMap<InputContextId, InputContextId>,
    pub winning_by_input: BTreeMap<PhysicalInput, Vec<ArbitratedBinding>>,
    pub winning_by_action: BTreeMap<ActionId, Vec<ArbitratedBinding>>,
    pub shadowed_bindings: Vec<ShadowedBinding>,
    pub arbitration_hash: [u8; 32],
}

impl ContextArbitrationResult {
    #[must_use]
    pub fn is_context_blocked(&self, context_id: InputContextId) -> bool {
        self.blocked_contexts.contains_key(&context_id)
    }

    #[must_use]
    pub fn blocking_context(&self, context_id: InputContextId) -> Option<InputContextId> {
        self.blocked_contexts.get(&context_id).copied()
    }

    #[must_use]
    pub fn winners_for_input(&self, input: PhysicalInput) -> &[ArbitratedBinding] {
        self.winning_by_input.get(&input).map_or(&[], Vec::as_slice)
    }

    #[must_use]
    pub fn winners_for_action(&self, action: ActionId) -> &[ArbitratedBinding] {
        self.winning_by_action
            .get(&action)
            .map_or(&[], Vec::as_slice)
    }

    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.arbitration_hash
    }

    #[must_use]
    pub fn digest_hex(&self) -> String {
        format_digest_hex_32(&self.arbitration_hash)
    }

    fn compute_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(DOMAIN_ARBITRATION_RESULT);
        hasher.write_u64(self.evaluated_order.len() as u64);
        for id in &self.evaluated_order {
            hasher.write_u32(id.0);
        }
        hasher.write_u64(self.active_contexts.len() as u64);
        for id in &self.active_contexts {
            hasher.write_u32(id.0);
        }
        hasher.write_u64(self.disabled_contexts.len() as u64);
        for id in &self.disabled_contexts {
            hasher.write_u32(id.0);
        }
        hasher.write_u64(self.blocked_contexts.len() as u64);
        for (blocked, blocker) in &self.blocked_contexts {
            hasher.write_u32(blocked.0);
            hasher.write_u32(blocker.0);
        }
        hasher.write_u64(self.winning_by_input.len() as u64);
        for (phys, winners) in &self.winning_by_input {
            write_physical_input_blake3(*phys, &mut hasher);
            hasher.write_u64(winners.len() as u64);
            for winner in winners {
                winner.write_blake3(&mut hasher);
            }
        }
        hasher.write_u64(self.winning_by_action.len() as u64);
        for (action, winners) in &self.winning_by_action {
            hasher.write_u32(action.0);
            hasher.write_u64(winners.len() as u64);
            for winner in winners {
                winner.write_blake3(&mut hasher);
            }
        }
        hasher.write_u64(self.shadowed_bindings.len() as u64);
        for shadowed in &self.shadowed_bindings {
            shadowed.write_blake3(&mut hasher);
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextStackArbiter {
    entries: Vec<ContextStackEntry>,
    next_push_order: u64,
    swallowed_digital: BTreeSet<DigitalBinding>,
}

impl ContextStackArbiter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn from_input_context_stack(stack: &InputContextStack) -> Self {
        let mut arbiter = Self::new();
        for &id in stack.active_ids() {
            arbiter.push(id);
        }
        arbiter
    }

    pub fn push(&mut self, context_id: InputContextId) -> u64 {
        self.push_with_options(context_id, false, true)
    }

    pub fn push_consuming(&mut self, context_id: InputContextId) -> u64 {
        self.push_with_options(context_id, true, true)
    }

    pub fn push_with_options(
        &mut self,
        context_id: InputContextId,
        consume_shared_inputs: bool,
        enabled: bool,
    ) -> u64 {
        self.entries.retain(|entry| entry.context_id != context_id);
        let order = self.next_push_order;
        self.next_push_order = self.next_push_order.saturating_add(1);
        self.entries.push(ContextStackEntry {
            context_id,
            consume_shared_inputs,
            enabled,
            push_order: order,
        });
        order
    }

    pub fn pop(&mut self) -> Option<ContextStackEntry> {
        self.entries.pop()
    }

    pub fn pop_swallowing_bound_keys(
        &mut self,
        action_map: &ActionMap,
    ) -> Option<ContextStackEntry> {
        let popped = self.entries.pop()?;
        if let Some(ctx) = action_map.context(popped.context_id) {
            for binding in &ctx.bindings {
                for phys in binding.source.physical_inputs() {
                    if let PhysicalInput::Digital(digital) = phys {
                        self.swallowed_digital.insert(digital);
                    }
                }
            }
        }
        Some(popped)
    }

    pub fn remove(&mut self, context_id: InputContextId) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.context_id != context_id);
        self.entries.len() != before
    }

    pub fn set_enabled(&mut self, context_id: InputContextId, enabled: bool) -> bool {
        for entry in &mut self.entries {
            if entry.context_id == context_id {
                let changed = entry.enabled != enabled;
                entry.enabled = enabled;
                return changed;
            }
        }
        false
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.swallowed_digital.clear();
    }

    #[must_use]
    pub fn depth(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn is_active(&self, context_id: InputContextId) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.context_id == context_id)
    }

    #[must_use]
    pub fn is_enabled(&self, context_id: InputContextId) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.context_id == context_id && entry.enabled)
    }

    #[must_use]
    pub fn entries(&self) -> &[ContextStackEntry] {
        &self.entries
    }

    pub fn swallow_digital(&mut self, binding: DigitalBinding) {
        self.swallowed_digital.insert(binding);
    }

    pub fn release_swallow(&mut self, binding: DigitalBinding) -> bool {
        self.swallowed_digital.remove(&binding)
    }

    #[must_use]
    pub fn is_swallowed(&self, binding: DigitalBinding) -> bool {
        self.swallowed_digital.contains(&binding)
    }

    pub fn clear_swallowed(&mut self) {
        self.swallowed_digital.clear();
    }

    #[must_use]
    pub const fn swallowed_digital(&self) -> &BTreeSet<DigitalBinding> {
        &self.swallowed_digital
    }

    #[must_use]
    pub fn to_input_context_stack(&self) -> InputContextStack {
        let mut stack = InputContextStack::new();
        for entry in &self.entries {
            if entry.enabled {
                stack.push(entry.context_id);
            }
        }
        for &digital in &self.swallowed_digital {
            stack.swallow_until_released(digital);
        }
        stack
    }

    #[must_use]
    pub fn arbitrate(&self, action_map: &ActionMap) -> ContextArbitrationResult {
        let mut result = ContextArbitrationResult::default();
        let mut ranked: Vec<(i32, u64, InputContextId, ContextStackEntry, &InputContext)> =
            Vec::new();

        for &entry in &self.entries {
            let Some(ctx) = action_map.context(entry.context_id) else {
                continue;
            };
            if !entry.enabled {
                result.disabled_contexts.insert(entry.context_id);
                let refs = build_arbitrated_bindings(ctx, entry);
                for (binding, _) in refs {
                    result.shadowed_bindings.push(ShadowedBinding {
                        reason: ShadowReason::DisabledContext,
                        physical_input: None,
                        dominant_context: None,
                        dominant_action: None,
                        shadowed: binding,
                    });
                }
                continue;
            }
            ranked.push((ctx.priority, entry.push_order, entry.context_id, entry, ctx));
        }

        ranked.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        let mut modal_blocker: Option<InputContextId> = None;
        let mut consumed_inputs: BTreeMap<PhysicalInput, (InputContextId, ActionId)> =
            BTreeMap::new();
        let mut claimed_actions: BTreeMap<ActionId, InputContextId> = BTreeMap::new();

        for (_, _, ctx_id, entry, ctx) in &ranked {
            result.evaluated_order.push(*ctx_id);
            let refs = build_arbitrated_bindings(ctx, *entry);

            if let Some(blocker_id) = modal_blocker {
                result.blocked_contexts.insert(*ctx_id, blocker_id);
                for (binding, _) in refs {
                    result.shadowed_bindings.push(ShadowedBinding {
                        reason: ShadowReason::BlockedByModalContext,
                        physical_input: None,
                        dominant_context: Some(blocker_id),
                        dominant_action: None,
                        shadowed: binding,
                    });
                }
                continue;
            }

            result.active_contexts.push(*ctx_id);
            let mut newly_claimed_actions: Vec<ActionId> = Vec::new();
            let mut newly_consumed_inputs: Vec<(PhysicalInput, ActionId)> = Vec::new();

            for (binding, inputs) in refs {
                if let Some(&dominant_ctx) = claimed_actions.get(&binding.action)
                    && dominant_ctx != *ctx_id
                {
                    result.shadowed_bindings.push(ShadowedBinding {
                        reason: ShadowReason::ActionClaimedByHigherContext,
                        physical_input: None,
                        dominant_context: Some(dominant_ctx),
                        dominant_action: Some(binding.action),
                        shadowed: binding,
                    });
                    continue;
                }

                let mut shadowed_by_consume: Option<(PhysicalInput, InputContextId, ActionId)> =
                    None;
                for &phys in &inputs {
                    if let Some(&(dominant_ctx, dominant_action)) = consumed_inputs.get(&phys)
                        && dominant_ctx != *ctx_id
                    {
                        shadowed_by_consume = Some((phys, dominant_ctx, dominant_action));
                        break;
                    }
                }

                if let Some((phys, dominant_ctx, dominant_action)) = shadowed_by_consume {
                    result.shadowed_bindings.push(ShadowedBinding {
                        reason: ShadowReason::ConsumedByHigherContext,
                        physical_input: Some(phys),
                        dominant_context: Some(dominant_ctx),
                        dominant_action: Some(dominant_action),
                        shadowed: binding,
                    });
                    continue;
                }

                newly_claimed_actions.push(binding.action);
                if entry.consume_shared_inputs {
                    for &phys in &inputs {
                        newly_consumed_inputs.push((phys, binding.action));
                    }
                }

                for &phys in &inputs {
                    result
                        .winning_by_input
                        .entry(phys)
                        .or_default()
                        .push(binding.clone());
                }
                result
                    .winning_by_action
                    .entry(binding.action)
                    .or_default()
                    .push(binding);
            }

            for action in newly_claimed_actions {
                claimed_actions.entry(action).or_insert(*ctx_id);
            }
            for (phys, action) in newly_consumed_inputs {
                consumed_inputs.entry(phys).or_insert((*ctx_id, action));
            }

            if ctx.blocks_lower_contexts {
                modal_blocker = Some(*ctx_id);
            }
        }

        for winners in result.winning_by_input.values_mut() {
            winners.sort();
            winners.dedup();
        }
        for winners in result.winning_by_action.values_mut() {
            winners.sort();
            winners.dedup();
        }
        result.shadowed_bindings.sort();
        result.shadowed_bindings.dedup();
        result.arbitration_hash = result.compute_hash();
        result
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(DOMAIN_CONTEXT_ARBITER);
        hasher.write_u64(self.next_push_order);
        hasher.write_u64(self.entries.len() as u64);
        for entry in &self.entries {
            entry.write_blake3(hasher);
        }
        hasher.write_u64(self.swallowed_digital.len() as u64);
        for &digital in &self.swallowed_digital {
            write_digital_binding_blake3(digital, hasher);
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        format_digest_hex_32(&self.state_hash())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RemapConflictDiagnostic {
    pub kind: RemapConflictKind,
    pub severity: ConflictSeverity,
    pub device: Option<InputSourceKind>,
    pub physical_input: Option<PhysicalInput>,
    pub primary: ArbitratedBinding,
    pub secondary: Option<ArbitratedBinding>,
    pub suggestions: Vec<ConflictResolutionSuggestion>,
}

impl RemapConflictDiagnostic {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[self.kind.to_u8(), self.severity.to_u8()]);
        match self.device {
            None => hasher.write_bytes(&[0]),
            Some(dev) => hasher.write_bytes(&[1, input_source_kind_to_u8(dev)]),
        }
        write_opt_physical_input_blake3(self.physical_input, hasher);
        self.primary.write_blake3(hasher);
        match &self.secondary {
            None => hasher.write_bytes(&[0]),
            Some(sec) => {
                hasher.write_bytes(&[1]);
                sec.write_blake3(hasher);
            }
        }
        hasher.write_u64(self.suggestions.len() as u64);
        for &suggestion in &self.suggestions {
            suggestion.write_blake3(hasher);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConflictSolverReport {
    pub arbitration: ContextArbitrationResult,
    pub diagnostics: Vec<RemapConflictDiagnostic>,
    pub report_hash: [u8; 32],
}

impl ConflictSolverReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.diagnostics.is_empty()
    }

    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|diag| diag.severity == ConflictSeverity::Error)
    }

    #[must_use]
    pub fn error_count(&self) -> usize {
        self.count_by_severity(ConflictSeverity::Error)
    }

    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.count_by_severity(ConflictSeverity::Warning)
    }

    #[must_use]
    pub fn info_count(&self) -> usize {
        self.count_by_severity(ConflictSeverity::Info)
    }

    #[must_use]
    pub fn count_by_severity(&self, severity: ConflictSeverity) -> usize {
        self.diagnostics
            .iter()
            .filter(|diag| diag.severity == severity)
            .count()
    }

    #[must_use]
    pub fn diagnostics_by_kind(&self, kind: RemapConflictKind) -> Vec<&RemapConflictDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|diag| diag.kind == kind)
            .collect()
    }

    #[must_use]
    pub fn diagnostics_for_device(&self, device: InputSourceKind) -> Vec<&RemapConflictDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|diag| diag.device == Some(device))
            .collect()
    }

    #[must_use]
    pub fn diagnostics_for_input(&self, input: PhysicalInput) -> Vec<&RemapConflictDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|diag| diag.physical_input == Some(input))
            .collect()
    }

    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.report_hash
    }

    #[must_use]
    pub fn digest_hex(&self) -> String {
        format_digest_hex_32(&self.report_hash)
    }

    fn compute_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(DOMAIN_CONFLICT_REPORT);
        hasher.write_bytes(&self.arbitration.arbitration_hash);
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            diag.write_blake3(&mut hasher);
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemapRequest {
    pub context_id: InputContextId,
    pub action: ActionId,
    pub kind: ActionKind,
    pub slot: usize,
    pub new_source: BindingSource,
}

impl RemapRequest {
    #[must_use]
    pub const fn new(
        context_id: InputContextId,
        action: ActionId,
        kind: ActionKind,
        slot: usize,
        new_source: BindingSource,
    ) -> Self {
        Self {
            context_id,
            action,
            kind,
            slot,
            new_source,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebindSimulationReport {
    pub request: RemapRequest,
    pub direct_conflicts: Vec<BindingConflict>,
    pub mixed_device_composite: bool,
    pub can_swap_cleanly: bool,
    pub candidate_report: ConflictSolverReport,
    pub suggestions: Vec<ConflictResolutionSuggestion>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebindOutcome {
    pub applied: bool,
    pub policy: RemapConflictPolicy,
    pub resolved_conflicts: Vec<BindingConflict>,
    pub swapped_with: Option<BindingConflict>,
    pub post_report: ConflictSolverReport,
    pub state_hash: [u8; 32],
}

type IndexedArbitratedBinding = (ArbitratedBinding, Vec<PhysicalInput>);
type EvaluatedContextBindings = (InputContextId, Vec<IndexedArbitratedBinding>);

#[derive(Debug, Clone, Copy, Default)]
pub struct InputConflictSolver;

impl InputConflictSolver {
    #[must_use]
    pub fn has_mixed_device_composite(source: BindingSource) -> bool {
        let inputs = source.physical_inputs();
        if inputs.len() <= 1 {
            return false;
        }
        let first = inputs[0].device_kind();
        inputs.iter().any(|phys| phys.device_kind() != first)
    }

    #[must_use]
    pub fn solve(action_map: &ActionMap, arbiter: &ContextStackArbiter) -> ConflictSolverReport {
        let arbitration = arbiter.arbitrate(action_map);
        let mut diagnostics: BTreeSet<RemapConflictDiagnostic> = BTreeSet::new();

        let entry_by_id: BTreeMap<InputContextId, ContextStackEntry> = arbiter
            .entries()
            .iter()
            .copied()
            .map(|entry| (entry.context_id, entry))
            .collect();

        let mut evaluated_bindings: Vec<EvaluatedContextBindings> =
            Vec::with_capacity(arbitration.evaluated_order.len());

        for &ctx_id in &arbitration.evaluated_order {
            let Some(ctx) = action_map.context(ctx_id) else {
                continue;
            };
            let Some(&entry) = entry_by_id.get(&ctx_id) else {
                continue;
            };
            let bindings = build_arbitrated_bindings(ctx, entry);

            for (binding, _) in &bindings {
                if Self::has_mixed_device_composite(binding.source) {
                    diagnostics.insert(RemapConflictDiagnostic {
                        kind: RemapConflictKind::MixedDeviceCompositeSource,
                        severity: ConflictSeverity::Error,
                        device: None,
                        physical_input: None,
                        primary: binding.clone(),
                        secondary: None,
                        suggestions: vec![
                            ConflictResolutionSuggestion::SplitToSeparateDevice {
                                recommended_device: InputSourceKind::KeyboardMouse,
                            },
                            ConflictResolutionSuggestion::SplitToSeparateDevice {
                                recommended_device: InputSourceKind::Gamepad,
                            },
                        ],
                    });
                }
            }

            for i in 0..bindings.len() {
                for j in (i + 1)..bindings.len() {
                    let (ref_a, inputs_a) = &bindings[i];
                    let (ref_b, inputs_b) = &bindings[j];
                    for &phys in inputs_a {
                        if inputs_b.binary_search(&phys).is_ok() {
                            let (primary, secondary) = if ref_a <= ref_b {
                                (ref_a.clone(), ref_b.clone())
                            } else {
                                (ref_b.clone(), ref_a.clone())
                            };
                            let other_device = opposite_device_kind(phys.device_kind());
                            diagnostics.insert(RemapConflictDiagnostic {
                                kind: RemapConflictKind::IntraContextDeviceConflict,
                                severity: ConflictSeverity::Error,
                                device: Some(phys.device_kind()),
                                physical_input: Some(phys),
                                primary: primary.clone(),
                                secondary: Some(secondary.clone()),
                                suggestions: vec![
                                    ConflictResolutionSuggestion::SwapWithExisting {
                                        context_id: secondary.context_id,
                                        action: secondary.action,
                                        slot: secondary.slot,
                                    },
                                    ConflictResolutionSuggestion::UnbindConflicting {
                                        context_id: secondary.context_id,
                                        action: secondary.action,
                                        slot: secondary.slot,
                                    },
                                    ConflictResolutionSuggestion::SplitToSeparateDevice {
                                        recommended_device: other_device,
                                    },
                                ],
                            });
                        }
                    }
                }
            }

            evaluated_bindings.push((ctx_id, bindings));
        }

        let active_set: BTreeSet<InputContextId> =
            arbitration.active_contexts.iter().copied().collect();

        for hi_idx in 0..evaluated_bindings.len() {
            let (hi_id, hi_bindings) = &evaluated_bindings[hi_idx];
            let hi_active = active_set.contains(hi_id);
            let hi_entry = entry_by_id.get(hi_id).copied();
            let hi_consumes = hi_entry.is_some_and(|e| e.consume_shared_inputs);

            for (lo_id, lo_bindings) in evaluated_bindings.iter().skip(hi_idx + 1) {
                let lo_active = active_set.contains(lo_id);
                let hi_blocks_lo = arbitration.blocked_contexts.get(lo_id) == Some(hi_id);

                for (ref_hi, inputs_hi) in hi_bindings {
                    for (ref_lo, inputs_lo) in lo_bindings {
                        let mut shared_inputs = Vec::new();
                        for &phys in inputs_hi {
                            if inputs_lo.binary_search(&phys).is_ok() {
                                shared_inputs.push(phys);
                            }
                        }

                        if hi_blocks_lo {
                            for phys in shared_inputs {
                                diagnostics.insert(RemapConflictDiagnostic {
                                    kind: RemapConflictKind::ModalBlockedShadow,
                                    severity: ConflictSeverity::Info,
                                    device: Some(phys.device_kind()),
                                    physical_input: Some(phys),
                                    primary: ref_hi.clone(),
                                    secondary: Some(ref_lo.clone()),
                                    suggestions: vec![
                                        ConflictResolutionSuggestion::KeepScopedToHigherPriorityContext {
                                            dominant_context: *hi_id,
                                        },
                                    ],
                                });
                            }
                        } else if hi_active && lo_active {
                            if !shared_inputs.is_empty() {
                                let (kind, severity) = if ref_hi.action == ref_lo.action {
                                    (
                                        RemapConflictKind::ActionOverrideShadow,
                                        ConflictSeverity::Info,
                                    )
                                } else if hi_consumes {
                                    (
                                        RemapConflictKind::ConsumedInputShadow,
                                        ConflictSeverity::Info,
                                    )
                                } else {
                                    (
                                        RemapConflictKind::CrossContextInputOverlap,
                                        ConflictSeverity::Warning,
                                    )
                                };
                                for phys in shared_inputs {
                                    diagnostics.insert(RemapConflictDiagnostic {
                                        kind,
                                        severity,
                                        device: Some(phys.device_kind()),
                                        physical_input: Some(phys),
                                        primary: ref_hi.clone(),
                                        secondary: Some(ref_lo.clone()),
                                        suggestions: vec![
                                            ConflictResolutionSuggestion::KeepScopedToHigherPriorityContext {
                                                dominant_context: *hi_id,
                                            },
                                            ConflictResolutionSuggestion::SplitToSeparateDevice {
                                                recommended_device: opposite_device_kind(
                                                    phys.device_kind(),
                                                ),
                                            },
                                        ],
                                    });
                                }
                            } else if ref_hi.action == ref_lo.action {
                                diagnostics.insert(RemapConflictDiagnostic {
                                    kind: RemapConflictKind::ActionOverrideShadow,
                                    severity: ConflictSeverity::Info,
                                    device: Some(ref_hi.device),
                                    physical_input: None,
                                    primary: ref_hi.clone(),
                                    secondary: Some(ref_lo.clone()),
                                    suggestions: vec![
                                        ConflictResolutionSuggestion::KeepScopedToHigherPriorityContext {
                                            dominant_context: *hi_id,
                                        },
                                    ],
                                });
                            }
                        }
                    }
                }
            }
        }

        let mut report = ConflictSolverReport {
            arbitration,
            diagnostics: diagnostics.into_iter().collect(),
            report_hash: [0u8; 32],
        };
        report.report_hash = report.compute_hash();
        report
    }

    #[must_use]
    pub fn solve_for_context_stack(
        action_map: &ActionMap,
        stack: &InputContextStack,
    ) -> ConflictSolverReport {
        let arbiter = ContextStackArbiter::from_input_context_stack(stack);
        Self::solve(action_map, &arbiter)
    }

    #[must_use]
    pub fn solve_all_contexts(action_map: &ActionMap) -> ConflictSolverReport {
        let mut arbiter = ContextStackArbiter::new();
        for &ctx_id in action_map.contexts().keys() {
            arbiter.push(ctx_id);
        }
        Self::solve(action_map, &arbiter)
    }

    pub fn simulate_rebind(
        action_map: &ActionMap,
        arbiter: &ContextStackArbiter,
        request: RemapRequest,
    ) -> Result<RebindSimulationReport, InputError> {
        if action_map.context(request.context_id).is_none() {
            return Err(InputError::ContextNotFound(request.context_id));
        }
        let direct_conflicts = action_map.detect_rebind_conflicts(
            request.context_id,
            request.action,
            request.slot,
            request.new_source,
        );
        let mixed_device_composite = Self::has_mixed_device_composite(request.new_source);

        let mut swap_candidate = action_map.clone();
        let can_swap_cleanly = !mixed_device_composite
            && swap_candidate
                .rebind_action_swap(
                    request.context_id,
                    request.action,
                    request.kind,
                    request.slot,
                    request.new_source,
                )
                .is_ok();

        let mut candidate_map = action_map.clone();
        let _ = candidate_map.rebind_action_force(
            request.context_id,
            request.action,
            request.kind,
            request.slot,
            request.new_source,
        )?;
        let candidate_report = Self::solve(&candidate_map, arbiter);

        let mut suggestions: BTreeSet<ConflictResolutionSuggestion> = BTreeSet::new();
        if mixed_device_composite {
            suggestions.insert(ConflictResolutionSuggestion::SplitToSeparateDevice {
                recommended_device: InputSourceKind::KeyboardMouse,
            });
            suggestions.insert(ConflictResolutionSuggestion::SplitToSeparateDevice {
                recommended_device: InputSourceKind::Gamepad,
            });
        }
        for conflict in &direct_conflicts {
            if can_swap_cleanly {
                suggestions.insert(ConflictResolutionSuggestion::SwapWithExisting {
                    context_id: conflict.context_id,
                    action: conflict.existing_action,
                    slot: conflict.existing_slot,
                });
            }
            suggestions.insert(ConflictResolutionSuggestion::UnbindConflicting {
                context_id: conflict.context_id,
                action: conflict.existing_action,
                slot: conflict.existing_slot,
            });
        }

        Ok(RebindSimulationReport {
            request,
            direct_conflicts,
            mixed_device_composite,
            can_swap_cleanly,
            candidate_report,
            suggestions: suggestions.into_iter().collect(),
        })
    }
}

#[derive(Debug, Clone)]
struct RemappingSolverPieSnapshot {
    defaults: ActionMap,
    active: ActionMap,
    overrides: BindingPatch,
    arbiter: ContextStackArbiter,
    audit_log: Vec<RemapAuditEntry>,
    next_audit_sequence: u64,
}

#[derive(Debug, Clone)]
pub struct InputRemappingSolver {
    defaults: ActionMap,
    active: ActionMap,
    overrides: BindingPatch,
    arbiter: ContextStackArbiter,
    audit_log: Vec<RemapAuditEntry>,
    audit_capacity: usize,
    next_audit_sequence: u64,
    pie_snapshot: Option<RemappingSolverPieSnapshot>,
}

impl InputRemappingSolver {
    #[must_use]
    pub fn new(defaults: ActionMap) -> Self {
        Self {
            active: defaults.clone(),
            defaults,
            overrides: BindingPatch::default(),
            arbiter: ContextStackArbiter::new(),
            audit_log: Vec::new(),
            audit_capacity: DEFAULT_REMAP_AUDIT_CAPACITY,
            next_audit_sequence: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn from_remap_profile(profile: &RemapProfile) -> Self {
        Self {
            defaults: profile.defaults().clone(),
            active: profile.active().clone(),
            overrides: profile.overrides().clone(),
            arbiter: ContextStackArbiter::new(),
            audit_log: Vec::new(),
            audit_capacity: DEFAULT_REMAP_AUDIT_CAPACITY,
            next_audit_sequence: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn with_audit_capacity(mut self, capacity: usize) -> Self {
        self.audit_capacity = capacity;
        if self.audit_log.len() > capacity {
            let drain_count = self.audit_log.len() - capacity;
            self.audit_log.drain(0..drain_count);
        }
        self
    }

    #[must_use]
    pub const fn defaults(&self) -> &ActionMap {
        &self.defaults
    }

    #[must_use]
    pub const fn active(&self) -> &ActionMap {
        &self.active
    }

    #[must_use]
    pub const fn overrides(&self) -> &BindingPatch {
        &self.overrides
    }

    #[must_use]
    pub fn override_count(&self) -> usize {
        self.overrides.overrides.len()
    }

    #[must_use]
    pub fn is_customized(&self) -> bool {
        !self.overrides.overrides.is_empty()
    }

    #[must_use]
    pub const fn context_arbiter(&self) -> &ContextStackArbiter {
        &self.arbiter
    }

    #[must_use]
    pub fn audit_log(&self) -> &[RemapAuditEntry] {
        &self.audit_log
    }

    pub fn push_context(
        &mut self,
        context_id: InputContextId,
        consume_shared_inputs: bool,
    ) -> Result<(), InputError> {
        if self.active.context(context_id).is_none() {
            return Err(InputError::ContextNotFound(context_id));
        }
        let _ = self
            .arbiter
            .push_with_options(context_id, consume_shared_inputs, true);
        self.record_audit(RemapAuditAction::ContextPushed {
            context_id,
            consume_shared_inputs,
        });
        Ok(())
    }

    pub fn pop_context(&mut self) -> Option<ContextStackEntry> {
        let popped = self.arbiter.pop()?;
        self.record_audit(RemapAuditAction::ContextPopped {
            context_id: popped.context_id,
        });
        Some(popped)
    }

    pub fn pop_context_swallowing_bound_keys(&mut self) -> Option<ContextStackEntry> {
        let popped = self.arbiter.pop_swallowing_bound_keys(&self.active)?;
        self.record_audit(RemapAuditAction::ContextPopped {
            context_id: popped.context_id,
        });
        Some(popped)
    }

    pub fn remove_context(&mut self, context_id: InputContextId) -> bool {
        let removed = self.arbiter.remove(context_id);
        if removed {
            self.record_audit(RemapAuditAction::ContextRemoved { context_id });
        }
        removed
    }

    pub fn set_context_enabled(&mut self, context_id: InputContextId, enabled: bool) -> bool {
        let changed = self.arbiter.set_enabled(context_id, enabled);
        if changed {
            self.record_audit(RemapAuditAction::ContextEnabledChanged {
                context_id,
                enabled,
            });
        }
        changed
    }

    #[must_use]
    pub fn arbitrate(&self) -> ContextArbitrationResult {
        self.arbiter.arbitrate(&self.active)
    }

    #[must_use]
    pub fn analyze_conflicts(&self) -> ConflictSolverReport {
        InputConflictSolver::solve(&self.active, &self.arbiter)
    }

    pub fn simulate_rebind(
        &self,
        request: RemapRequest,
    ) -> Result<RebindSimulationReport, InputError> {
        InputConflictSolver::simulate_rebind(&self.active, &self.arbiter, request)
    }

    pub fn apply_rebind(
        &mut self,
        request: RemapRequest,
        policy: RemapConflictPolicy,
    ) -> Result<RebindOutcome, InputError> {
        if self.active.context(request.context_id).is_none() {
            return Err(InputError::ContextNotFound(request.context_id));
        }

        let mut resolved_conflicts = Vec::new();
        let mut swapped_with = None;

        match policy {
            RemapConflictPolicy::RejectOnConflict => {
                self.active.rebind_action(
                    request.context_id,
                    request.action,
                    request.kind,
                    request.slot,
                    request.new_source,
                )?;
            }
            RemapConflictPolicy::SwapSameContext => {
                let swapped = self.active.rebind_action_swap(
                    request.context_id,
                    request.action,
                    request.kind,
                    request.slot,
                    request.new_source,
                )?;
                if let Some(conflict) = swapped {
                    resolved_conflicts.push(conflict.clone());
                    swapped_with = Some(conflict);
                }
            }
            RemapConflictPolicy::ClearConflicting => {
                resolved_conflicts = self.active.rebind_action_clear_conflicts(
                    request.context_id,
                    request.action,
                    request.kind,
                    request.slot,
                    request.new_source,
                )?;
            }
            RemapConflictPolicy::AllowWithWarning => {
                resolved_conflicts = self.active.rebind_action_force(
                    request.context_id,
                    request.action,
                    request.kind,
                    request.slot,
                    request.new_source,
                )?;
            }
        }

        self.sync_overrides();
        self.record_audit(RemapAuditAction::ActionRebound {
            context_id: request.context_id,
            action: request.action,
            slot: request.slot,
            policy,
            conflicts_detected: resolved_conflicts.len(),
        });

        let post_report = self.analyze_conflicts();
        let state_hash = self.state_hash();
        Ok(RebindOutcome {
            applied: true,
            policy,
            resolved_conflicts,
            swapped_with,
            post_report,
            state_hash,
        })
    }

    pub fn apply_rebind_batch(
        &mut self,
        requests: &[RemapRequest],
        policy: RemapConflictPolicy,
    ) -> Result<ConflictSolverReport, InputError> {
        let mut candidate = self.active.clone();
        for &req in requests {
            match policy {
                RemapConflictPolicy::RejectOnConflict => {
                    candidate.rebind_action(
                        req.context_id,
                        req.action,
                        req.kind,
                        req.slot,
                        req.new_source,
                    )?;
                }
                RemapConflictPolicy::SwapSameContext => {
                    let _ = candidate.rebind_action_swap(
                        req.context_id,
                        req.action,
                        req.kind,
                        req.slot,
                        req.new_source,
                    )?;
                }
                RemapConflictPolicy::ClearConflicting => {
                    let _ = candidate.rebind_action_clear_conflicts(
                        req.context_id,
                        req.action,
                        req.kind,
                        req.slot,
                        req.new_source,
                    )?;
                }
                RemapConflictPolicy::AllowWithWarning => {
                    let _ = candidate.rebind_action_force(
                        req.context_id,
                        req.action,
                        req.kind,
                        req.slot,
                        req.new_source,
                    )?;
                }
            }
        }

        self.active = candidate;
        self.sync_overrides();
        self.record_audit(RemapAuditAction::BatchApplied {
            count: requests.len(),
            policy,
        });
        Ok(self.analyze_conflicts())
    }

    pub fn unbind(
        &mut self,
        context_id: InputContextId,
        action: ActionId,
        slot: usize,
    ) -> Result<bool, InputError> {
        let removed = self.active.unbind_action(context_id, action, slot)?;
        if removed {
            self.sync_overrides();
            self.record_audit(RemapAuditAction::ActionUnbound {
                context_id,
                action,
                slot,
            });
        }
        Ok(removed)
    }

    pub fn restore_defaults(&mut self) {
        self.active.restore_defaults(&self.defaults);
        self.overrides.overrides.clear();
        self.record_audit(RemapAuditAction::DefaultsRestored {
            scope_context: None,
            scope_device: None,
        });
    }

    pub fn restore_context_defaults(&mut self, context_id: InputContextId) -> bool {
        let restored = self
            .active
            .restore_context_defaults(context_id, &self.defaults);
        if restored {
            self.sync_overrides();
            self.record_audit(RemapAuditAction::DefaultsRestored {
                scope_context: Some(context_id),
                scope_device: None,
            });
        }
        restored
    }

    pub fn restore_device_defaults(
        &mut self,
        context_id: InputContextId,
        device: InputSourceKind,
    ) -> bool {
        let restored = self
            .active
            .restore_device_defaults(context_id, device, &self.defaults);
        if restored {
            self.sync_overrides();
            self.record_audit(RemapAuditAction::DefaultsRestored {
                scope_context: Some(context_id),
                scope_device: Some(device),
            });
        }
        restored
    }

    pub fn apply_to_runtime(&self, runtime: &mut InputRuntime) {
        runtime.action_map = self.active.clone();
        runtime.context_stack = self.arbiter.to_input_context_stack();
    }

    pub fn to_remap_profile(
        &self,
        profile_name: impl Into<String>,
    ) -> Result<RemapProfile, InputError> {
        RemapProfile::from_overrides(profile_name, self.defaults.clone(), self.overrides.clone())
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(DOMAIN_SOLVER_STATE);
        self.defaults.write_blake3(hasher);
        self.active.write_blake3(hasher);
        hasher.write_str(&self.overrides.to_text());
        self.arbiter.write_blake3(hasher);
        hasher.write_u64(self.next_audit_sequence);
        hasher.write_u64(self.audit_log.len() as u64);
        for entry in &self.audit_log {
            entry.write_blake3(hasher);
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        format_digest_hex_32(&self.state_hash())
    }

    fn sync_overrides(&mut self) {
        self.overrides = self.active.diff_against(&self.defaults);
    }

    fn state_hash_without_audit(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(DOMAIN_SOLVER_STATE);
        self.defaults.write_blake3(&mut hasher);
        self.active.write_blake3(&mut hasher);
        hasher.write_str(&self.overrides.to_text());
        self.arbiter.write_blake3(&mut hasher);
        hasher.finalize()
    }

    fn record_audit(&mut self, action: RemapAuditAction) {
        let seq = self.next_audit_sequence;
        self.next_audit_sequence = self.next_audit_sequence.saturating_add(1);
        if self.audit_capacity == 0 {
            return;
        }
        let state_digest = self.state_hash_without_audit();
        if self.audit_log.len() >= self.audit_capacity {
            let overflow = self.audit_log.len() + 1 - self.audit_capacity;
            self.audit_log.drain(0..overflow);
        }
        self.audit_log.push(RemapAuditEntry {
            sequence: seq,
            action,
            state_digest,
        });
    }
}

impl PieParticipant for InputRemappingSolver {
    fn participant_name(&self) -> &'static str {
        "input_remapping_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(RemappingSolverPieSnapshot {
            defaults: self.defaults.clone(),
            active: self.active.clone(),
            overrides: self.overrides.clone(),
            arbiter: self.arbiter.clone(),
            audit_log: self.audit_log.clone(),
            next_audit_sequence: self.next_audit_sequence,
        });
    }

    fn reset_pie_state(&mut self) {
        if let Some(ref snapshot) = self.pie_snapshot {
            self.defaults = snapshot.defaults.clone();
            self.active = snapshot.active.clone();
            self.overrides = snapshot.overrides.clone();
            self.arbiter = snapshot.arbiter.clone();
            self.arbiter.clear_swallowed();
            self.audit_log = snapshot.audit_log.clone();
            self.next_audit_sequence = snapshot.next_audit_sequence;
        } else {
            self.active.restore_defaults(&self.defaults);
            self.overrides.overrides.clear();
            self.arbiter.clear();
            self.audit_log.clear();
            self.next_audit_sequence = 0;
            self.record_audit(RemapAuditAction::PieStateReset);
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.defaults = snapshot.defaults;
            self.active = snapshot.active;
            self.overrides = snapshot.overrides;
            self.arbiter = snapshot.arbiter;
            self.audit_log = snapshot.audit_log;
            self.next_audit_sequence = snapshot.next_audit_sequence;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn build_arbitrated_bindings(
    ctx: &InputContext,
    entry: ContextStackEntry,
) -> Vec<(ArbitratedBinding, Vec<PhysicalInput>)> {
    let mut slot_counts: BTreeMap<ActionId, usize> = BTreeMap::new();
    let mut out = Vec::with_capacity(ctx.bindings.len());
    for binding in &ctx.bindings {
        let slot_entry = slot_counts.entry(binding.action).or_insert(0);
        let slot = *slot_entry;
        *slot_entry += 1;
        out.push((
            make_arbitrated_binding(ctx, entry, binding, slot),
            binding.source.physical_inputs(),
        ));
    }
    out
}

fn make_arbitrated_binding(
    ctx: &InputContext,
    entry: ContextStackEntry,
    binding: &ActionBinding,
    slot: usize,
) -> ArbitratedBinding {
    ArbitratedBinding {
        context_id: ctx.id,
        context_name: ctx.name.clone(),
        priority: ctx.priority,
        push_order: entry.push_order,
        blocks_lower_contexts: ctx.blocks_lower_contexts,
        consume_shared_inputs: entry.consume_shared_inputs,
        action: binding.action,
        kind: binding.kind,
        slot,
        source: binding.source,
        device: binding.source.device_kind(),
    }
}

const fn opposite_device_kind(device: InputSourceKind) -> InputSourceKind {
    match device {
        InputSourceKind::KeyboardMouse => InputSourceKind::Gamepad,
        InputSourceKind::Gamepad => InputSourceKind::KeyboardMouse,
    }
}

const fn action_kind_to_u8(kind: ActionKind) -> u8 {
    match kind {
        ActionKind::Digital => 0,
        ActionKind::Axis1D => 1,
        ActionKind::Axis2D => 2,
    }
}

const fn input_source_kind_to_u8(kind: InputSourceKind) -> u8 {
    match kind {
        InputSourceKind::KeyboardMouse => 0,
        InputSourceKind::Gamepad => 1,
    }
}

fn write_digital_binding_blake3(binding: DigitalBinding, hasher: &mut Blake3Hasher) {
    match binding {
        DigitalBinding::Key(code) => {
            hasher.write_bytes(&[0]);
            hasher.write_u32(code as u32);
        }
        DigitalBinding::Mouse(btn) => {
            hasher.write_bytes(&[1]);
            hasher.write_u32(btn as u32);
        }
        DigitalBinding::GamepadButton(btn) => {
            hasher.write_bytes(&[2]);
            hasher.write_u32(btn as u32);
        }
    }
}

fn write_physical_input_blake3(input: PhysicalInput, hasher: &mut Blake3Hasher) {
    match input {
        PhysicalInput::Digital(d) => {
            hasher.write_bytes(&[0]);
            write_digital_binding_blake3(d, hasher);
        }
        PhysicalInput::GamepadAxis(axis) => {
            hasher.write_bytes(&[1]);
            hasher.write_u32(axis as u32);
        }
    }
}

fn write_opt_physical_input_blake3(input: Option<PhysicalInput>, hasher: &mut Blake3Hasher) {
    match input {
        None => hasher.write_bytes(&[0]),
        Some(phys) => {
            hasher.write_bytes(&[1]);
            write_physical_input_blake3(phys, hasher);
        }
    }
}

fn write_binding_source_blake3(source: BindingSource, hasher: &mut Blake3Hasher) {
    match source {
        BindingSource::Digital(d) => {
            hasher.write_bytes(&[0]);
            write_digital_binding_blake3(d, hasher);
        }
        BindingSource::GamepadAxis { axis, invert } => {
            hasher.write_bytes(&[1, u8::from(invert)]);
            hasher.write_u32(axis as u32);
        }
        BindingSource::CompositeAxis1D { negative, positive } => {
            hasher.write_bytes(&[2]);
            write_digital_binding_blake3(negative, hasher);
            write_digital_binding_blake3(positive, hasher);
        }
        BindingSource::CompositeAxis2D {
            up,
            down,
            left,
            right,
        } => {
            hasher.write_bytes(&[3]);
            write_digital_binding_blake3(up, hasher);
            write_digital_binding_blake3(down, hasher);
            write_digital_binding_blake3(left, hasher);
            write_digital_binding_blake3(right, hasher);
        }
        BindingSource::GamepadStick2D {
            x_axis,
            y_axis,
            invert_x,
            invert_y,
        } => {
            hasher.write_bytes(&[4, u8::from(invert_x), u8::from(invert_y)]);
            hasher.write_u32(x_axis as u32);
            hasher.write_u32(y_axis as u32);
        }
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::PieParticipant;

    use super::{
        ConflictSeverity, ContextStackArbiter, InputConflictSolver, InputRemappingSolver,
        RemapConflictKind, RemapConflictPolicy, RemapRequest, ShadowReason,
    };
    use crate::action_map::{
        ActionBinding, ActionKind, ActionMap, BindingSource, DigitalBinding, InputContext,
        InputContextId, PhysicalInput,
    };
    use crate::error::InputError;
    use crate::types::{ActionId, GamepadButton, InputSourceKind, KeyCode};

    fn sample_multi_context_map() -> (
        ActionMap,
        InputContextId,
        InputContextId,
        InputContextId,
        ActionId,
        ActionId,
        ActionId,
        ActionId,
    ) {
        let gameplay_id = InputContextId(1);
        let vehicle_id = InputContextId(2);
        let modal_id = InputContextId(3);

        let jump = ActionId::from_name("jump");
        let dash = ActionId::from_name("dash");
        let boost = ActionId::from_name("vehicle_boost");
        let confirm = ActionId::from_name("ui_confirm");

        let mut gameplay = InputContext::new(gameplay_id, "gameplay", 0, false);
        gameplay.add_binding(ActionBinding::key(jump, KeyCode::Space));
        gameplay.add_binding(ActionBinding::gamepad_button(jump, GamepadButton::South));
        gameplay.add_binding(ActionBinding::key(dash, KeyCode::ShiftLeft));

        let mut vehicle = InputContext::new(vehicle_id, "vehicle", 10, false);
        vehicle.add_binding(ActionBinding::key(boost, KeyCode::Space));

        let mut modal = InputContext::new(modal_id, "modal_ui", 100, true);
        modal.add_binding(ActionBinding::key(confirm, KeyCode::Space));

        let mut map = ActionMap::new();
        map.insert_context(gameplay);
        map.insert_context(vehicle);
        map.insert_context(modal);

        (
            map,
            gameplay_id,
            vehicle_id,
            modal_id,
            jump,
            dash,
            boost,
            confirm,
        )
    }

    #[test]
    fn context_stack_arbitration_orders_priority_consume_and_modal_blocking() {
        let (map, gameplay_id, vehicle_id, modal_id, jump, _dash, boost, confirm) =
            sample_multi_context_map();
        let space = PhysicalInput::Digital(DigitalBinding::Key(KeyCode::Space));

        let mut arbiter = ContextStackArbiter::new();
        arbiter.push(gameplay_id);
        arbiter.push_consuming(vehicle_id);

        let res = arbiter.arbitrate(&map);
        assert_eq!(res.evaluated_order, vec![vehicle_id, gameplay_id]);
        assert_eq!(res.active_contexts, vec![vehicle_id, gameplay_id]);
        assert_eq!(res.winners_for_input(space).len(), 1);
        assert_eq!(res.winners_for_input(space)[0].action, boost);
        assert!(res.shadowed_bindings.iter().any(|s| {
            s.reason == ShadowReason::ConsumedByHigherContext
                && s.shadowed.action == jump
                && s.dominant_context == Some(vehicle_id)
        }));

        arbiter.push(modal_id);
        let modal_res = arbiter.arbitrate(&map);
        assert_eq!(modal_res.active_contexts, vec![modal_id]);
        assert_eq!(modal_res.blocking_context(vehicle_id), Some(modal_id));
        assert_eq!(modal_res.blocking_context(gameplay_id), Some(modal_id));
        assert_eq!(modal_res.winners_for_input(space).len(), 1);
        assert_eq!(modal_res.winners_for_input(space)[0].action, confirm);
    }

    #[test]
    fn rebind_policies_and_atomic_batch_rollback_on_conflict() {
        let (map, gameplay_id, _vehicle_id, _modal_id, jump, dash, _boost, _confirm) =
            sample_multi_context_map();
        let mut solver = InputRemappingSolver::new(map);
        assert!(solver.push_context(gameplay_id, false).is_ok());

        let conflicting_req = RemapRequest::new(
            gameplay_id,
            dash,
            ActionKind::Digital,
            0,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::Space)),
        );

        let sim = solver
            .simulate_rebind(conflicting_req)
            .unwrap_or_else(|err| panic!("simulate_rebind failed: {err}"));
        assert_eq!(sim.direct_conflicts.len(), 1);
        assert_eq!(sim.direct_conflicts[0].existing_action, jump);
        assert!(sim.can_swap_cleanly);

        let before_hash = solver.state_hash();
        let batch_err = solver.apply_rebind_batch(
            &[
                RemapRequest::new(
                    gameplay_id,
                    dash,
                    ActionKind::Digital,
                    0,
                    BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyQ)),
                ),
                conflicting_req,
            ],
            RemapConflictPolicy::RejectOnConflict,
        );
        assert!(matches!(batch_err, Err(InputError::BindingConflict { .. })));
        assert_eq!(solver.state_hash(), before_hash);

        let swap_outcome = solver
            .apply_rebind(conflicting_req, RemapConflictPolicy::SwapSameContext)
            .unwrap_or_else(|err| panic!("swap failed: {err}"));
        assert!(swap_outcome.applied);
        assert!(swap_outcome.swapped_with.is_some());
        assert!(!swap_outcome.post_report.has_errors());
        assert_eq!(
            solver.active().bindings_for_action(gameplay_id, dash)[0]
                .1
                .source,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::Space))
        );
        assert_eq!(
            solver.active().bindings_for_action(gameplay_id, jump)[0]
                .1
                .source,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::ShiftLeft))
        );
    }

    #[test]
    fn mixed_device_composite_source_is_flagged_as_error() {
        let ctx_id = InputContextId(1);
        let move_axis = ActionId::from_name("move_x");
        let mut ctx = InputContext::new(ctx_id, "gameplay", 0, false);
        ctx.add_binding(ActionBinding {
            action: move_axis,
            kind: ActionKind::Axis1D,
            source: BindingSource::CompositeAxis1D {
                negative: DigitalBinding::Key(KeyCode::KeyA),
                positive: DigitalBinding::GamepadButton(GamepadButton::DPadRight),
            },
            deadzone: crate::types::DeadzoneConfig::none(),
        });
        let mut map = ActionMap::new();
        map.insert_context(ctx);

        let report = InputConflictSolver::solve_all_contexts(&map);
        assert!(report.has_errors());
        assert_eq!(
            report
                .diagnostics_by_kind(RemapConflictKind::MixedDeviceCompositeSource)
                .len(),
            1
        );
        assert_eq!(
            report.diagnostics_by_kind(RemapConflictKind::MixedDeviceCompositeSource)[0].severity,
            ConflictSeverity::Error
        );
    }

    #[test]
    fn pie_snapshot_reset_and_restore_preserves_exact_blake3_digest() {
        let (map, gameplay_id, vehicle_id, _modal_id, _jump, dash, _boost, _confirm) =
            sample_multi_context_map();
        let mut solver = InputRemappingSolver::new(map);
        assert!(solver.push_context(gameplay_id, false).is_ok());

        let pre_pie_hash = solver.state_hash();
        let pre_pie_hex = solver.state_hash_hex();
        assert_eq!(pre_pie_hex.len(), 64);

        solver.capture_pie_snapshot();
        assert!(solver.push_context(vehicle_id, true).is_ok());
        assert!(
            solver
                .apply_rebind(
                    RemapRequest::new(
                        gameplay_id,
                        dash,
                        ActionKind::Digital,
                        0,
                        BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyE)),
                    ),
                    RemapConflictPolicy::RejectOnConflict,
                )
                .is_ok()
        );
        let _ = solver.pop_context_swallowing_bound_keys();
        assert_ne!(solver.state_hash(), pre_pie_hash);
        assert!(
            solver
                .context_arbiter()
                .is_swallowed(DigitalBinding::Key(KeyCode::Space))
        );

        solver.reset_pie_state();
        assert!(
            !solver
                .context_arbiter()
                .is_swallowed(DigitalBinding::Key(KeyCode::Space))
        );
        assert_eq!(solver.state_hash(), pre_pie_hash);

        solver.restore_pie_snapshot();
        assert_eq!(solver.state_hash(), pre_pie_hash);
        assert_eq!(solver.state_hash_hex(), pre_pie_hex);
        assert_eq!(
            solver
                .analyze_conflicts()
                .diagnostics_for_device(InputSourceKind::KeyboardMouse)
                .len(),
            0
        );
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher};

use crate::action_map::{
    ActionBinding, ActionKind, ActionMap, BindingSource, DigitalBinding, InputContext,
    InputContextId, InputContextStack, PhysicalInput,
};
use crate::types::ActionId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BindingRelationKind {
    IntraContextConflict,
    CrossContextOverlap,
    PriorityBlockedShadow,
    ActionClaimShadow,
}

impl BindingRelationKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntraContextConflict => "intra_context_conflict",
            Self::CrossContextOverlap => "cross_context_overlap",
            Self::PriorityBlockedShadow => "priority_blocked_shadow",
            Self::ActionClaimShadow => "action_claim_shadow",
        }
    }

    #[must_use]
    const fn to_u8(self) -> u8 {
        match self {
            Self::IntraContextConflict => 0,
            Self::CrossContextOverlap => 1,
            Self::PriorityBlockedShadow => 2,
            Self::ActionClaimShadow => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ContextBindingRef {
    pub context_id: InputContextId,
    pub context_name: String,
    pub priority: i32,
    pub blocks_lower_contexts: bool,
    pub action: ActionId,
    pub kind: ActionKind,
    pub slot: usize,
    pub source: BindingSource,
}

impl ContextBindingRef {
    fn write_hash(&self, hasher: &mut DeterministicHasher) {
        hasher.write_u32(self.context_id.0);
        hasher.write_u64(self.context_name.len() as u64);
        hasher.write_bytes(self.context_name.as_bytes());
        hasher.write_bytes(&self.priority.to_le_bytes());
        hasher.write_bytes(&[u8::from(self.blocks_lower_contexts)]);
        hasher.write_u32(self.action.0);
        hasher.write_bytes(&[action_kind_to_u8(self.kind)]);
        hasher.write_u64(self.slot as u64);
        write_binding_source_hash(self.source, hasher);
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.context_id.0);
        hasher.write_str(&self.context_name);
        hasher.write_i32(self.priority);
        hasher.write_bool(self.blocks_lower_contexts);
        hasher.write_u32(self.action.0);
        hasher.write_bytes(&[action_kind_to_u8(self.kind)]);
        hasher.write_u64(self.slot as u64);
        write_binding_source_blake3(self.source, hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BindingConflictEntry {
    pub kind: BindingRelationKind,
    pub physical_input: Option<PhysicalInput>,
    pub dominant: ContextBindingRef,
    pub affected: ContextBindingRef,
}

impl BindingConflictEntry {
    fn write_hash(&self, hasher: &mut DeterministicHasher) {
        hasher.write_bytes(&[self.kind.to_u8()]);
        match self.physical_input {
            None => hasher.write_bytes(&[0]),
            Some(phys) => {
                hasher.write_bytes(&[1]);
                write_physical_input_hash(phys, hasher);
            }
        }
        self.dominant.write_hash(hasher);
        self.affected.write_hash(hasher);
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[self.kind.to_u8()]);
        match self.physical_input {
            None => hasher.write_bytes(&[0]),
            Some(phys) => {
                hasher.write_bytes(&[1]);
                write_physical_input_blake3(phys, hasher);
            }
        }
        self.dominant.write_blake3(hasher);
        self.affected.write_blake3(hasher);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindingConflictMatrix {
    pub evaluated_context_order: Vec<InputContextId>,
    pub active_unblocked_contexts: BTreeSet<InputContextId>,
    pub blocked_contexts: BTreeMap<InputContextId, InputContextId>,
    pub bindings_by_input: BTreeMap<PhysicalInput, BTreeSet<ContextBindingRef>>,
    pub pair_matrix: BTreeMap<(InputContextId, InputContextId), BTreeSet<BindingConflictEntry>>,
    pub entries: BTreeSet<BindingConflictEntry>,
}

impl BindingConflictMatrix {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn total_count(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn count_by_kind(&self, kind: BindingRelationKind) -> usize {
        self.entries.iter().filter(|e| e.kind == kind).count()
    }

    #[must_use]
    pub fn entries_by_kind(&self, kind: BindingRelationKind) -> Vec<&BindingConflictEntry> {
        self.entries.iter().filter(|e| e.kind == kind).collect()
    }

    #[must_use]
    pub fn entries_for_input(&self, input: PhysicalInput) -> Vec<&BindingConflictEntry> {
        self.entries
            .iter()
            .filter(|e| e.physical_input == Some(input))
            .collect()
    }

    #[must_use]
    pub fn entries_between(
        &self,
        dominant: InputContextId,
        affected: InputContextId,
    ) -> Vec<&BindingConflictEntry> {
        self.pair_matrix
            .get(&(dominant, affected))
            .map_or_else(Vec::new, |set| set.iter().collect())
    }

    #[must_use]
    pub fn is_context_blocked(&self, context_id: InputContextId) -> bool {
        self.blocked_contexts.contains_key(&context_id)
    }

    #[must_use]
    pub fn blocking_context_of(&self, context_id: InputContextId) -> Option<InputContextId> {
        self.blocked_contexts.get(&context_id).copied()
    }

    #[must_use]
    pub fn deterministic_hash_u64(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.evaluated_context_order.len() as u64);
        for id in &self.evaluated_context_order {
            hasher.write_u32(id.0);
        }
        hasher.write_u64(self.active_unblocked_contexts.len() as u64);
        for id in &self.active_unblocked_contexts {
            hasher.write_u32(id.0);
        }
        hasher.write_u64(self.blocked_contexts.len() as u64);
        for (blocked, blocker) in &self.blocked_contexts {
            hasher.write_u32(blocked.0);
            hasher.write_u32(blocker.0);
        }
        hasher.write_u64(self.entries.len() as u64);
        for entry in &self.entries {
            entry.write_hash(&mut hasher);
        }
        hasher.finish()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.evaluated_context_order.len() as u64);
        for id in &self.evaluated_context_order {
            hasher.write_u32(id.0);
        }
        hasher.write_u64(self.active_unblocked_contexts.len() as u64);
        for id in &self.active_unblocked_contexts {
            hasher.write_u32(id.0);
        }
        hasher.write_u64(self.blocked_contexts.len() as u64);
        for (blocked, blocker) in &self.blocked_contexts {
            hasher.write_u32(blocked.0);
            hasher.write_u32(blocker.0);
        }
        hasher.write_u64(self.entries.len() as u64);
        for entry in &self.entries {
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
    pub fn to_diagnostic_report(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "BindingConflictMatrix(contexts={}, active_unblocked={}, blocked={}, entries={})",
            self.evaluated_context_order.len(),
            self.active_unblocked_contexts.len(),
            self.blocked_contexts.len(),
            self.entries.len()
        );
        for (blocked, blocker) in &self.blocked_contexts {
            let _ = writeln!(out, "  blocked: ctx={} by ctx={}", blocked.0, blocker.0);
        }
        for entry in &self.entries {
            let _ = writeln!(
                out,
                "  [{}] input={:?} dominant=(ctx={},action={},slot={}) affected=(ctx={},action={},slot={})",
                entry.kind.as_str(),
                entry.physical_input,
                entry.dominant.context_id.0,
                entry.dominant.action.0,
                entry.dominant.slot,
                entry.affected.context_id.0,
                entry.affected.action.0,
                entry.affected.slot,
            );
        }
        out
    }

    fn insert_entry(&mut self, entry: BindingConflictEntry) {
        let key = (entry.dominant.context_id, entry.affected.context_id);
        self.pair_matrix
            .entry(key)
            .or_default()
            .insert(entry.clone());
        self.entries.insert(entry);
    }
}

type IndexedBinding = (ContextBindingRef, Vec<PhysicalInput>);
type ContextBindings = (InputContextId, Vec<IndexedBinding>);

#[must_use]
pub fn analyze_binding_conflicts(
    action_map: &ActionMap,
    context_stack: &InputContextStack,
) -> BindingConflictMatrix {
    let mut ranked: Vec<(i32, usize, InputContextId, &InputContext)> = Vec::new();
    let mut seen_ids = BTreeSet::new();
    for (order, &ctx_id) in context_stack.active_ids().iter().enumerate().rev() {
        if !seen_ids.insert(ctx_id) {
            continue;
        }
        if let Some(ctx) = action_map.context(ctx_id) {
            ranked.push((ctx.priority, order, ctx_id, ctx));
        }
    }
    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    let mut matrix = BindingConflictMatrix::default();
    let mut blocker: Option<InputContextId> = None;

    let mut ctx_refs: Vec<ContextBindings> = Vec::with_capacity(ranked.len());

    for (_, _, ctx_id, ctx) in &ranked {
        matrix.evaluated_context_order.push(*ctx_id);
        if let Some(blocker_id) = blocker {
            matrix.blocked_contexts.insert(*ctx_id, blocker_id);
        } else {
            matrix.active_unblocked_contexts.insert(*ctx_id);
            if ctx.blocks_lower_contexts {
                blocker = Some(*ctx_id);
            }
        }

        let refs = build_context_binding_refs(ctx);
        for (binding_ref, inputs) in &refs {
            for &phys in inputs {
                matrix
                    .bindings_by_input
                    .entry(phys)
                    .or_default()
                    .insert(binding_ref.clone());
            }
        }
        ctx_refs.push((*ctx_id, refs));
    }

    for (_, refs) in &ctx_refs {
        for i in 0..refs.len() {
            for j in (i + 1)..refs.len() {
                let (ref_a, inputs_a) = &refs[i];
                let (ref_b, inputs_b) = &refs[j];
                for &phys in inputs_a {
                    if inputs_b.binary_search(&phys).is_ok() {
                        let (dominant, affected) = if ref_a <= ref_b {
                            (ref_a.clone(), ref_b.clone())
                        } else {
                            (ref_b.clone(), ref_a.clone())
                        };
                        matrix.insert_entry(BindingConflictEntry {
                            kind: BindingRelationKind::IntraContextConflict,
                            physical_input: Some(phys),
                            dominant,
                            affected,
                        });
                    }
                }
            }
        }
    }

    for hi_idx in 0..ctx_refs.len() {
        let (hi_id, hi_refs) = &ctx_refs[hi_idx];
        let hi_is_active = matrix.active_unblocked_contexts.contains(hi_id);
        let hi_blocks_lower = action_map
            .context(*hi_id)
            .is_some_and(|ctx| ctx.blocks_lower_contexts);

        for (lo_id, lo_refs) in ctx_refs.iter().skip(hi_idx + 1) {
            let lo_is_active = matrix.active_unblocked_contexts.contains(lo_id);
            let hi_directly_blocks_lo = matrix.blocked_contexts.get(lo_id) == Some(hi_id);

            for (ref_hi, inputs_hi) in hi_refs {
                for (ref_lo, inputs_lo) in lo_refs {
                    let mut shared_inputs = Vec::new();
                    for &phys in inputs_hi {
                        if inputs_lo.binary_search(&phys).is_ok() {
                            shared_inputs.push(phys);
                        }
                    }

                    if hi_directly_blocks_lo || (hi_is_active && hi_blocks_lower) {
                        for phys in shared_inputs {
                            matrix.insert_entry(BindingConflictEntry {
                                kind: BindingRelationKind::PriorityBlockedShadow,
                                physical_input: Some(phys),
                                dominant: ref_hi.clone(),
                                affected: ref_lo.clone(),
                            });
                        }
                    } else if hi_is_active && lo_is_active {
                        if !shared_inputs.is_empty() {
                            let kind = if ref_hi.action == ref_lo.action {
                                BindingRelationKind::ActionClaimShadow
                            } else {
                                BindingRelationKind::CrossContextOverlap
                            };
                            for phys in shared_inputs {
                                matrix.insert_entry(BindingConflictEntry {
                                    kind,
                                    physical_input: Some(phys),
                                    dominant: ref_hi.clone(),
                                    affected: ref_lo.clone(),
                                });
                            }
                        } else if ref_hi.action == ref_lo.action {
                            matrix.insert_entry(BindingConflictEntry {
                                kind: BindingRelationKind::ActionClaimShadow,
                                physical_input: None,
                                dominant: ref_hi.clone(),
                                affected: ref_lo.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    matrix
}

#[must_use]
pub fn analyze_all_context_conflicts(action_map: &ActionMap) -> BindingConflictMatrix {
    let mut stack = InputContextStack::new();
    for &ctx_id in action_map.contexts().keys() {
        stack.push(ctx_id);
    }
    analyze_binding_conflicts(action_map, &stack)
}

fn build_context_binding_refs(ctx: &InputContext) -> Vec<IndexedBinding> {
    let mut slot_counts: BTreeMap<ActionId, usize> = BTreeMap::new();
    let mut out = Vec::with_capacity(ctx.bindings.len());
    for binding in &ctx.bindings {
        let slot_entry = slot_counts.entry(binding.action).or_insert(0);
        let slot = *slot_entry;
        *slot_entry += 1;
        out.push((
            make_binding_ref(ctx, binding, slot),
            binding.source.physical_inputs(),
        ));
    }
    out
}

fn make_binding_ref(ctx: &InputContext, binding: &ActionBinding, slot: usize) -> ContextBindingRef {
    ContextBindingRef {
        context_id: ctx.id,
        context_name: ctx.name.clone(),
        priority: ctx.priority,
        blocks_lower_contexts: ctx.blocks_lower_contexts,
        action: binding.action,
        kind: binding.kind,
        slot,
        source: binding.source,
    }
}

const fn action_kind_to_u8(kind: ActionKind) -> u8 {
    match kind {
        ActionKind::Digital => 0,
        ActionKind::Axis1D => 1,
        ActionKind::Axis2D => 2,
    }
}

fn write_digital_binding_hash(binding: DigitalBinding, hasher: &mut DeterministicHasher) {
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

fn write_physical_input_hash(input: PhysicalInput, hasher: &mut DeterministicHasher) {
    match input {
        PhysicalInput::Digital(d) => {
            hasher.write_bytes(&[0]);
            write_digital_binding_hash(d, hasher);
        }
        PhysicalInput::GamepadAxis(axis) => {
            hasher.write_bytes(&[1]);
            hasher.write_u32(axis as u32);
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

fn write_binding_source_hash(source: BindingSource, hasher: &mut DeterministicHasher) {
    match source {
        BindingSource::Digital(d) => {
            hasher.write_bytes(&[0]);
            write_digital_binding_hash(d, hasher);
        }
        BindingSource::GamepadAxis { axis, invert } => {
            hasher.write_bytes(&[1, u8::from(invert)]);
            hasher.write_u32(axis as u32);
        }
        BindingSource::CompositeAxis1D { negative, positive } => {
            hasher.write_bytes(&[2]);
            write_digital_binding_hash(negative, hasher);
            write_digital_binding_hash(positive, hasher);
        }
        BindingSource::CompositeAxis2D {
            up,
            down,
            left,
            right,
        } => {
            hasher.write_bytes(&[3]);
            write_digital_binding_hash(up, hasher);
            write_digital_binding_hash(down, hasher);
            write_digital_binding_hash(left, hasher);
            write_digital_binding_hash(right, hasher);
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
    use super::{BindingRelationKind, analyze_binding_conflicts};
    use crate::action_map::{
        ActionBinding, ActionMap, DigitalBinding, InputContext, InputContextId, InputContextStack,
        PhysicalInput,
    };
    use crate::types::{ActionId, KeyCode};

    #[test]
    fn empty_or_clean_map_reports_zero_conflicts() {
        let mut map = ActionMap::new();
        let mut gameplay = InputContext::new(InputContextId(1), "gameplay", 0, false);
        gameplay.add_binding(ActionBinding::key(
            ActionId::from_name("jump"),
            KeyCode::Space,
        ));
        gameplay.add_binding(ActionBinding::key(
            ActionId::from_name("dash"),
            KeyCode::ShiftLeft,
        ));
        map.insert_context(gameplay);

        let mut stack = InputContextStack::new();
        stack.push(InputContextId(1));

        let matrix = analyze_binding_conflicts(&map, &stack);
        assert!(matrix.is_clean());
        assert_eq!(matrix.total_count(), 0);
        assert_eq!(matrix.evaluated_context_order, vec![InputContextId(1)]);
    }

    #[test]
    fn priority_blocking_context_marks_lower_context_shadowed() {
        let jump = ActionId::from_name("jump");
        let confirm = ActionId::from_name("ui_confirm");

        let mut gameplay = InputContext::new(InputContextId(1), "gameplay", 0, false);
        gameplay.add_binding(ActionBinding::key(jump, KeyCode::Space));

        let mut modal = InputContext::new(InputContextId(2), "modal", 100, true);
        modal.add_binding(ActionBinding::key(confirm, KeyCode::Space));

        let mut map = ActionMap::new();
        map.insert_context(gameplay);
        map.insert_context(modal);

        let mut stack = InputContextStack::new();
        stack.push(InputContextId(1));
        stack.push(InputContextId(2));

        let matrix = analyze_binding_conflicts(&map, &stack);
        assert!(matrix.is_context_blocked(InputContextId(1)));
        assert_eq!(
            matrix.blocking_context_of(InputContextId(1)),
            Some(InputContextId(2))
        );
        assert_eq!(
            matrix.count_by_kind(BindingRelationKind::PriorityBlockedShadow),
            1
        );
        assert_eq!(
            matrix
                .entries_for_input(PhysicalInput::Digital(DigitalBinding::Key(KeyCode::Space)))
                .len(),
            1
        );
    }
}

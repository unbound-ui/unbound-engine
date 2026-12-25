//! 跨 `InputContext` 键位冲突与优先级遮蔽诊断矩阵（`analyze_binding_conflicts` / `BindingConflictMatrix`）。
//!
//! 特性：
//! - 100% 基于 `BTreeMap` / `BTreeSet`（严禁 `HashMap` / `HashSet`），确保跨平台确定性排序与哈希一致；
//! - 同时诊断同上下文物理键位冲突、跨上下文非阻断双触发重叠、高优先级 `blocks_lower_contexts`
//!   遮蔽，以及跨上下文同名 `ActionId` 声明遮蔽；
//! - 输出结构化矩阵查询接口与纯英文确定性文本报告。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher};

use crate::action_map::{
    ActionBinding, ActionKind, ActionMap, BindingSource, DigitalBinding, InputContext,
    InputContextId, InputContextStack, PhysicalInput,
};
use crate::types::ActionId;

/// 冲突或遮蔽关系的确定性分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BindingRelationKind {
    /// 同一 `InputContext` 内部两条绑定共享同一物理输入通道。
    IntraContextConflict,
    /// 两个同时生效且互不阻断的 `InputContext` 共享同一物理输入通道并映射到不同动作（双触发风险）。
    CrossContextOverlap,
    /// 高优先级 `InputContext` 开启 `blocks_lower_contexts`，遮蔽了低优先级上下文共享物理键的绑定。
    PriorityBlockedShadow,
    /// 高优先级 `InputContext` 已声明同一 `ActionId`，遮蔽了低优先级上下文中该动作的绑定。
    ActionClaimShadow,
}

impl BindingRelationKind {
    /// 返回稳定的英文枚举标签（供确定性报告与序列化使用）。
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

/// 指向某 `InputContext` 中具体键位绑定槽位的确定性引用。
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

/// 单条确定性键位冲突或优先级遮蔽诊断条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BindingConflictEntry {
    /// 冲突或遮蔽类别。
    pub kind: BindingRelationKind,
    /// 触发冲突或遮蔽的物理输入通道；若为跨上下文不同物理键的同名动作遮蔽则为 `None`。
    pub physical_input: Option<PhysicalInput>,
    /// 主导侧绑定（更高优先级上下文，或同上下文中排序靠前的绑定）。
    pub dominant: ContextBindingRef,
    /// 受影响侧绑定（冲突对端或被遮蔽的低优先级绑定）。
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

/// 跨 `InputContext` 键位冲突与优先级遮蔽诊断矩阵（全量基于 `BTreeMap`/`BTreeSet`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindingConflictMatrix {
    /// 参与诊断的上下文按生效优先级从高到低排列的完整序列。
    pub evaluated_context_order: Vec<InputContextId>,
    /// 未被更高优先级 `blocks_lower_contexts` 阻断的实际生效上下文集合。
    pub active_unblocked_contexts: BTreeSet<InputContextId>,
    /// 被高优先级阻断的上下文映射：`blocked_context_id -> blocking_context_id`。
    pub blocked_contexts: BTreeMap<InputContextId, InputContextId>,
    /// 按物理输入通道索引的全部绑定引用。
    pub bindings_by_input: BTreeMap<PhysicalInput, BTreeSet<ContextBindingRef>>,
    /// 按上下文对 `(dominant_context, affected_context)` 聚合的冲突/遮蔽矩阵。
    pub pair_matrix: BTreeMap<(InputContextId, InputContextId), BTreeSet<BindingConflictEntry>>,
    /// 全部去重且按确定性全序排列的冲突与遮蔽条目集合。
    pub entries: BTreeSet<BindingConflictEntry>,
}

impl BindingConflictMatrix {
    /// 返回是否不存在任何冲突或遮蔽条目。
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.entries.is_empty()
    }

    /// 返回诊断条目总数。
    #[must_use]
    pub fn total_count(&self) -> usize {
        self.entries.len()
    }

    /// 统计指定类别的诊断条目数量。
    #[must_use]
    pub fn count_by_kind(&self, kind: BindingRelationKind) -> usize {
        self.entries.iter().filter(|e| e.kind == kind).count()
    }

    /// 返回指定类别的全部诊断条目（保持确定性升序）。
    #[must_use]
    pub fn entries_by_kind(&self, kind: BindingRelationKind) -> Vec<&BindingConflictEntry> {
        self.entries.iter().filter(|e| e.kind == kind).collect()
    }

    /// 返回涉及指定物理输入通道的全部诊断条目（保持确定性升序）。
    #[must_use]
    pub fn entries_for_input(&self, input: PhysicalInput) -> Vec<&BindingConflictEntry> {
        self.entries
            .iter()
            .filter(|e| e.physical_input == Some(input))
            .collect()
    }

    /// 返回两个上下文之间（`dominant -> affected`）的全部诊断条目。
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

    /// 判断指定上下文是否被更高优先级上下文阻断。
    #[must_use]
    pub fn is_context_blocked(&self, context_id: InputContextId) -> bool {
        self.blocked_contexts.contains_key(&context_id)
    }

    /// 返回阻断 `context_id` 的高优先级上下文 ID（若未被阻断则返回 `None`）。
    #[must_use]
    pub fn blocking_context_of(&self, context_id: InputContextId) -> Option<InputContextId> {
        self.blocked_contexts.get(&context_id).copied()
    }

    /// 计算 64 位确定性诊断矩阵哈希。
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

    /// 将诊断矩阵写入 `Blake3Hasher`。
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

    /// 计算 32 字节确定性 `BLAKE3` 摘要。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    /// 生成确定性英文文本诊断报告（便于日志、CI 门禁与黄金快照比对）。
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

/// 分析当前 `InputContextStack` 激活上下文在 `ActionMap` 中的全部键位冲突与优先级遮蔽关系。
///
/// 排序规则与 `InputContextStack::resolved_contexts` 严格对齐：
/// 按 `(priority DESC, stack_order DESC, context_id ASC)` 确定优先级顺序；
/// 遇到首个 `blocks_lower_contexts == true` 的上下文后，其后所有低优先级上下文均标记为受阻断。
#[must_use]
pub fn analyze_binding_conflicts(
    action_map: &ActionMap,
    context_stack: &InputContextStack,
) -> BindingConflictMatrix {
    // 收集栈中存在的有效上下文，并按优先级降序、栈序降序、ID 升序稳定排序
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

    // 预构建每个上下文的绑定引用表与物理通道索引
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

    // 阶段 1：同上下文内部物理通道冲突诊断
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

    // 阶段 2：跨上下文优先级遮蔽、同名动作声明遮蔽与非阻断重叠诊断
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
                            // 两个生效上下文绑定同一 ActionId 但使用不同物理键：高优先级上下文仍会抢占该动作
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

/// 对 `ActionMap` 中已注册的全部 `InputContext` 执行全量静态冲突与遮蔽矩阵诊断。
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

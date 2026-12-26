use std::collections::{BTreeMap, BTreeSet};

use crate::app::Stage;
use crate::perf::{
    BudgetVerdict, PerfBudgetBaseline, PerfPercentiles, SimPerfRecorder, evaluate_budget,
};
use crate::profiler::{
    FrameRecordMeta, FrameSpanRingBuffer, MAX_SPAN_DEPTH, SpanCategory, SpanRecord,
    SpikeDetectionConfig, SpikeFrame, detect_spike_frames,
};

pub const DEFAULT_FLAMEGRAPH_LAST_N_FRAMES: usize = 16;
pub const DEFAULT_TOP_K_HOTSPOTS: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldedStackEntry {
    pub stack: String,
    pub total_us: u64,
    pub samples: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HotspotEntry {
    pub name: String,
    pub stage: Option<Stage>,
    pub category: SpanCategory,
    pub call_count: u64,
    pub total_us: u64,
    pub self_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub max_us: u64,
    pub share_of_frame_pct: f64,
    pub alloc_count_total: u64,
    pub alloc_bytes_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlameFrameNode {
    pub span_id: u32,
    pub parent_id: u32,
    pub name: String,
    pub category: SpanCategory,
    pub stage: Option<Stage>,
    pub depth: u16,
    pub start_ns: u64,
    pub duration_ns: u64,
    pub self_ns: u64,
    pub alloc_count_delta: u32,
    pub alloc_bytes_delta: u32,
    pub children: Vec<FlameFrameNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlameFrameTree {
    pub frame_index: u64,
    pub tick: u64,
    pub start_ns: u64,
    pub duration_ns: u64,
    pub fixed_steps: u32,
    pub clamped: bool,
    pub roots: Vec<FlameFrameNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlamegraphQuery {
    pub last_n_frames: Option<usize>,
    pub frame_range: Option<(u64, u64)>,
    pub stage_filter: Option<BTreeSet<Stage>>,
    pub min_duration_us: u64,
    pub max_depth: usize,
    pub top_k_hotspots: usize,
    pub include_folded_stacks: bool,
    pub include_frame_trees: bool,
    pub spike_config: SpikeDetectionConfig,
}

impl Default for FlamegraphQuery {
    fn default() -> Self {
        Self {
            last_n_frames: Some(DEFAULT_FLAMEGRAPH_LAST_N_FRAMES),
            frame_range: None,
            stage_filter: None,
            min_duration_us: 0,
            max_depth: MAX_SPAN_DEPTH,
            top_k_hotspots: DEFAULT_TOP_K_HOTSPOTS,
            include_folded_stacks: true,
            include_frame_trees: false,
            spike_config: SpikeDetectionConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FlamegraphReport {
    pub captured_frames: usize,
    pub frame_index_range: Option<(u64, u64)>,
    pub dropped_spans: u64,
    pub max_depth_truncated: u64,
    pub frame_percentiles: PerfPercentiles,
    pub stage_totals_us: BTreeMap<Stage, PerfPercentiles>,
    pub hotspots: Vec<HotspotEntry>,
    pub folded_stacks: Vec<FoldedStackEntry>,
    pub spike_frames: Vec<SpikeFrame>,
    pub frames: Vec<FlameFrameTree>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MetricBudgetEvaluation {
    pub metric_name: String,
    pub measured: PerfPercentiles,
    pub verdict: BudgetVerdict,
}

/// Builds a deterministic flamegraph report (folded stacks, hotspots, stage percentiles,
/// spike frames, and optional hierarchical frame trees) from a `FrameSpanRingBuffer`.
#[must_use]
pub fn build_flamegraph_report(
    ring: &FrameSpanRingBuffer,
    query: &FlamegraphQuery,
) -> FlamegraphReport {
    let selected = select_frames(ring, query);
    let diag = ring.diagnostics();

    if selected.is_empty() {
        return FlamegraphReport {
            captured_frames: 0,
            frame_index_range: None,
            dropped_spans: diag.dropped_spans,
            max_depth_truncated: diag.max_depth_truncated,
            frame_percentiles: PerfPercentiles::default(),
            stage_totals_us: BTreeMap::new(),
            hotspots: Vec::new(),
            folded_stacks: Vec::new(),
            spike_frames: Vec::new(),
            frames: Vec::new(),
        };
    }

    let first_idx = selected[0].frame_index;
    let last_idx = selected[selected.len() - 1].frame_index;

    let mut frame_recorder = SimPerfRecorder::with_capacity(selected.len());
    let mut total_window_frame_ns: u128 = 0;
    let mut stage_recorders: BTreeMap<Stage, SimPerfRecorder> = BTreeMap::new();
    let mut hotspot_acc: BTreeMap<(String, Option<Stage>, SpanCategory), HotspotAccumulator> =
        BTreeMap::new();
    let mut folded_acc: BTreeMap<String, (u128, u64)> = BTreeMap::new();
    let mut frame_trees = if query.include_frame_trees {
        Vec::with_capacity(selected.len())
    } else {
        Vec::new()
    };

    let effective_max_depth = query.max_depth.clamp(1, MAX_SPAN_DEPTH);

    for frame in &selected {
        frame_recorder.record_sample_us(frame.duration_us());
        total_window_frame_ns = total_window_frame_ns.saturating_add(u128::from(frame.duration_ns));

        let spans = ring.frame_spans(frame);
        let child_ns_by_parent = compute_direct_child_ns(&spans);
        let span_by_id: BTreeMap<u32, SpanRecord> =
            spans.iter().copied().map(|s| (s.span_id, s)).collect();

        // Accumulate stage totals for this frame.
        let mut frame_stage_explicit_ns: BTreeMap<Stage, u64> = BTreeMap::new();
        let mut frame_stage_fallback_ns: BTreeMap<Stage, u64> = BTreeMap::new();

        for span in &spans {
            if let Some(stage) = span.stage() {
                if span.category_enum() == SpanCategory::Stage {
                    *frame_stage_explicit_ns.entry(stage).or_insert(0) = frame_stage_explicit_ns
                        .get(&stage)
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(span.duration_ns);
                } else {
                    let parent_same_stage = span_by_id
                        .get(&span.parent_id)
                        .is_some_and(|parent| parent.stage() == Some(stage));
                    if !parent_same_stage {
                        *frame_stage_fallback_ns.entry(stage).or_insert(0) =
                            frame_stage_fallback_ns
                                .get(&stage)
                                .copied()
                                .unwrap_or(0)
                                .saturating_add(span.duration_ns);
                    }
                }
            }
        }

        for stage in Stage::ALL {
            let ns = frame_stage_explicit_ns
                .get(&stage)
                .copied()
                .or_else(|| frame_stage_fallback_ns.get(&stage).copied());
            if let Some(stage_ns) = ns {
                stage_recorders
                    .entry(stage)
                    .or_default()
                    .record_sample_us(stage_ns / 1_000);
            }
        }

        // Accumulate hotspots and folded stacks.
        for span in &spans {
            let cat = span.category_enum();
            let stage = span.stage();
            let direct_child_ns = child_ns_by_parent.get(&span.span_id).copied().unwrap_or(0);
            let self_ns = span.duration_ns.saturating_sub(direct_child_ns);

            if !stage_matches_filter(stage, query.stage_filter.as_ref()) {
                continue;
            }

            if cat != SpanCategory::Frame && cat != SpanCategory::Stage {
                let name = ring.resolve_name(span.name_id).to_owned();
                let entry = hotspot_acc
                    .entry((name, stage, cat))
                    .or_insert_with(HotspotAccumulator::default);
                entry.call_count = entry.call_count.saturating_add(1);
                entry.total_ns = entry.total_ns.saturating_add(u128::from(span.duration_ns));
                entry.self_ns = entry.self_ns.saturating_add(u128::from(self_ns));
                entry.alloc_count_total = entry
                    .alloc_count_total
                    .saturating_add(u64::from(span.alloc_count_delta));
                entry.alloc_bytes_total = entry
                    .alloc_bytes_total
                    .saturating_add(u64::from(span.alloc_bytes_delta));
                entry.recorder.record_sample_us(span.duration_us());
            }

            if query.include_folded_stacks && self_ns > 0 {
                let stack_path =
                    build_folded_stack_path(ring, &span_by_id, span, effective_max_depth);
                if !stack_path.is_empty() {
                    let slot = folded_acc.entry(stack_path).or_insert((0, 0));
                    slot.0 = slot.0.saturating_add(u128::from(self_ns));
                    slot.1 = slot.1.saturating_add(1);
                }
            }
        }

        if query.include_frame_trees {
            frame_trees.push(build_frame_tree(ring, frame, &spans, &child_ns_by_parent));
        }
    }

    let stage_totals_us: BTreeMap<Stage, PerfPercentiles> = stage_recorders
        .into_iter()
        .map(|(stage, rec)| (stage, rec.percentiles()))
        .collect();

    let hotspots = finalize_hotspots(
        hotspot_acc,
        total_window_frame_ns,
        query.min_duration_us,
        query.top_k_hotspots,
    );

    let folded_stacks = finalize_folded_stacks(folded_acc, query.min_duration_us);
    let spike_frames = detect_spike_frames(ring, &selected, &query.spike_config);

    FlamegraphReport {
        captured_frames: selected.len(),
        frame_index_range: Some((first_idx, last_idx)),
        dropped_spans: diag.dropped_spans,
        max_depth_truncated: diag.max_depth_truncated,
        frame_percentiles: frame_recorder.percentiles(),
        stage_totals_us,
        hotspots,
        folded_stacks,
        spike_frames,
        frames: frame_trees,
    }
}

/// Convenience helper that exports only the deterministic folded stacks for a query.
#[must_use]
pub fn export_folded_stacks(
    ring: &FrameSpanRingBuffer,
    query: &FlamegraphQuery,
) -> Vec<FoldedStackEntry> {
    let mut folded_query = query.clone();
    folded_query.include_folded_stacks = true;
    folded_query.include_frame_trees = false;
    build_flamegraph_report(ring, &folded_query).folded_stacks
}

/// Formats folded stack entries in standard FlameGraph text format (`Parent;Child;Leaf <us>`).
#[must_use]
pub fn format_folded_stacks_text(entries: &[FoldedStackEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&entry.stack);
        out.push(' ');
        out.push_str(&entry.total_us.to_string());
        out.push('\n');
    }
    out
}

/// Evaluates `PerfBudgetBaseline` rules against metrics in a `FlamegraphReport`.
///
/// Supported `metric_name` conventions:
/// - `"frame.total"` -> `report.frame_percentiles`
/// - `"stage.Init"` / `"stage.FixedUpdate"` / `"stage.Update"` / `"stage.RenderExtract"`
/// - `"system.<span_name>"` -> matching hotspot percentiles
#[must_use]
pub fn evaluate_report_budgets(
    report: &FlamegraphReport,
    baselines: &[PerfBudgetBaseline],
) -> Vec<MetricBudgetEvaluation> {
    let mut results = Vec::with_capacity(baselines.len());
    for baseline in baselines {
        let measured = resolve_metric_percentiles(report, &baseline.metric_name);
        let verdict = evaluate_budget(&measured, baseline);
        results.push(MetricBudgetEvaluation {
            metric_name: baseline.metric_name.clone(),
            measured,
            verdict,
        });
    }
    results
}

fn resolve_metric_percentiles(report: &FlamegraphReport, metric_name: &str) -> PerfPercentiles {
    if metric_name == "frame.total" {
        return report.frame_percentiles;
    }
    if let Some(stage_name) = metric_name.strip_prefix("stage.") {
        for (stage, percentiles) in &report.stage_totals_us {
            if stage.as_str() == stage_name {
                return *percentiles;
            }
        }
        return PerfPercentiles::default();
    }
    if let Some(system_name) = metric_name.strip_prefix("system.") {
        for hotspot in &report.hotspots {
            if hotspot.name == system_name {
                return PerfPercentiles {
                    sample_count: hotspot.call_count as usize,
                    p50_us: hotspot.p50_us,
                    p95_us: hotspot.p95_us,
                    p99_us: hotspot.max_us,
                    max_us: hotspot.max_us,
                };
            }
        }
    }
    PerfPercentiles::default()
}

fn select_frames(ring: &FrameSpanRingBuffer, query: &FlamegraphQuery) -> Vec<FrameRecordMeta> {
    let all = ring.completed_frames();
    if let Some((start_idx, end_idx)) = query.frame_range {
        let (lo, hi) = if start_idx <= end_idx {
            (start_idx, end_idx)
        } else {
            (end_idx, start_idx)
        };
        return all
            .into_iter()
            .filter(|f| f.frame_index >= lo && f.frame_index <= hi)
            .collect();
    }

    if let Some(last_n) = query.last_n_frames {
        if last_n == 0 {
            return Vec::new();
        }
        if all.len() > last_n {
            return all[all.len() - last_n..].to_vec();
        }
    }
    all
}

fn stage_matches_filter(stage: Option<Stage>, filter: Option<&BTreeSet<Stage>>) -> bool {
    let Some(allowed) = filter else {
        return true;
    };
    match stage {
        Some(s) => allowed.contains(&s),
        None => false,
    }
}

fn compute_direct_child_ns(spans: &[SpanRecord]) -> BTreeMap<u32, u64> {
    let mut by_parent: BTreeMap<u32, u64> = BTreeMap::new();
    for span in spans {
        if span.parent_id != 0 {
            let entry = by_parent.entry(span.parent_id).or_insert(0);
            *entry = entry.saturating_add(span.duration_ns);
        }
    }
    by_parent
}

fn build_folded_stack_path(
    ring: &FrameSpanRingBuffer,
    span_by_id: &BTreeMap<u32, SpanRecord>,
    leaf: &SpanRecord,
    max_depth: usize,
) -> String {
    let mut chain = Vec::new();
    let mut current = Some(*leaf);
    let mut guard = 0usize;

    while let Some(rec) = current {
        if guard >= MAX_SPAN_DEPTH {
            break;
        }
        guard += 1;
        chain.push(sanitize_stack_segment(ring.resolve_name(rec.name_id)));
        if rec.parent_id == 0 {
            break;
        }
        current = span_by_id.get(&rec.parent_id).copied();
    }

    chain.reverse();
    if chain.len() > max_depth {
        chain.truncate(max_depth);
    }
    chain.join(";")
}

fn sanitize_stack_segment(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch == ';' || ch == '\n' || ch == '\r' {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    out
}

#[derive(Default)]
struct HotspotAccumulator {
    call_count: u64,
    total_ns: u128,
    self_ns: u128,
    alloc_count_total: u64,
    alloc_bytes_total: u64,
    recorder: SimPerfRecorder,
}

fn finalize_hotspots(
    acc: BTreeMap<(String, Option<Stage>, SpanCategory), HotspotAccumulator>,
    total_window_frame_ns: u128,
    min_duration_us: u64,
    top_k: usize,
) -> Vec<HotspotEntry> {
    if top_k == 0 {
        return Vec::new();
    }

    let mut entries = Vec::with_capacity(acc.len());
    for ((name, stage, category), data) in acc {
        let total_us = (data.total_ns / 1_000) as u64;
        if total_us < min_duration_us {
            continue;
        }
        let self_us = (data.self_ns / 1_000) as u64;
        let pct = data.recorder.percentiles();
        let share_of_frame_pct = if total_window_frame_ns > 0 {
            ((data.total_ns as f64) * 100.0 / (total_window_frame_ns as f64) * 100.0).round()
                / 100.0
        } else {
            0.0
        };

        entries.push(HotspotEntry {
            name,
            stage,
            category,
            call_count: data.call_count,
            total_us,
            self_us,
            p50_us: pct.p50_us,
            p95_us: pct.p95_us,
            max_us: pct.max_us,
            share_of_frame_pct,
            alloc_count_total: data.alloc_count_total,
            alloc_bytes_total: data.alloc_bytes_total,
        });
    }

    entries.sort_by(|a, b| {
        b.total_us
            .cmp(&a.total_us)
            .then_with(|| b.self_us.cmp(&a.self_us))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.stage.cmp(&b.stage))
            .then_with(|| a.category.cmp(&b.category))
    });
    entries.truncate(top_k);
    entries
}

fn finalize_folded_stacks(
    acc: BTreeMap<String, (u128, u64)>,
    min_duration_us: u64,
) -> Vec<FoldedStackEntry> {
    let mut entries = Vec::with_capacity(acc.len());
    for (stack, (self_ns, samples)) in acc {
        let total_us = (self_ns / 1_000) as u64;
        if total_us == 0 || total_us < min_duration_us {
            continue;
        }
        entries.push(FoldedStackEntry {
            stack,
            total_us,
            samples,
        });
    }

    entries.sort_by(|a, b| {
        b.total_us
            .cmp(&a.total_us)
            .then_with(|| a.stack.cmp(&b.stack))
    });
    entries
}

fn build_frame_tree(
    ring: &FrameSpanRingBuffer,
    frame: &FrameRecordMeta,
    spans: &[SpanRecord],
    child_ns_by_parent: &BTreeMap<u32, u64>,
) -> FlameFrameTree {
    let mut children_map: BTreeMap<u32, Vec<SpanRecord>> = BTreeMap::new();
    let mut root_records = Vec::new();

    for span in spans {
        if span.parent_id == 0 {
            root_records.push(*span);
        } else {
            children_map.entry(span.parent_id).or_default().push(*span);
        }
    }

    let roots = root_records
        .iter()
        .map(|rec| build_tree_node(ring, rec, &children_map, child_ns_by_parent, 0))
        .collect();

    FlameFrameTree {
        frame_index: frame.frame_index,
        tick: frame.tick,
        start_ns: frame.start_ns,
        duration_ns: frame.duration_ns,
        fixed_steps: frame.fixed_steps,
        clamped: frame.clamped,
        roots,
    }
}

fn build_tree_node(
    ring: &FrameSpanRingBuffer,
    rec: &SpanRecord,
    children_map: &BTreeMap<u32, Vec<SpanRecord>>,
    child_ns_by_parent: &BTreeMap<u32, u64>,
    recursion_depth: usize,
) -> FlameFrameNode {
    let direct_child_ns = child_ns_by_parent.get(&rec.span_id).copied().unwrap_or(0);
    let self_ns = rec.duration_ns.saturating_sub(direct_child_ns);

    let children = if recursion_depth < MAX_SPAN_DEPTH {
        children_map
            .get(&rec.span_id)
            .map(|kids| {
                kids.iter()
                    .map(|kid| {
                        build_tree_node(
                            ring,
                            kid,
                            children_map,
                            child_ns_by_parent,
                            recursion_depth + 1,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    FlameFrameNode {
        span_id: rec.span_id,
        parent_id: rec.parent_id,
        name: ring.resolve_name(rec.name_id).to_owned(),
        category: rec.category_enum(),
        stage: rec.stage(),
        depth: rec.depth,
        start_ns: rec.start_ns,
        duration_ns: rec.duration_ns,
        self_ns,
        alloc_count_delta: rec.alloc_count_delta,
        alloc_bytes_delta: rec.alloc_bytes_delta,
        children,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perf::AllocSnapshot;
    use crate::profiler::FrameRingConfig;

    fn sample_ring() -> FrameSpanRingBuffer {
        let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
            max_frames: 8,
            max_spans_per_frame: 32,
            max_total_spans: 256,
            max_interned_names: 32,
        });

        for frame_idx in 1..=2u64 {
            let base = frame_idx * 10_000_000;
            ring.begin_frame(frame_idx, frame_idx, base);

            let stage_tok = ring
                .enter_span(
                    "FixedUpdate",
                    SpanCategory::Stage,
                    Some(Stage::FixedUpdate),
                    frame_idx,
                    base,
                    AllocSnapshot::default(),
                )
                .expect("stage span");

            let phys_tok = ring
                .enter_span(
                    "physics_fixed_step",
                    SpanCategory::Physics,
                    Some(Stage::FixedUpdate),
                    frame_idx,
                    base,
                    AllocSnapshot::new(0, 0),
                )
                .expect("physics span");

            ring.record_span(
                "rapier_step",
                SpanCategory::Physics,
                Some(Stage::FixedUpdate),
                frame_idx,
                base + 100_000,
                1_800_000,
                AllocSnapshot::new(2, 128),
            );

            ring.exit_span(phys_tok, base + 2_600_000, AllocSnapshot::new(3, 256));

            ring.record_span(
                "animation_fixed_step",
                SpanCategory::Animation,
                Some(Stage::FixedUpdate),
                frame_idx,
                base + 2_600_000,
                700_000,
                AllocSnapshot::default(),
            );

            ring.exit_span(stage_tok, base + 3_300_000, AllocSnapshot::default());
            ring.end_frame(base + 4_000_000, 1, false);
        }

        ring
    }

    #[test]
    fn folded_stacks_use_exclusive_self_time_and_deterministic_order() {
        let ring = sample_ring();
        let report = build_flamegraph_report(&ring, &FlamegraphQuery::default());

        assert_eq!(report.captured_frames, 2);
        assert_eq!(report.frame_index_range, Some((1, 2)));
        assert_eq!(
            report.folded_stacks[0],
            FoldedStackEntry {
                stack: "Frame;FixedUpdate;physics_fixed_step;rapier_step".to_owned(),
                total_us: 3_600,
                samples: 2,
            }
        );
        assert_eq!(
            report.folded_stacks[1],
            FoldedStackEntry {
                stack: "Frame;FixedUpdate;physics_fixed_step".to_owned(),
                total_us: 1_600,
                samples: 2,
            }
        );

        let text = format_folded_stacks_text(&report.folded_stacks);
        assert!(text.contains("Frame;FixedUpdate;physics_fixed_step;rapier_step 3600\n"));
    }

    #[test]
    fn hotspots_aggregate_inclusive_and_self_time() {
        let ring = sample_ring();
        let report = build_flamegraph_report(&ring, &FlamegraphQuery::default());

        assert_eq!(report.hotspots[0].name, "physics_fixed_step");
        assert_eq!(report.hotspots[0].call_count, 2);
        assert_eq!(report.hotspots[0].total_us, 5_200);
        assert_eq!(report.hotspots[0].self_us, 1_600);
        assert_eq!(report.hotspots[0].alloc_count_total, 6);
        assert_eq!(report.hotspots[0].alloc_bytes_total, 512);
    }

    #[test]
    fn frame_tree_reconstruction_preserves_hierarchy() {
        let ring = sample_ring();
        let query = FlamegraphQuery {
            include_frame_trees: true,
            ..FlamegraphQuery::default()
        };
        let report = build_flamegraph_report(&ring, &query);
        assert_eq!(report.frames.len(), 2);
        assert_eq!(report.frames[0].roots.len(), 1);
        assert_eq!(report.frames[0].roots[0].name, "Frame");
        assert_eq!(report.frames[0].roots[0].children[0].name, "FixedUpdate");
        assert_eq!(
            report.frames[0].roots[0].children[0].children[0].name,
            "physics_fixed_step"
        );
        assert_eq!(
            report.frames[0].roots[0].children[0].children[0].children[0].name,
            "rapier_step"
        );
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use crate::app::Stage;
use crate::perf::{
    BudgetVerdict, PerfBudgetBaseline, PerfPercentiles, SimPerfRecorder, evaluate_budget,
};
use crate::profiler::{
    DEFAULT_FRAME_BUDGET_US, FrameRecordMeta, FrameSpanRingBuffer, MAX_SPAN_DEPTH, SpanCategory,
    SpanRecord, SpikeDetectionConfig, SpikeFrame, detect_spike_frames,
};

pub const DEFAULT_FLAMEGRAPH_LAST_N_FRAMES: usize = 16;
pub const DEFAULT_TOP_K_HOTSPOTS: usize = 10;
pub const DEFAULT_CHROME_TRACE_LAST_N_FRAMES: usize = 60;
pub const DEFAULT_CHROME_TRACE_MAX_BYTES: usize = 3 * 1024 * 1024;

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
                let entry = hotspot_acc.entry((name, stage, cat)).or_default();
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
            frame_trees.push(build_frame_tree(
                ring,
                frame,
                &spans,
                &child_ns_by_parent,
                effective_max_depth,
            ));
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

/// Writes folded stack entries in standard FlameGraph text format (`Parent;Child;Leaf <us>\n`)
/// directly into `out` without intermediate heap allocations.
pub fn write_folded_stacks_text<W: fmt::Write>(
    entries: &[FoldedStackEntry],
    out: &mut W,
) -> fmt::Result {
    for entry in entries {
        out.write_str(&entry.stack)?;
        out.write_char(' ')?;
        write_u64(out, entry.total_us)?;
        out.write_char('\n')?;
    }
    Ok(())
}

/// Formats folded stack entries in standard FlameGraph text format (`Parent;Child;Leaf <us>`).
#[must_use]
pub fn format_folded_stacks_text(entries: &[FoldedStackEntry]) -> String {
    let estimated_bytes: usize = entries.iter().map(|e| e.stack.len() + 22).sum();
    let mut out = String::with_capacity(estimated_bytes);
    let _ = write_folded_stacks_text(entries, &mut out);
    out
}

/// Streams a single live frame's exclusive-time folded stacks (`Parent;Child;Leaf <us>\n`)
/// directly into `out` using only fixed stack scratch storage (zero heap allocations).
pub fn write_frame_folded_stacks_zero_alloc<W: fmt::Write>(
    ring: &FrameSpanRingBuffer,
    frame: &FrameRecordMeta,
    max_depth: usize,
    out: &mut W,
) -> fmt::Result {
    if !ring.is_frame_live(frame) {
        return Ok(());
    }
    let effective_max_depth = max_depth.clamp(1, MAX_SPAN_DEPTH);

    for span in ring.iter_frame_spans(frame) {
        let mut direct_child_ns = 0u64;
        for candidate in ring.iter_frame_spans(frame) {
            if candidate.parent_id == span.span_id {
                direct_child_ns = direct_child_ns.saturating_add(candidate.duration_ns);
            }
        }
        let self_us = span.duration_ns.saturating_sub(direct_child_ns) / 1_000;
        if self_us == 0 {
            continue;
        }

        let mut chain = [""; MAX_SPAN_DEPTH];
        let mut chain_len = 0usize;
        let mut current = Some(span);
        while let Some(rec) = current {
            if chain_len >= MAX_SPAN_DEPTH {
                break;
            }
            chain[chain_len] = ring.resolve_name(rec.name_id);
            chain_len += 1;
            if rec.parent_id == 0 || rec.parent_id == rec.span_id {
                break;
            }
            current = ring
                .iter_frame_spans(frame)
                .find(|candidate| candidate.span_id == rec.parent_id);
        }

        let emit_len = chain_len.min(effective_max_depth);
        for idx in 0..emit_len {
            if idx > 0 {
                out.write_char(';')?;
            }
            let seg = chain[chain_len - 1 - idx];
            write_sanitized_stack_segment(out, seg)?;
        }
        out.write_char(' ')?;
        write_u64(out, self_us)?;
        out.write_char('\n')?;
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChromeTraceExportConfig {
    pub last_n_frames: Option<usize>,
    pub frame_range: Option<(u64, u64)>,
    pub max_depth: usize,
    pub fixed_dt_us: u64,
    pub include_budget_counters: bool,
    pub max_output_bytes: usize,
}

impl Default for ChromeTraceExportConfig {
    fn default() -> Self {
        Self {
            last_n_frames: Some(DEFAULT_CHROME_TRACE_LAST_N_FRAMES),
            frame_range: None,
            max_depth: MAX_SPAN_DEPTH,
            fixed_dt_us: DEFAULT_FRAME_BUDGET_US,
            include_budget_counters: true,
            max_output_bytes: DEFAULT_CHROME_TRACE_MAX_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChromeTraceExportStats {
    pub exported_frames: usize,
    pub event_count: usize,
    pub bytes_written: usize,
    pub truncated: bool,
}

/// Streams a deterministic Chrome Trace Event Format JSON document (`ui.perfetto.dev` /
/// `chrome://tracing` compatible) directly into `out` without heap allocations.
pub fn write_chrome_trace_json<W: fmt::Write>(
    ring: &FrameSpanRingBuffer,
    config: &ChromeTraceExportConfig,
    out: &mut W,
) -> Result<ChromeTraceExportStats, fmt::Error> {
    let diag = ring.diagnostics();
    let effective_max_depth = config.max_depth.clamp(1, MAX_SPAN_DEPTH);
    let selection = compute_frame_selection(ring, config.frame_range, config.last_n_frames);

    let mut writer = CountingWriter::new(out);
    writer.write_str("{\"displayTimeUnit\":\"ms\",\"metadata\":{\"engine\":\"unbound-engine\",\"schema_version\":1,\"fixed_dt_ms\":")?;
    write_scaled_thousandths(&mut writer, config.fixed_dt_us)?;
    writer.write_str(",\"frame_range\":")?;
    if let Some((first_idx, last_idx)) = selection.frame_range {
        writer.write_char('[')?;
        write_u64(&mut writer, first_idx)?;
        writer.write_char(',')?;
        write_u64(&mut writer, last_idx)?;
        writer.write_char(']')?;
    } else {
        writer.write_str("null")?;
    }
    writer.write_str(",\"dropped_spans\":")?;
    write_u64(&mut writer, diag.dropped_spans)?;
    writer.write_str("},\"traceEvents\":[")?;

    let mut stats = ChromeTraceExportStats::default();
    let mut emitted_any_event = false;
    let closing_bytes = 2usize; // "]}"

    // Emit EngineMain thread metadata event if it fits within max_output_bytes.
    let meta_event = "{\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":1,\"tid\":1,\"args\":{\"name\":\"EngineMain\"}}";
    if fits_budget(
        writer.bytes_written,
        meta_event.len(),
        closing_bytes,
        config.max_output_bytes,
    ) {
        writer.write_str(meta_event)?;
        emitted_any_event = true;
        stats.event_count += 1;
    } else {
        stats.truncated = true;
    }

    if !stats.truncated && selection.matched_count > 0 {
        let mut matched_seen = 0usize;
        'frames: for frame in ring.iter_completed_frames() {
            if !frame_matches_range(frame.frame_index, config.frame_range) {
                continue;
            }
            if matched_seen < selection.skip_matched {
                matched_seen += 1;
                continue;
            }
            matched_seen += 1;
            let mut frame_had_event = false;

            for span in ring.iter_frame_spans(&frame) {
                if usize::from(span.depth) >= effective_max_depth {
                    continue;
                }
                let sep_len = usize::from(emitted_any_event);
                let mut counter = ByteCounter::default();
                write_span_trace_event(ring, &span, &mut counter)?;
                if !fits_budget(
                    writer.bytes_written,
                    sep_len + counter.bytes,
                    closing_bytes,
                    config.max_output_bytes,
                ) {
                    stats.truncated = true;
                    break 'frames;
                }
                if emitted_any_event {
                    writer.write_char(',')?;
                }
                write_span_trace_event(ring, &span, &mut writer)?;
                emitted_any_event = true;
                frame_had_event = true;
                stats.event_count += 1;
            }

            if config.include_budget_counters {
                let sep_len = usize::from(emitted_any_event);
                let mut counter = ByteCounter::default();
                write_budget_counter_event(&frame, config.fixed_dt_us, &mut counter)?;
                if !fits_budget(
                    writer.bytes_written,
                    sep_len + counter.bytes,
                    closing_bytes,
                    config.max_output_bytes,
                ) {
                    stats.truncated = true;
                    break 'frames;
                }
                if emitted_any_event {
                    writer.write_char(',')?;
                }
                write_budget_counter_event(&frame, config.fixed_dt_us, &mut writer)?;
                emitted_any_event = true;
                frame_had_event = true;
                stats.event_count += 1;
            }

            if frame_had_event {
                stats.exported_frames += 1;
            }
        }
    }

    writer.write_str("]}")?;
    stats.bytes_written = writer.bytes_written;
    Ok(stats)
}

/// Convenience wrapper that exports a Chrome Trace Event Format JSON string and its stats.
#[must_use]
pub fn export_chrome_trace_json(
    ring: &FrameSpanRingBuffer,
    config: &ChromeTraceExportConfig,
) -> (String, ChromeTraceExportStats) {
    let mut out = String::new();
    let stats = write_chrome_trace_json(ring, config, &mut out).unwrap_or_default();
    (out, stats)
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
        if rec.parent_id == 0 || rec.parent_id == rec.span_id {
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
    max_depth: usize,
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

    let effective_max_depth = max_depth.clamp(1, MAX_SPAN_DEPTH);
    let roots = root_records
        .iter()
        .map(|rec| {
            build_tree_node(
                ring,
                rec,
                &children_map,
                child_ns_by_parent,
                0,
                effective_max_depth,
            )
        })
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
    max_depth: usize,
) -> FlameFrameNode {
    let direct_child_ns = child_ns_by_parent.get(&rec.span_id).copied().unwrap_or(0);
    let self_ns = rec.duration_ns.saturating_sub(direct_child_ns);

    let children = if recursion_depth + 1 < max_depth {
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
                            max_depth,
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

#[derive(Default)]
struct ByteCounter {
    bytes: usize,
}

impl fmt::Write for ByteCounter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.bytes = self.bytes.saturating_add(s.len());
        Ok(())
    }
}

struct CountingWriter<'a, W: fmt::Write> {
    inner: &'a mut W,
    bytes_written: usize,
}

impl<'a, W: fmt::Write> CountingWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            bytes_written: 0,
        }
    }
}

impl<W: fmt::Write> fmt::Write for CountingWriter<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.inner.write_str(s)?;
        self.bytes_written = self.bytes_written.saturating_add(s.len());
        Ok(())
    }
}

struct FrameSelectionWindow {
    matched_count: usize,
    skip_matched: usize,
    frame_range: Option<(u64, u64)>,
}

fn frame_matches_range(frame_index: u64, frame_range: Option<(u64, u64)>) -> bool {
    let Some((start_idx, end_idx)) = frame_range else {
        return true;
    };
    let (lo, hi) = if start_idx <= end_idx {
        (start_idx, end_idx)
    } else {
        (end_idx, start_idx)
    };
    frame_index >= lo && frame_index <= hi
}

fn compute_frame_selection(
    ring: &FrameSpanRingBuffer,
    frame_range: Option<(u64, u64)>,
    last_n_frames: Option<usize>,
) -> FrameSelectionWindow {
    let mut matched_count = 0usize;
    for frame in ring.iter_completed_frames() {
        if frame_matches_range(frame.frame_index, frame_range) {
            matched_count += 1;
        }
    }
    if matched_count == 0 {
        return FrameSelectionWindow {
            matched_count: 0,
            skip_matched: 0,
            frame_range: None,
        };
    }

    let skip_matched = if frame_range.is_some() {
        0
    } else if let Some(last_n) = last_n_frames {
        if last_n == 0 {
            return FrameSelectionWindow {
                matched_count: 0,
                skip_matched: 0,
                frame_range: None,
            };
        }
        matched_count.saturating_sub(last_n)
    } else {
        0
    };

    let mut first_idx = None;
    let mut last_idx = 0u64;
    let mut seen = 0usize;
    for frame in ring.iter_completed_frames() {
        if !frame_matches_range(frame.frame_index, frame_range) {
            continue;
        }
        if seen >= skip_matched {
            if first_idx.is_none() {
                first_idx = Some(frame.frame_index);
            }
            last_idx = frame.frame_index;
        }
        seen += 1;
    }

    FrameSelectionWindow {
        matched_count,
        skip_matched,
        frame_range: first_idx.map(|first| (first, last_idx)),
    }
}

const fn fits_budget(written: usize, addition: usize, closing: usize, max_bytes: usize) -> bool {
    if max_bytes == 0 {
        return true;
    }
    written.saturating_add(addition).saturating_add(closing) <= max_bytes
}

fn write_span_trace_event<W: fmt::Write>(
    ring: &FrameSpanRingBuffer,
    span: &SpanRecord,
    out: &mut W,
) -> fmt::Result {
    let name = ring.resolve_name(span.name_id);
    let cat = span.category_enum().as_str();
    let stage = span.stage().map_or("None", Stage::as_str);

    out.write_str("{\"name\":\"")?;
    write_json_escaped_str(out, name)?;
    out.write_str("\",\"cat\":\"")?;
    out.write_str(cat)?;
    out.write_str("\",\"ph\":\"X\",\"ts\":")?;
    write_scaled_thousandths(out, span.start_ns)?;
    out.write_str(",\"dur\":")?;
    write_scaled_thousandths(out, span.duration_ns)?;
    out.write_str(",\"pid\":1,\"tid\":1,\"args\":{\"frame_index\":")?;
    write_u64(out, span.frame_index)?;
    out.write_str(",\"tick\":")?;
    write_u64(out, span.tick)?;
    out.write_str(",\"stage\":\"")?;
    out.write_str(stage)?;
    out.write_str("\",\"depth\":")?;
    write_u64(out, u64::from(span.depth))?;
    out.write_str(",\"alloc_count\":")?;
    write_u64(out, u64::from(span.alloc_count_delta))?;
    out.write_str(",\"alloc_bytes\":")?;
    write_u64(out, u64::from(span.alloc_bytes_delta))?;
    out.write_str("}}")
}

fn write_budget_counter_event<W: fmt::Write>(
    frame: &FrameRecordMeta,
    fixed_dt_us: u64,
    out: &mut W,
) -> fmt::Result {
    let ts_ns = frame.start_ns.saturating_add(frame.duration_ns);
    let duration_us = frame.duration_us();
    let utilization_hundredths = if fixed_dt_us > 0 {
        ((u128::from(duration_us) * 10_000) / u128::from(fixed_dt_us)).min(u128::from(u64::MAX))
            as u64
    } else {
        0
    };

    out.write_str("{\"name\":\"frame_budget\",\"cat\":\"Budget\",\"ph\":\"C\",\"ts\":")?;
    write_scaled_thousandths(out, ts_ns)?;
    out.write_str(",\"pid\":1,\"args\":{\"duration_us\":")?;
    write_u64(out, duration_us)?;
    out.write_str(",\"fixed_steps\":")?;
    write_u64(out, u64::from(frame.fixed_steps))?;
    out.write_str(",\"clamped\":")?;
    out.write_str(if frame.clamped { "true" } else { "false" })?;
    out.write_str(",\"utilization_pct\":")?;
    write_scaled_hundredths(out, utilization_hundredths)?;
    out.write_str("}}")
}

fn write_sanitized_stack_segment<W: fmt::Write>(out: &mut W, name: &str) -> fmt::Result {
    for ch in name.chars() {
        if ch == ';' || ch == '\n' || ch == '\r' {
            out.write_char('_')?;
        } else {
            out.write_char(ch)?;
        }
    }
    Ok(())
}

fn write_json_escaped_str<W: fmt::Write>(out: &mut W, input: &str) -> fmt::Result {
    for ch in input.chars() {
        match ch {
            '\\' => out.write_str("\\\\")?,
            '"' => out.write_str("\\\"")?,
            '\n' => out.write_str("\\n")?,
            '\r' => out.write_str("\\r")?,
            '\t' => out.write_str("\\t")?,
            c if (c as u32) < 0x20 => {
                let code = c as u8;
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.write_str("\\u00")?;
                out.write_char(HEX[(code >> 4) as usize] as char)?;
                out.write_char(HEX[(code & 0x0f) as usize] as char)?;
            }
            c => out.write_char(c)?,
        }
    }
    Ok(())
}

fn write_u64<W: fmt::Write>(out: &mut W, mut value: u64) -> fmt::Result {
    let mut buf = [0u8; 20];
    let mut idx = buf.len();
    if value == 0 {
        return out.write_char('0');
    }
    while value > 0 {
        idx -= 1;
        buf[idx] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    let digits = std::str::from_utf8(&buf[idx..]).unwrap_or("0");
    out.write_str(digits)
}

fn write_scaled_thousandths<W: fmt::Write>(out: &mut W, value: u64) -> fmt::Result {
    let whole = value / 1_000;
    let frac = (value % 1_000) as u16;
    write_u64(out, whole)?;
    if frac == 0 {
        return Ok(());
    }
    out.write_char('.')?;
    let d0 = b'0' + (frac / 100) as u8;
    let d1 = b'0' + ((frac / 10) % 10) as u8;
    let d2 = b'0' + (frac % 10) as u8;
    let buf = [d0, d1, d2];
    let len = if d2 != b'0' {
        3
    } else if d1 != b'0' {
        2
    } else {
        1
    };
    let frac_str = std::str::from_utf8(&buf[..len]).unwrap_or("0");
    out.write_str(frac_str)
}

fn write_scaled_hundredths<W: fmt::Write>(out: &mut W, value: u64) -> fmt::Result {
    let whole = value / 100;
    let frac = (value % 100) as u8;
    write_u64(out, whole)?;
    if frac == 0 {
        return Ok(());
    }
    out.write_char('.')?;
    let d0 = b'0' + (frac / 10);
    let d1 = b'0' + (frac % 10);
    let buf = [d0, d1];
    let len = if d1 != b'0' { 2 } else { 1 };
    let frac_str = std::str::from_utf8(&buf[..len]).unwrap_or("0");
    out.write_str(frac_str)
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

    #[test]
    fn frame_tree_respects_query_max_depth() {
        let ring = sample_ring();
        let query = FlamegraphQuery {
            include_frame_trees: true,
            max_depth: 2,
            ..FlamegraphQuery::default()
        };
        let report = build_flamegraph_report(&ring, &query);
        assert_eq!(report.frames.len(), 2);
        let root = &report.frames[0].roots[0];
        assert_eq!(root.name, "Frame");
        assert_eq!(root.children.len(), 1);
        assert_eq!(root.children[0].name, "FixedUpdate");
        assert!(
            root.children[0].children.is_empty(),
            "max_depth = 2 must prune depth >= 2 children from frame tree"
        );
    }

    #[test]
    fn chrome_trace_export_produces_valid_deterministic_json_and_respects_limits() {
        let ring = sample_ring();
        let (json_a, stats_a) =
            export_chrome_trace_json(&ring, &ChromeTraceExportConfig::default());
        let (json_b, stats_b) =
            export_chrome_trace_json(&ring, &ChromeTraceExportConfig::default());

        assert_eq!(json_a, json_b);
        assert_eq!(stats_a, stats_b);
        assert!(!stats_a.truncated);
        assert_eq!(stats_a.exported_frames, 2);
        assert!(stats_a.event_count >= 11); // 1 metadata + 5 spans*2 + 2 budget counters
        assert!(json_a.starts_with("{\"displayTimeUnit\":\"ms\",\"metadata\":{"));
        assert!(json_a.ends_with("]}"));
        assert!(json_a.contains("\"name\":\"thread_name\""));
        assert!(json_a.contains("\"name\":\"physics_fixed_step\""));
        assert!(json_a.contains("\"name\":\"frame_budget\""));

        // Depth cap = 2 excludes physics_fixed_step (depth 2) and rapier_step (depth 3).
        let (shallow_json, _) = export_chrome_trace_json(
            &ring,
            &ChromeTraceExportConfig {
                max_depth: 2,
                ..ChromeTraceExportConfig::default()
            },
        );
        assert!(shallow_json.contains("\"name\":\"FixedUpdate\""));
        assert!(!shallow_json.contains("\"name\":\"physics_fixed_step\""));

        // Tight byte budget truncates gracefully while keeping closed JSON envelope.
        let (tight_json, tight_stats) = export_chrome_trace_json(
            &ring,
            &ChromeTraceExportConfig {
                max_output_bytes: 420,
                ..ChromeTraceExportConfig::default()
            },
        );
        assert!(tight_stats.truncated);
        assert!(tight_json.len() <= 420);
        assert!(tight_json.ends_with("]}"));
    }

    #[test]
    fn zero_alloc_folded_stacks_writer_matches_expected_format() {
        let ring = sample_ring();
        let frames = ring.completed_frames();
        let mut buf = String::with_capacity(1024);
        write_frame_folded_stacks_zero_alloc(&ring, &frames[0], MAX_SPAN_DEPTH, &mut buf)
            .expect("write folded stacks");

        assert!(buf.contains("Frame;FixedUpdate;physics_fixed_step;rapier_step 1800\n"));
        assert!(buf.contains("Frame;FixedUpdate;physics_fixed_step 800\n"));
        assert!(buf.contains("Frame;FixedUpdate;animation_fixed_step 700\n"));
    }
}

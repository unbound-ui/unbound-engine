use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use unbound_engine_core::{
    FlameFrameNode, FlameFrameTree, FlamegraphQuery, FlamegraphReport, FoldedStackEntry,
    FrameRecordMeta, FrameSpanRingBuffer, HotspotEntry, MAX_SPAN_DEPTH, PerfPercentiles,
    SpanRecord, SpikeFrame, Stage, build_flamegraph_report,
};

use crate::error::InspectorError;
use crate::live_ctl::protocol::SerializedPerfPercentiles;

pub const CHROME_TRACE_SCHEMA_VERSION: u32 = 1;
pub const CHROME_TRACE_ENGINE_NAME: &str = "unbound-engine";
pub const CHROME_TRACE_DISPLAY_TIME_UNIT: &str = "ms";
pub const DEFAULT_TRACE_EXPORT_LAST_N_FRAMES: usize = 60;
pub const DEFAULT_TRACE_EXPORT_MAX_INLINE_BYTES: usize = 3 * 1024 * 1024;
pub const DEFAULT_TRACE_PROCESS_ID: u32 = 1;
pub const DEFAULT_TRACE_MAIN_THREAD_ID: u32 = 1;
pub const DEFAULT_TRACE_MAIN_THREAD_NAME: &str = "EngineMain";

#[must_use]
pub fn parse_stage_name(name: &str) -> Option<Stage> {
    match name.trim() {
        "Init" | "init" => Some(Stage::Init),
        "FixedUpdate" | "fixed_update" | "fixedupdate" => Some(Stage::FixedUpdate),
        "Update" | "update" => Some(Stage::Update),
        "RenderExtract" | "render_extract" | "renderextract" => Some(Stage::RenderExtract),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SerializedHotspotEntry {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    pub category: String,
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

impl From<&HotspotEntry> for SerializedHotspotEntry {
    fn from(entry: &HotspotEntry) -> Self {
        Self {
            name: entry.name.clone(),
            stage: entry.stage.map(|s| s.as_str().to_owned()),
            category: entry.category.as_str().to_owned(),
            call_count: entry.call_count,
            total_us: entry.total_us,
            self_us: entry.self_us,
            p50_us: entry.p50_us,
            p95_us: entry.p95_us,
            max_us: entry.max_us,
            share_of_frame_pct: entry.share_of_frame_pct,
            alloc_count_total: entry.alloc_count_total,
            alloc_bytes_total: entry.alloc_bytes_total,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedFoldedStackEntry {
    pub stack: String,
    pub total_us: u64,
    pub samples: u64,
}

impl From<&FoldedStackEntry> for SerializedFoldedStackEntry {
    fn from(entry: &FoldedStackEntry) -> Self {
        Self {
            stack: entry.stack.clone(),
            total_us: entry.total_us,
            samples: entry.samples,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedSpikeFrame {
    pub frame_index: u64,
    pub tick: u64,
    pub duration_us: u64,
    pub budget_us: u64,
    pub fixed_steps: u32,
    pub clamped: bool,
    pub top_span: String,
    pub top_span_us: u64,
    pub reason: String,
}

impl From<&SpikeFrame> for SerializedSpikeFrame {
    fn from(frame: &SpikeFrame) -> Self {
        Self {
            frame_index: frame.frame_index,
            tick: frame.tick,
            duration_us: frame.duration_us,
            budget_us: frame.budget_us,
            fixed_steps: frame.fixed_steps,
            clamped: frame.clamped,
            top_span: frame.top_span.clone(),
            top_span_us: frame.top_span_us,
            reason: frame.reason.as_str().to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedFlameFrameNode {
    pub span_id: u32,
    pub parent_id: u32,
    pub name: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    pub depth: u16,
    pub start_ns: u64,
    pub duration_ns: u64,
    pub self_ns: u64,
    pub alloc_count_delta: u32,
    pub alloc_bytes_delta: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<SerializedFlameFrameNode>,
}

impl From<&FlameFrameNode> for SerializedFlameFrameNode {
    fn from(node: &FlameFrameNode) -> Self {
        Self {
            span_id: node.span_id,
            parent_id: node.parent_id,
            name: node.name.clone(),
            category: node.category.as_str().to_owned(),
            stage: node.stage.map(|s| s.as_str().to_owned()),
            depth: node.depth,
            start_ns: node.start_ns,
            duration_ns: node.duration_ns,
            self_ns: node.self_ns,
            alloc_count_delta: node.alloc_count_delta,
            alloc_bytes_delta: node.alloc_bytes_delta,
            children: node.children.iter().map(Self::from).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedFlameFrameTree {
    pub frame_index: u64,
    pub tick: u64,
    pub start_ns: u64,
    pub duration_ns: u64,
    pub fixed_steps: u32,
    pub clamped: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<SerializedFlameFrameNode>,
}

impl From<&FlameFrameTree> for SerializedFlameFrameTree {
    fn from(tree: &FlameFrameTree) -> Self {
        Self {
            frame_index: tree.frame_index,
            tick: tree.tick,
            start_ns: tree.start_ns,
            duration_ns: tree.duration_ns,
            fixed_steps: tree.fixed_steps,
            clamped: tree.clamped,
            roots: tree
                .roots
                .iter()
                .map(SerializedFlameFrameNode::from)
                .collect(),
        }
    }
}

/// Deterministic aggregated flamegraph call-tree node across the selected frame window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlamegraphNodeSummary {
    pub name: String,
    pub stack_path: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    pub depth: u16,
    pub call_count: u64,
    pub total_us: u64,
    pub self_us: u64,
    pub max_us: u64,
    pub share_of_frame_pct: f64,
    pub alloc_count_total: u64,
    pub alloc_bytes_total: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<FlamegraphNodeSummary>,
}

/// Serializable L2 flamegraph summary combining core report metrics with an aggregated node tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlamegraphSummary {
    pub captured_frames: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_index_range: Option<[u64; 2]>,
    pub dropped_spans: u64,
    pub max_depth_truncated: u64,
    pub frame_percentiles: SerializedPerfPercentiles,
    pub stage_totals_us: BTreeMap<String, SerializedPerfPercentiles>,
    pub hotspots: Vec<SerializedHotspotEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folded_stacks: Vec<SerializedFoldedStackEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spike_frames: Vec<SerializedSpikeFrame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_tree: Vec<FlamegraphNodeSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frames: Vec<SerializedFlameFrameTree>,
}

impl FlamegraphSummary {
    #[must_use]
    pub fn from_report(report: &FlamegraphReport, node_tree: Vec<FlamegraphNodeSummary>) -> Self {
        let stage_totals_us = report
            .stage_totals_us
            .iter()
            .map(|(stage, pct)| {
                (
                    stage.as_str().to_owned(),
                    SerializedPerfPercentiles::from(*pct),
                )
            })
            .collect();

        Self {
            captured_frames: report.captured_frames,
            frame_index_range: report.frame_index_range.map(|(a, b)| [a, b]),
            dropped_spans: report.dropped_spans,
            max_depth_truncated: report.max_depth_truncated,
            frame_percentiles: SerializedPerfPercentiles::from(report.frame_percentiles),
            stage_totals_us,
            hotspots: report
                .hotspots
                .iter()
                .map(SerializedHotspotEntry::from)
                .collect(),
            folded_stacks: report
                .folded_stacks
                .iter()
                .map(SerializedFoldedStackEntry::from)
                .collect(),
            spike_frames: report
                .spike_frames
                .iter()
                .map(SerializedSpikeFrame::from)
                .collect(),
            node_tree,
            frames: report
                .frames
                .iter()
                .map(SerializedFlameFrameTree::from)
                .collect(),
        }
    }
}

/// Builds a complete deterministic L2 flamegraph summary (including aggregated call-tree nodes).
#[must_use]
pub fn summarize_flamegraph(
    ring: &FrameSpanRingBuffer,
    query: &FlamegraphQuery,
) -> FlamegraphSummary {
    let report = build_flamegraph_report(ring, query);
    let node_tree = aggregate_flamegraph_nodes(ring, query);
    FlamegraphSummary::from_report(&report, node_tree)
}

type NodeKey<'a> = (&'a str, &'static str, &'static str);

#[derive(Default)]
struct NodeAggregate<'a> {
    name: &'a str,
    stack_path: String,
    category: &'static str,
    stage: Option<&'static str>,
    depth: u16,
    call_count: u64,
    total_ns: u128,
    self_ns: u128,
    max_ns: u64,
    alloc_count_total: u64,
    alloc_bytes_total: u64,
    children: BTreeMap<NodeKey<'a>, NodeAggregate<'a>>,
}

/// Aggregates span hierarchies across the queried frames into a deterministic call tree.
#[must_use]
pub fn aggregate_flamegraph_nodes(
    ring: &FrameSpanRingBuffer,
    query: &FlamegraphQuery,
) -> Vec<FlamegraphNodeSummary> {
    let selected = select_frames_for_window(ring, query.last_n_frames, query.frame_range);
    if selected.is_empty() {
        return Vec::new();
    }

    let effective_max_depth = query.max_depth.clamp(1, MAX_SPAN_DEPTH);
    let mut total_window_frame_ns: u128 = 0;
    let mut roots: BTreeMap<NodeKey<'_>, NodeAggregate<'_>> = BTreeMap::new();
    let mut child_ns_by_parent: BTreeMap<u32, u64> = BTreeMap::new();
    let mut children_map: BTreeMap<u32, Vec<SpanRecord>> = BTreeMap::new();
    let mut root_spans: Vec<SpanRecord> = Vec::new();

    for frame in &selected {
        total_window_frame_ns = total_window_frame_ns.saturating_add(u128::from(frame.duration_ns));
        let spans = ring.frame_spans(frame);
        compute_direct_child_ns_into(&spans, &mut child_ns_by_parent);
        for kids in children_map.values_mut() {
            kids.clear();
        }
        root_spans.clear();

        for span in &spans {
            if span.parent_id == 0 {
                root_spans.push(*span);
            } else {
                children_map.entry(span.parent_id).or_default().push(*span);
            }
        }

        for root in &root_spans {
            accumulate_span_subtree(
                ring,
                root,
                &children_map,
                &child_ns_by_parent,
                &mut roots,
                "",
                0,
                effective_max_depth,
                query.stage_filter.as_ref(),
            );
        }
    }

    finalize_node_aggregates(roots, total_window_frame_ns, query.min_duration_us)
}

#[allow(clippy::too_many_arguments)]
fn accumulate_span_subtree<'a>(
    ring: &'a FrameSpanRingBuffer,
    span: &SpanRecord,
    children_map: &BTreeMap<u32, Vec<SpanRecord>>,
    child_ns_by_parent: &BTreeMap<u32, u64>,
    siblings: &mut BTreeMap<NodeKey<'a>, NodeAggregate<'a>>,
    parent_path: &str,
    depth: usize,
    max_depth: usize,
    stage_filter: Option<&std::collections::BTreeSet<Stage>>,
) {
    if depth >= max_depth {
        return;
    }

    let stage = span.stage();
    let stage_allowed = match (stage_filter, stage) {
        (None, _) => true,
        (Some(_), None) => depth == 0,
        (Some(allowed), Some(s)) => allowed.contains(&s),
    };
    if !stage_allowed {
        return;
    }

    let name = ring.resolve_name(span.name_id);
    let category_str = span.category_enum().as_str();
    let stage_str = stage.map_or("", Stage::as_str);

    let direct_child_ns = child_ns_by_parent.get(&span.span_id).copied().unwrap_or(0);
    let self_ns = span.duration_ns.saturating_sub(direct_child_ns);

    let key: NodeKey<'a> = (name, category_str, stage_str);
    let node = siblings.entry(key).or_insert_with(|| {
        let stack_path = if parent_path.is_empty() {
            name.to_owned()
        } else {
            format!("{parent_path};{name}")
        };
        NodeAggregate {
            name,
            stack_path,
            category: category_str,
            stage: stage.map(Stage::as_str),
            depth: depth as u16,
            ..NodeAggregate::default()
        }
    });
    node.call_count = node.call_count.saturating_add(1);
    node.total_ns = node.total_ns.saturating_add(u128::from(span.duration_ns));
    node.self_ns = node.self_ns.saturating_add(u128::from(self_ns));
    node.max_ns = node.max_ns.max(span.duration_ns);
    node.alloc_count_total = node
        .alloc_count_total
        .saturating_add(u64::from(span.alloc_count_delta));
    node.alloc_bytes_total = node
        .alloc_bytes_total
        .saturating_add(u64::from(span.alloc_bytes_delta));

    if let Some(kids) = children_map.get(&span.span_id) {
        let child_parent_path = node.stack_path.as_str();
        let child_siblings = &mut node.children;
        for kid in kids {
            accumulate_span_subtree(
                ring,
                kid,
                children_map,
                child_ns_by_parent,
                child_siblings,
                child_parent_path,
                depth + 1,
                max_depth,
                stage_filter,
            );
        }
    }
}

fn finalize_node_aggregates(
    nodes: BTreeMap<NodeKey<'_>, NodeAggregate<'_>>,
    total_window_frame_ns: u128,
    min_duration_us: u64,
) -> Vec<FlamegraphNodeSummary> {
    let mut out = Vec::with_capacity(nodes.len());
    for (_, agg) in nodes {
        let total_us = (agg.total_ns / 1_000) as u64;
        if total_us < min_duration_us {
            continue;
        }
        let self_us = (agg.self_ns / 1_000) as u64;
        let max_us = agg.max_ns / 1_000;
        let share_of_frame_pct = if total_window_frame_ns > 0 {
            ((agg.total_ns as f64) * 100.0 / (total_window_frame_ns as f64) * 100.0).round() / 100.0
        } else {
            0.0
        };
        let children =
            finalize_node_aggregates(agg.children, total_window_frame_ns, min_duration_us);
        out.push(FlamegraphNodeSummary {
            name: agg.name.to_owned(),
            stack_path: agg.stack_path,
            category: agg.category.to_owned(),
            stage: agg.stage.map(str::to_owned),
            depth: agg.depth,
            call_count: agg.call_count,
            total_us,
            self_us,
            max_us,
            share_of_frame_pct,
            alloc_count_total: agg.alloc_count_total,
            alloc_bytes_total: agg.alloc_bytes_total,
            children,
        });
    }

    out.sort_by(|a, b| {
        b.total_us
            .cmp(&a.total_us)
            .then_with(|| b.self_us.cmp(&a.self_us))
            .then_with(|| a.stack_path.cmp(&b.stack_path))
    });
    out
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChromeTraceExportConfig {
    pub last_n_frames: Option<usize>,
    pub frame_range: Option<(u64, u64)>,
    pub fixed_dt_ms: f64,
    pub entity_count: usize,
    pub pid: u32,
    pub tid: u32,
    pub thread_name: String,
    pub include_budget_counters: bool,
    pub pretty: bool,
}

impl Default for ChromeTraceExportConfig {
    fn default() -> Self {
        Self {
            last_n_frames: Some(DEFAULT_TRACE_EXPORT_LAST_N_FRAMES),
            frame_range: None,
            fixed_dt_ms: 1_000.0 / 60.0,
            entity_count: 0,
            pid: DEFAULT_TRACE_PROCESS_ID,
            tid: DEFAULT_TRACE_MAIN_THREAD_ID,
            thread_name: DEFAULT_TRACE_MAIN_THREAD_NAME.to_owned(),
            include_budget_counters: true,
            pretty: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChromeTraceMetadata {
    pub engine: String,
    pub schema_version: u32,
    pub fixed_dt_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_range: Option<[u64; 2]>,
    pub dropped_spans: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChromeTraceEvent {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cat: Option<String>,
    pub ph: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dur: Option<f64>,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChromeTraceDocument {
    #[serde(rename = "displayTimeUnit")]
    pub display_time_unit: String,
    pub metadata: ChromeTraceMetadata,
    #[serde(rename = "traceEvents")]
    pub trace_events: Vec<ChromeTraceEvent>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChromeTraceExportOutput {
    pub document: ChromeTraceDocument,
    pub json: String,
    pub event_count: usize,
    pub captured_frames: usize,
    pub frame_index_range: Option<[u64; 2]>,
    pub bytes: usize,
    pub sha256: String,
}

/// Deterministic Chrome Trace Event Format (`.trace.json`) exporter compatible with Perfetto
/// (`ui.perfetto.dev`) and `chrome://tracing`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ChromeTraceExporter;

impl ChromeTraceExporter {
    #[must_use]
    pub fn export_document(
        ring: &FrameSpanRingBuffer,
        config: &ChromeTraceExportConfig,
    ) -> ChromeTraceDocument {
        Self::export_document_with_frame_count(ring, config).0
    }

    fn export_document_with_frame_count(
        ring: &FrameSpanRingBuffer,
        config: &ChromeTraceExportConfig,
    ) -> (ChromeTraceDocument, usize) {
        let selected = select_frames_for_window(ring, config.last_n_frames, config.frame_range);
        let captured_frames = selected.len();
        let diag = ring.diagnostics();
        let frame_range = match (selected.first(), selected.last()) {
            (Some(first), Some(last)) => Some([first.frame_index, last.frame_index]),
            _ => None,
        };

        let mut events = Vec::with_capacity(selected.len().saturating_mul(8).saturating_add(1));

        let mut thread_args = BTreeMap::new();
        thread_args.insert("name".to_owned(), Value::String(config.thread_name.clone()));
        events.push(ChromeTraceEvent {
            name: "thread_name".to_owned(),
            cat: None,
            ph: "M".to_owned(),
            ts: None,
            dur: None,
            pid: config.pid,
            tid: Some(config.tid),
            args: thread_args,
        });

        for frame in &selected {
            let mut spans = ring.frame_spans(frame);
            spans.sort_by(|a, b| {
                a.start_ns
                    .cmp(&b.start_ns)
                    .then_with(|| a.depth.cmp(&b.depth))
                    .then_with(|| a.span_id.cmp(&b.span_id))
            });

            for span in &spans {
                let mut args = BTreeMap::new();
                args.insert(
                    "alloc_bytes".to_owned(),
                    Value::from(span.alloc_bytes_delta),
                );
                args.insert(
                    "alloc_count".to_owned(),
                    Value::from(span.alloc_count_delta),
                );
                args.insert("frame_index".to_owned(), Value::from(span.frame_index));
                if let Some(stage) = span.stage() {
                    args.insert("stage".to_owned(), Value::String(stage.as_str().to_owned()));
                }
                args.insert("tick".to_owned(), Value::from(span.tick));

                events.push(ChromeTraceEvent {
                    name: ring.resolve_name(span.name_id).to_owned(),
                    cat: Some(span.category_enum().as_str().to_owned()),
                    ph: "X".to_owned(),
                    ts: Some(ns_to_us_f64(span.start_ns)),
                    dur: Some(ns_to_us_f64(span.duration_ns)),
                    pid: config.pid,
                    tid: Some(config.tid),
                    args,
                });
            }

            if config.include_budget_counters {
                let frame_ms = (frame.duration_ns as f64) / 1_000_000.0;
                let utilization = if config.fixed_dt_ms.is_finite() && config.fixed_dt_ms > 0.0 {
                    round_4_decimals(frame_ms / config.fixed_dt_ms)
                } else {
                    0.0
                };
                let mut counter_args = BTreeMap::new();
                counter_args.insert("entity_count".to_owned(), Value::from(config.entity_count));
                counter_args.insert("fixed_steps".to_owned(), Value::from(frame.fixed_steps));
                counter_args.insert("utilization".to_owned(), Value::from(utilization));

                events.push(ChromeTraceEvent {
                    name: "frame_budget".to_owned(),
                    cat: Some("Budget".to_owned()),
                    ph: "C".to_owned(),
                    ts: Some(ns_to_us_f64(
                        frame.start_ns.saturating_add(frame.duration_ns),
                    )),
                    dur: None,
                    pid: config.pid,
                    tid: None,
                    args: counter_args,
                });
            }
        }

        let fixed_dt_ms = if config.fixed_dt_ms.is_finite() && config.fixed_dt_ms >= 0.0 {
            round_6_decimals(config.fixed_dt_ms)
        } else {
            0.0
        };

        (
            ChromeTraceDocument {
                display_time_unit: CHROME_TRACE_DISPLAY_TIME_UNIT.to_owned(),
                metadata: ChromeTraceMetadata {
                    engine: CHROME_TRACE_ENGINE_NAME.to_owned(),
                    schema_version: CHROME_TRACE_SCHEMA_VERSION,
                    fixed_dt_ms,
                    frame_range,
                    dropped_spans: diag.dropped_spans,
                },
                trace_events: events,
            },
            captured_frames,
        )
    }

    pub fn export_json_into(
        ring: &FrameSpanRingBuffer,
        config: &ChromeTraceExportConfig,
        out: &mut Vec<u8>,
    ) -> Result<(), InspectorError> {
        let (document, _) = Self::export_document_with_frame_count(ring, config);
        out.clear();
        let res = if config.pretty {
            serde_json::to_writer_pretty(&mut *out, &document)
        } else {
            serde_json::to_writer(&mut *out, &document)
        };
        if let Err(err) = res {
            out.clear();
            return Err(InspectorError::Serialization {
                format: "chrome_trace_json",
                message: err.to_string(),
            });
        }
        Ok(())
    }

    pub fn export(
        ring: &FrameSpanRingBuffer,
        config: &ChromeTraceExportConfig,
    ) -> Result<ChromeTraceExportOutput, InspectorError> {
        let (document, captured_frames) = Self::export_document_with_frame_count(ring, config);
        let json = if config.pretty {
            serde_json::to_string_pretty(&document)
        } else {
            serde_json::to_string(&document)
        }
        .map_err(|err| InspectorError::Serialization {
            format: "chrome_trace_json",
            message: err.to_string(),
        })?;

        let frame_index_range = document.metadata.frame_range;
        let event_count = document.trace_events.len();
        let bytes = json.len();
        let sha256 = compute_sha256_hex(json.as_bytes());

        Ok(ChromeTraceExportOutput {
            document,
            json,
            event_count,
            captured_frames,
            frame_index_range,
            bytes,
            sha256,
        })
    }
}

/// Computes a standard FIPS 180-4 SHA-256 hex digest without external crate dependencies.
#[must_use]
pub fn compute_sha256_hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    compute_sha256_hex_into(data, &mut out);
    out
}

/// Computes a standard FIPS 180-4 SHA-256 hex digest directly into `out` with zero heap
/// allocations when `out` has at least 64 bytes of capacity.
pub fn compute_sha256_hex_into(data: &[u8], out: &mut String) {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut w = [0_u32; 64];

    let compress = |state: &mut [u32; 8], w: &mut [u32; 64], chunk: &[u8]| {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    };

    let chunks = data.chunks_exact(64);
    let rem = chunks.remainder();
    for chunk in chunks {
        compress(&mut state, &mut w, chunk);
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0_u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let tail_len = if rem.len() < 56 { 64 } else { 128 };
    tail[tail_len - 8..tail_len].copy_from_slice(&bit_len.to_be_bytes());
    for chunk in tail[..tail_len].chunks_exact(64) {
        compress(&mut state, &mut w, chunk);
    }

    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.clear();
    for word in state {
        for byte in word.to_be_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
}

#[must_use]
pub fn percentiles_from_report_stage(report: &FlamegraphReport, stage: Stage) -> PerfPercentiles {
    report
        .stage_totals_us
        .get(&stage)
        .copied()
        .unwrap_or_default()
}

fn select_frames_for_window(
    ring: &FrameSpanRingBuffer,
    last_n_frames: Option<usize>,
    frame_range: Option<(u64, u64)>,
) -> Vec<FrameRecordMeta> {
    let all = ring.completed_frames();
    if let Some((start_idx, end_idx)) = frame_range {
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

    if let Some(last_n) = last_n_frames {
        if last_n == 0 {
            return Vec::new();
        }
        if all.len() > last_n {
            return all[all.len() - last_n..].to_vec();
        }
    }
    all
}

fn compute_direct_child_ns_into(spans: &[SpanRecord], by_parent: &mut BTreeMap<u32, u64>) {
    by_parent.clear();
    for span in spans {
        if span.parent_id != 0 {
            let entry = by_parent.entry(span.parent_id).or_insert(0);
            *entry = entry.saturating_add(span.duration_ns);
        }
    }
}

fn ns_to_us_f64(ns: u64) -> f64 {
    (ns as f64) / 1_000.0
}

fn round_4_decimals(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn round_6_decimals(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::{AllocSnapshot, FrameRingConfig, SpanCategory};

    use super::*;

    fn build_sample_ring() -> FrameSpanRingBuffer {
        let mut ring = FrameSpanRingBuffer::new(FrameRingConfig {
            max_frames: 16,
            max_spans_per_frame: 32,
            max_total_spans: 256,
            max_interned_names: 32,
        });

        for frame_idx in 1..=3_u64 {
            let base = frame_idx * 20_000_000;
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
                    AllocSnapshot::default(),
                )
                .expect("physics span");

            ring.record_span(
                "rapier_step",
                SpanCategory::Physics,
                Some(Stage::FixedUpdate),
                frame_idx,
                base + 200_000,
                1_500_000,
                AllocSnapshot::new(1, 64),
            );
            ring.exit_span(phys_tok, base + 2_200_000, AllocSnapshot::new(2, 128));

            ring.record_span(
                "animation_fixed_step",
                SpanCategory::Animation,
                Some(Stage::FixedUpdate),
                frame_idx,
                base + 2_200_000,
                800_000,
                AllocSnapshot::default(),
            );
            ring.exit_span(stage_tok, base + 3_000_000, AllocSnapshot::default());
            ring.end_frame(base + 4_000_000, 1, false);
        }

        ring
    }

    #[test]
    fn sha256_matches_nist_standard_vectors() {
        assert_eq!(
            compute_sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            compute_sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn summarize_flamegraph_builds_deterministic_node_tree() {
        let ring = build_sample_ring();
        let summary_a = summarize_flamegraph(&ring, &FlamegraphQuery::default());
        let summary_b = summarize_flamegraph(&ring, &FlamegraphQuery::default());
        assert_eq!(summary_a, summary_b);
        assert_eq!(summary_a.captured_frames, 3);
        assert_eq!(summary_a.frame_index_range, Some([1, 3]));
        assert_eq!(summary_a.node_tree.len(), 1);
        assert_eq!(summary_a.node_tree[0].name, "Frame");
        assert_eq!(summary_a.node_tree[0].call_count, 3);
        assert_eq!(summary_a.node_tree[0].children[0].name, "FixedUpdate");
        assert_eq!(
            summary_a.node_tree[0].children[0].children[0].name,
            "physics_fixed_step"
        );
        assert_eq!(
            summary_a.node_tree[0].children[0].children[0].children[0].name,
            "rapier_step"
        );
    }

    #[test]
    fn chrome_trace_exporter_is_byte_deterministic_and_schema_valid() {
        let ring = build_sample_ring();
        let config = ChromeTraceExportConfig {
            last_n_frames: Some(3),
            entity_count: 128,
            ..ChromeTraceExportConfig::default()
        };
        let out_a = ChromeTraceExporter::export(&ring, &config).expect("export a");
        let out_b = ChromeTraceExporter::export(&ring, &config).expect("export b");
        assert_eq!(out_a.json, out_b.json);
        assert_eq!(out_a.sha256, out_b.sha256);
        assert_eq!(out_a.captured_frames, 3);
        assert_eq!(out_a.frame_index_range, Some([1, 3]));

        let parsed: ChromeTraceDocument =
            serde_json::from_str(&out_a.json).expect("valid chrome trace json");
        assert_eq!(parsed.display_time_unit, "ms");
        assert_eq!(parsed.metadata.engine, "unbound-engine");
        assert_eq!(parsed.metadata.schema_version, 1);
        assert_eq!(parsed.trace_events[0].ph, "M");
        assert_eq!(parsed.trace_events[0].name, "thread_name");
        assert!(
            parsed
                .trace_events
                .iter()
                .any(|e| e.ph == "X" && e.name == "physics_fixed_step")
        );
        assert!(
            parsed
                .trace_events
                .iter()
                .any(|e| e.ph == "C" && e.name == "frame_budget")
        );
    }
}

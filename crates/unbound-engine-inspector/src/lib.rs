//! `unbound-engine-inspector`：AI-First 三层同心圆可观测与轻量编辑基础框架。
//!
//! 严格按 Cargo Feature 裁剪（发布构建零编辑器/UI 残留）：
//! - **第一层（默认，零 UI / 零 GPU）**：[`HeadlessInspector`]、[`InspectorComponentRegistry`]、
//!   [`SceneUndoManager`]、[`PieSession`]、[`ReplayBisector`] 与 [`CompressedTimeline`]，提供基于
//!   `#[derive(Inspectable)]` 的纯 CPU 无头观测/控制协议、携带 6 子层 [`LayeredWorldHash`] 与帧预算摘要的
//!   确定性 JSON/RON 世界摘要、`.replay` `O(log N)` 失步二分诊断、关键帧 + 增量压缩时间线与预算受控
//!   AI-First 诊断导出、按场景隔离 Undo/Redo（含拖拽合并）及统一复用 L0 [`PieParticipant`] 的双 `World`
//!   快照 PIE（含 `catch_unwind` 兜底）。
//! - **第二层（`debug-overlay` Feature）**：[`DebugOverlayState`]（默认热键 `Ctrl+Shift+D`，支持覆写）
//!   聚焦 3D 专属调试面板（物理/寻路/相机臂/包围盒线框开关与只读 ECS 实体检查），并将 3D 渲染与帧统计指标
//!   通过统一性能指标契约汇入 `unbound-app` 性能浮层。
//! - **第三层（`editor` Feature）**：[`EditorShell`] 接入 `unbound-ui` 编辑器控件（场景树多选与行尾显隐/锁定图标、
//!   多轴 `PropertyGrid`、`DockTree` 序列化、`ShortcutScope` 快捷键隔离与视口输入穿透仲裁）。

pub mod bisect;
pub mod diff;
pub mod error;
pub mod pie;
pub mod protocol;
pub mod registry;
pub mod timeline;
pub mod timeline_codec;
pub mod undo;

#[cfg(feature = "debug-overlay")]
pub mod overlay;

#[cfg(feature = "editor")]
pub mod controller;
#[cfg(feature = "editor")]
pub mod editor;

pub use bisect::{
    DEFAULT_REPRO_POST_TICKS, DEFAULT_REPRO_PRE_TICKS, DivergenceReport, EntityComponentDiff,
    EntityDiffSummary, LayerDivergence, MAX_TOP_ENTITY_DIFFS, MinimalReproSlice,
    REPRO_SLICE_SCHEMA_VERSION, ReplayBisector, ReplayCheckpoint, ReproReplayVerification,
    ReproSliceConfig, ReproSliceFrame, ReproSliceMetadata, ReproSliceWindow,
    compute_top_entity_diffs, compute_top_n_entity_diffs, format_input_window,
    summarize_top_n_entity_diffs,
};
pub use diff::{WorldLayerDiff, WorldSummaryDiff, diff_world_summaries};
pub use error::InspectorError;
pub use pie::{PieExitReport, PieParticipant, PieSession, PieState, PieStepOutcome};
pub use protocol::{
    ComponentTypeMask, EntityFilterQuery, EntityQuery, FilteredEntityRecord, FilteredWorldSnapshot,
    FrameBudgetSummary, HeadlessCommand, HeadlessInspector, HeadlessResponse,
    SerializedLayeredWorldHash, SnapshotCursor, SnapshotFormat, SpatialAabb, StepExecutionReport,
    SubsystemHashes, WorldSummary, compute_app_ecs_hash, compute_app_layered_world_hash,
    compute_app_world_hash,
};
pub use registry::{
    ComponentSnapshot, EntityName, EntityPersistentId, EntitySnapshot, FieldSnapshot,
    InspectorComponentRegistry, SnapshotFieldKind, find_entity_by_bits,
};
pub use timeline::{DEFAULT_TIMELINE_CAPACITY, FrameTimelineRing, FrameTimelineSnapshot};
pub use timeline_codec::{
    CompressedTimeline, CompressedTimelineFrame, DEFAULT_KEYFRAME_INTERVAL, DiagnosticExportBudget,
    DiagnosticExportBundle, DiagnosticExportFormat, DiagnosticExportFrame,
    DiagnosticExportMetadata, DiagnosticExportOutput, EntityDelta, KeyframeIndexEntry,
    TIMELINE_BINARY_MAGIC, TIMELINE_CODEC_SCHEMA_VERSION, TimelineCodecConfig,
    TimelineCompressionStats, TimelineEncoder, TimelineFrameDelta, export_timeline_diagnostic,
};
pub use unbound_engine_core::{HashLayer, LayerHashDiff, LayeredWorldHash};
pub use undo::{FieldEditCommand, MergeKey, SceneUndoManager, SceneUndoStack};

#[cfg(feature = "debug-overlay")]
pub use overlay::{
    DEBUG_OVERLAY_TOGGLE_COMMAND_ID, DEFAULT_DEBUG_OVERLAY_HOTKEY, DEFAULT_TIMING_WINDOW,
    DebugOverlayState, DebugOverlaySummary, DebugVizToggles, FrameTimingStats, PERF_METRIC_CULLING,
    PERF_METRIC_DRAW_CALLS, PERF_METRIC_FIXED_UPDATE, PERF_METRIC_GROUP_3D,
    PERF_METRIC_RENDER_PASSES, PERF_METRIC_TRIANGLES, PERF_METRIC_VRAM,
};

#[cfg(feature = "editor")]
pub use controller::{
    EditorController, EditorHealth, EditorPieExitSummary, EntityBounds, PlayStepGateOutcome,
    ViewportEntityObservation, ViewportObservationSnapshot,
};

#[cfg(feature = "editor")]
pub use editor::{
    DOCK_CONTENT_DIAGNOSTICS, DOCK_CONTENT_HIERARCHY, DOCK_CONTENT_INSPECTOR,
    DOCK_CONTENT_VIEWPORT, EditorDockLayout, EditorShell, EditorShortcutRouter,
    EditorViewportShell, EntityEditorFlags, HIERARCHY_ACTION_LOCK, HIERARCHY_ACTION_VISIBILITY,
    InspectorPropertyPanel, PropertyRowBinding, SceneHierarchyPanel,
};

/// 返回当前构建是否启用了 `debug-overlay` 调试覆盖层 Feature。
#[must_use]
pub const fn debug_overlay_enabled() -> bool {
    cfg!(feature = "debug-overlay")
}

/// 返回当前构建是否启用了 `editor` 一体化场景编辑器 Feature。
#[must_use]
pub const fn editor_enabled() -> bool {
    cfg!(feature = "editor")
}

#[cfg(test)]
mod tests {
    use std::hint::black_box;

    use super::{debug_overlay_enabled, editor_enabled};

    #[test]
    fn editor_feature_implies_debug_overlay() {
        if black_box(editor_enabled()) {
            assert!(black_box(debug_overlay_enabled()));
        }
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}

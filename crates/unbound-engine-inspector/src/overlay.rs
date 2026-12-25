//! 第二层：`debug-overlay`（F12 调试覆盖层，按 Feature 可裁剪）。
//!
//! 消费 `unbound-3d-render` 的 [`RenderDiagnosticsSnapshot`] 与主循环 [`FrameReport`]，
//! 提供纯 CPU 无头可测的 FPS/帧时间统计、DrawCall/三角形/剔除统计与轻量只读实体检查面板状态。

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use unbound_3d_render::{CullingDiagnostics, RenderDiagnosticsSnapshot, RenderPassStatus};
use unbound_engine_core::{Entity, FrameReport, World};

use crate::error::InspectorError;
use crate::registry::{EntitySnapshot, InspectorComponentRegistry};

/// 默认帧时间滑动窗口容量（用于平滑计算平均/峰值帧耗时与 FPS）。
pub const DEFAULT_TIMING_WINDOW: usize = 60;

/// Pure-data debug visualization toggles for runtime overlay subsystems.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DebugVizToggles {
    /// Physics colliders and kinematic character controller (KCC) debug visualization.
    #[serde(default)]
    pub physics_kcc: bool,
    /// Camera spring-arm and collision probe debug visualization.
    #[serde(default)]
    pub camera_arm: bool,
    /// Navigation mesh polygon and off-mesh link debug visualization.
    #[serde(default)]
    pub navmesh: bool,
    /// Crowd flow-field vector grid debug visualization.
    #[serde(default)]
    pub flow_field: bool,
    /// Skinned mesh bounding volume debug visualization.
    #[serde(default)]
    pub skin_bounds: bool,
}

impl DebugVizToggles {
    /// Creates a new toggle set with all debug visualization flags disabled (`false`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            physics_kcc: false,
            camera_arm: false,
            navmesh: false,
            flow_field: false,
            skin_bounds: false,
        }
    }

    /// Returns `true` if any debug visualization flag is currently enabled.
    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.physics_kcc
            || self.camera_arm
            || self.navmesh
            || self.flow_field
            || self.skin_bounds
    }

    /// Resets all debug visualization toggles back to `false` (PIE zero-leak guarantee).
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

/// 纯确定性帧计时统计（由主循环显式注入 `frame_dt`，严禁读取系统墙钟）。
#[derive(Debug, Clone, PartialEq)]
pub struct FrameTimingStats {
    window_capacity: usize,
    samples_ms: VecDeque<f32>,
    last_frame_ms: f32,
    last_fixed_steps: u32,
    last_tick: u64,
    last_frame_count: u64,
}

impl Default for FrameTimingStats {
    fn default() -> Self {
        Self::new(DEFAULT_TIMING_WINDOW)
    }
}

impl FrameTimingStats {
    /// 创建指定窗口容量的帧计时统计器。
    #[must_use]
    pub fn new(window_capacity: usize) -> Self {
        let cap = window_capacity.max(1);
        Self {
            window_capacity: cap,
            samples_ms: VecDeque::with_capacity(cap),
            last_frame_ms: 0.0,
            last_fixed_steps: 0,
            last_tick: 0,
            last_frame_count: 0,
        }
    }

    /// 记入一帧的逻辑帧间隔（秒）与主循环 [`FrameReport`]。
    pub fn record(&mut self, frame_dt_seconds: f32, report: FrameReport) {
        let clamped = if frame_dt_seconds.is_finite() && frame_dt_seconds > 0.0 {
            frame_dt_seconds * 1000.0
        } else {
            0.0
        };
        if self.samples_ms.len() >= self.window_capacity {
            let _ = self.samples_ms.pop_front();
        }
        self.samples_ms.push_back(clamped);
        self.last_frame_ms = clamped;
        self.last_fixed_steps = report.fixed_steps;
        self.last_tick = report.tick;
        self.last_frame_count = report.frame_count;
    }

    /// 返回最近一帧耗时（毫秒）。
    #[must_use]
    pub const fn last_frame_ms(&self) -> f32 {
        self.last_frame_ms
    }

    /// 返回滑动窗口平均帧耗时（毫秒）。
    #[must_use]
    pub fn avg_frame_ms(&self) -> f32 {
        if self.samples_ms.is_empty() {
            return 0.0;
        }
        let sum: f32 = self.samples_ms.iter().copied().sum();
        sum / (self.samples_ms.len() as f32)
    }

    /// 返回滑动窗口最大帧耗时（毫秒）。
    #[must_use]
    pub fn max_frame_ms(&self) -> f32 {
        self.samples_ms.iter().copied().fold(0.0_f32, f32::max)
    }

    /// 基于滑动窗口平均帧耗时推算的 FPS。
    #[must_use]
    pub fn fps(&self) -> f32 {
        let avg = self.avg_frame_ms();
        if avg > 1e-4 { 1000.0 / avg } else { 0.0 }
    }

    /// 返回最近一帧执行的固定仿真步数。
    #[must_use]
    pub const fn last_fixed_steps(&self) -> u32 {
        self.last_fixed_steps
    }

    /// 返回最新累计仿真 Tick。
    #[must_use]
    pub const fn last_tick(&self) -> u64 {
        self.last_tick
    }

    /// 返回最新累计渲染帧计数。
    #[must_use]
    pub const fn last_frame_count(&self) -> u64 {
        self.last_frame_count
    }

    /// 返回当前窗口内已采集的样本数。
    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.samples_ms.len()
    }

    /// 清空全部计时样本与计数（PIE 零泄漏重置）。
    pub fn reset(&mut self) {
        self.samples_ms.clear();
        self.last_frame_ms = 0.0;
        self.last_fixed_steps = 0;
        self.last_tick = 0;
        self.last_frame_count = 0;
    }
}

/// F12 调试层对外导出的结构化诊断面板摘要（纯数据可序列化）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DebugOverlaySummary {
    /// 调试层当前是否可见（F12 切换）。
    pub visible: bool,
    /// 平滑帧率（FPS）。
    pub fps: f32,
    /// 最近一帧耗时（毫秒）。
    pub frame_time_ms: f32,
    /// 窗口平均帧耗时（毫秒）。
    pub avg_frame_time_ms: f32,
    /// 窗口峰值帧耗时（毫秒）。
    pub max_frame_time_ms: f32,
    /// 最近一帧执行的 `FixedUpdate` 次数。
    pub fixed_steps: u32,
    /// 当前仿真 Tick。
    pub tick: u64,
    /// 当前累计 DrawCall 次数。
    pub draw_calls: u32,
    /// 当前累计提交三角形总数。
    pub triangles: u64,
    /// 当前实际执行的 Render Graph Pass 数。
    pub executed_pass_count: u32,
    /// 当前被死 Pass 剔除的 Pass 数。
    pub culled_pass_count: u32,
    /// 活跃执行的 Pass 名称列表（按执行序）。
    pub executed_pass_names: Vec<String>,
    /// 视锥/BVH 剔除统计。
    pub culling: CullingDiagnostics,
    /// 当前 GPU 显存占用（字节）。
    pub vram_bytes: u64,
    /// 当前只读检查面板锁定的实体编码位（若有）。
    pub inspected_entity_bits: Option<u64>,
    /// Active debug visualization toggles.
    #[serde(default)]
    pub viz_toggles: DebugVizToggles,
}

/// 第二层 F12 调试覆盖层完整运行态。
#[derive(Debug, Clone, Default)]
pub struct DebugOverlayState {
    visible: bool,
    timing: FrameTimingStats,
    diagnostics: RenderDiagnosticsSnapshot,
    inspected_entity: Option<EntitySnapshot>,
    viz_toggles: DebugVizToggles,
}

impl DebugOverlayState {
    /// 创建默认隐藏（按 F12 唤起）的调试覆盖层状态。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 切换调试层显示状态（对应 F12 快捷键）并返回切换后的可见性。
    pub fn toggle(&mut self) -> bool {
        self.visible = !self.visible;
        self.visible
    }

    /// 显式设置调试层可见性。
    pub fn set_visible(&mut self, visible: bool) {
        self.visible = visible;
    }

    /// 查询调试层当前是否可见。
    #[must_use]
    pub const fn is_visible(&self) -> bool {
        self.visible
    }

    /// 返回帧计时统计只读引用。
    #[must_use]
    pub const fn timing(&self) -> &FrameTimingStats {
        &self.timing
    }

    /// 返回最近一帧的 [`RenderDiagnosticsSnapshot`] 只读引用。
    #[must_use]
    pub const fn render_diagnostics(&self) -> &RenderDiagnosticsSnapshot {
        &self.diagnostics
    }

    /// 返回当前轻量只读实体检查面板的快照（若有）。
    #[must_use]
    pub const fn inspected_entity(&self) -> Option<&EntitySnapshot> {
        self.inspected_entity.as_ref()
    }

    /// Returns a copy of the active debug visualization toggles.
    #[must_use]
    pub const fn viz_toggles(&self) -> DebugVizToggles {
        self.viz_toggles
    }

    /// Returns a mutable reference to the debug visualization toggles.
    #[must_use]
    pub fn viz_toggles_mut(&mut self) -> &mut DebugVizToggles {
        &mut self.viz_toggles
    }

    /// Replaces the active debug visualization toggles.
    pub fn set_viz_toggles(&mut self, toggles: DebugVizToggles) {
        self.viz_toggles = toggles;
    }

    /// 注入本帧主循环报告与 `unbound-3d` 渲染诊断快照。
    pub fn update_frame(
        &mut self,
        frame_dt_seconds: f32,
        report: FrameReport,
        diagnostics: RenderDiagnosticsSnapshot,
    ) {
        self.timing.record(frame_dt_seconds, report);
        self.diagnostics = diagnostics;
    }

    /// 以只读方式刷新轻量实体检查面板快照。
    pub fn inspect_entity(
        &mut self,
        world: &World,
        entity: Entity,
        registry: &InspectorComponentRegistry,
    ) -> Result<&EntitySnapshot, InspectorError> {
        let snapshot = registry.inspect_entity(world, entity)?;
        self.inspected_entity = Some(snapshot);
        self.inspected_entity
            .as_ref()
            .ok_or(InspectorError::EntityNotFound {
                entity_bits: entity.to_bits().get(),
            })
    }

    /// 清空当前只读检查面板选中的实体。
    pub fn clear_inspected_entity(&mut self) {
        self.inspected_entity = None;
    }

    /// 导出结构化诊断面板摘要（供 UI 渲染或无头断言消费）。
    #[must_use]
    pub fn summary(&self) -> DebugOverlaySummary {
        let executed_pass_names = self
            .diagnostics
            .passes
            .iter()
            .filter(|p| p.status == RenderPassStatus::Executed)
            .map(|p| p.name.clone())
            .collect();

        DebugOverlaySummary {
            visible: self.visible,
            fps: self.timing.fps(),
            frame_time_ms: self.timing.last_frame_ms(),
            avg_frame_time_ms: self.timing.avg_frame_ms(),
            max_frame_time_ms: self.timing.max_frame_ms(),
            fixed_steps: self.timing.last_fixed_steps(),
            tick: self.timing.last_tick(),
            draw_calls: self.diagnostics.draw_calls,
            triangles: self.diagnostics.triangles,
            executed_pass_count: self.diagnostics.executed_pass_count,
            culled_pass_count: self.diagnostics.culled_pass_count,
            executed_pass_names,
            culling: self.diagnostics.culling,
            vram_bytes: self.diagnostics.vram_bytes,
            inspected_entity_bits: self.inspected_entity.as_ref().map(|e| e.entity_bits),
            viz_toggles: self.viz_toggles,
        }
    }

    /// 彻底重置调试覆盖层状态（保留空诊断快照、清空计时与选中实体，遵循 PIE 零泄漏）。
    pub fn reset(&mut self) {
        self.visible = false;
        self.timing.reset();
        self.diagnostics = RenderDiagnosticsSnapshot::default();
        self.inspected_entity = None;
        self.viz_toggles.reset();
    }
}

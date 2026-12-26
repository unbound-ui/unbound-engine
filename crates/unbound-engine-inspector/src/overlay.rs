//! 第二层：`debug-overlay`（`Ctrl+Shift+D` 3D 调试覆盖层，按 Feature 可裁剪）。
//!
//! 聚焦 3D 引擎专属调试面板（物理/寻路/相机臂/包围盒线框开关与轻量只读 ECS 实体检查），
//! 不再重复绘制独立 FPS 小窗；3D 渲染与帧统计指标通过 [`DebugOverlayState::performance_custom_metrics`]
//! 与 [`DebugOverlayState::sync_performance_metrics`] 统一汇入 `unbound-app` 性能浮层契约。

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use unbound_3d_render::{CullingDiagnostics, RenderDiagnosticsSnapshot, RenderPassStatus};
use unbound_engine_core::{Entity, FrameReport, World};
use unbound_ui::app::AppContext;
use unbound_ui::input::InputChord;
use unbound_ui::widgets::{CustomMetric, PerformanceSnapshot};

use crate::error::InspectorError;
use crate::registry::{EntitySnapshot, InspectorComponentRegistry};

/// 默认帧时间滑动窗口容量（用于平滑计算平均/峰值帧耗时与仿真步统计）。
pub const DEFAULT_TIMING_WINDOW: usize = 60;

/// 3D 调试覆盖层默认切换热键（`Ctrl+Shift+D`，与 `unbound-app` 的 `Ctrl+Shift+I/C/O`
/// 构成统一的防误触调试快捷键家族，不再占用单键 `F12`）。
pub const DEFAULT_DEBUG_OVERLAY_HOTKEY: InputChord =
    InputChord::character('d').with_ctrl().with_shift();

/// 3D 调试覆盖层切换命令标识（供快捷键路由器与编辑器外壳复用）。
pub const DEBUG_OVERLAY_TOGGLE_COMMAND_ID: &str = "inspector.debug_overlay.toggle";

/// 汇入 `unbound-app` 统一性能浮层的 3D 引擎指标逻辑分组名。
pub const PERF_METRIC_GROUP_3D: &str = "3D Engine";

/// 统一性能浮层自定义指标键名：`FixedUpdate` 步数与帧耗时摘要。
pub const PERF_METRIC_FIXED_UPDATE: &str = "3D FixedUpdate";

/// 统一性能浮层自定义指标键名：3D DrawCall 次数。
pub const PERF_METRIC_DRAW_CALLS: &str = "3D DrawCalls";

/// 统一性能浮层自定义指标键名：3D 提交三角形总数。
pub const PERF_METRIC_TRIANGLES: &str = "3D Triangles";

/// 统一性能浮层自定义指标键名：Render Graph 执行与剔除 Pass 统计。
pub const PERF_METRIC_RENDER_PASSES: &str = "3D Render Passes";

/// 统一性能浮层自定义指标键名：视锥/BVH 实例剔除统计。
pub const PERF_METRIC_CULLING: &str = "3D Culling";

/// 统一性能浮层自定义指标键名：3D 显存占用估算。
pub const PERF_METRIC_VRAM: &str = "3D VRAM";

/// 面向运行期调试覆盖层子系统的纯数据 3D 线框可视化开关集合。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DebugVizToggles {
    /// 物理碰撞体与运动学角色控制器（KCC）调试线框开关。
    #[serde(default)]
    pub physics_kcc: bool,
    /// 相机弹簧臂与碰撞探针调试线框开关。
    #[serde(default)]
    pub camera_arm: bool,
    /// 导航网格多边形与跨网格连接调试线框开关。
    #[serde(default)]
    pub navmesh: bool,
    /// 群体流场向量网格调试线框开关。
    #[serde(default)]
    pub flow_field: bool,
    /// 蒙皮网格包围体调试线框开关。
    #[serde(default)]
    pub skin_bounds: bool,
}

impl DebugVizToggles {
    /// 创建全部 3D 调试线框开关均关闭（`false`）的初始集合。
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

    /// 返回当前是否启用了任意一项 3D 调试线框可视化。
    #[must_use]
    pub const fn any_enabled(&self) -> bool {
        self.physics_kcc || self.camera_arm || self.navmesh || self.flow_field || self.skin_bounds
    }

    /// 将全部 3D 调试线框开关复位为 `false`（PIE 零泄漏保证）。
    pub fn reset(&mut self) {
        *self = Self::new();
    }
}

/// 纯确定性帧计时与仿真步统计（由主循环显式注入 `frame_dt`，严禁读取系统墙钟）。
///
/// 统计结果用于向 `unbound-app` 统一性能浮层提供 3D `FixedUpdate` / 帧耗时补充指标，
/// 不再驱动独立重复的 FPS 小窗。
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

    /// 基于滑动窗口平均帧耗时推算的参考 FPS（仅供诊断计算，不用于独立 FPS 小窗绘制）。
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

/// 3D 调试面板对外导出的结构化状态摘要（纯数据可序列化，不含重复的独立 FPS 小窗字段）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DebugOverlaySummary {
    /// 3D 调试面板当前是否可见（默认由 `Ctrl+Shift+D` 切换）。
    pub visible: bool,
    /// 当前生效的切换热键（默认 `Some(Ctrl+Shift+D)`，`None` 表示禁用快捷键切换）。
    pub toggle_hotkey: Option<InputChord>,
    /// 最近一帧执行的 `FixedUpdate` 次数。
    pub fixed_steps: u32,
    /// 当前仿真 Tick。
    pub tick: u64,
    /// 当前累计 3D DrawCall 次数。
    pub draw_calls: u32,
    /// 当前累计提交 3D 三角形总数。
    pub triangles: u64,
    /// 当前实际执行的 Render Graph Pass 数。
    pub executed_pass_count: u32,
    /// 当前被死 Pass 剔除的 Pass 数。
    pub culled_pass_count: u32,
    /// 活跃执行的 Pass 名称列表（按执行序）。
    pub executed_pass_names: Vec<String>,
    /// 视锥/BVH 剔除统计。
    pub culling: CullingDiagnostics,
    /// 当前 3D GPU 显存占用（字节）。
    pub vram_bytes: u64,
    /// 当前只读检查面板锁定的实体编码位（若有）。
    pub inspected_entity_bits: Option<u64>,
    /// 当前激活的 3D 调试线框可视化开关集合。
    #[serde(default)]
    pub viz_toggles: DebugVizToggles,
}

/// 第二层 3D 调试覆盖层完整运行态（默认热键 `Ctrl+Shift+D`，支持调用方覆写）。
#[derive(Debug, Clone)]
pub struct DebugOverlayState {
    visible: bool,
    toggle_hotkey: Option<InputChord>,
    timing: FrameTimingStats,
    diagnostics: RenderDiagnosticsSnapshot,
    inspected_entity: Option<EntitySnapshot>,
    viz_toggles: DebugVizToggles,
}

impl Default for DebugOverlayState {
    fn default() -> Self {
        Self::new()
    }
}

impl DebugOverlayState {
    /// 创建默认隐藏、默认切换热键为 `Ctrl+Shift+D` 的 3D 调试覆盖层状态。
    #[must_use]
    pub fn new() -> Self {
        Self {
            visible: false,
            toggle_hotkey: Some(DEFAULT_DEBUG_OVERLAY_HOTKEY),
            timing: FrameTimingStats::default(),
            diagnostics: RenderDiagnosticsSnapshot::default(),
            inspected_entity: None,
            viz_toggles: DebugVizToggles::new(),
        }
    }

    /// 以构建器方式覆写调试层切换热键（传 `None` 表示禁用热键触发；自动规范化字符大小写）。
    #[must_use]
    pub const fn with_toggle_hotkey(mut self, hotkey: Option<InputChord>) -> Self {
        self.toggle_hotkey = match hotkey {
            Some(chord) => Some(chord.normalized()),
            None => None,
        };
        self
    }

    /// 返回当前生效的切换热键（默认 `Some(Ctrl+Shift+D)`）。
    #[must_use]
    pub const fn toggle_hotkey(&self) -> Option<InputChord> {
        self.toggle_hotkey
    }

    /// 运行期覆写调试层切换热键（传 `None` 表示禁用热键触发；自动规范化字符大小写）。
    pub const fn set_toggle_hotkey(&mut self, hotkey: Option<InputChord>) {
        self.toggle_hotkey = match hotkey {
            Some(chord) => Some(chord.normalized()),
            None => None,
        };
    }

    /// 将切换热键恢复为默认值 `Ctrl+Shift+D`。
    pub const fn reset_toggle_hotkey(&mut self) {
        self.toggle_hotkey = Some(DEFAULT_DEBUG_OVERLAY_HOTKEY);
    }

    /// 处理一次键盘和弦输入：若命中当前配置的切换热键则切换可见性并返回 `true`。
    ///
    /// 默认仅响应 `Ctrl+Shift+D`（自动忽略字符大小写差异），绝不响应未配置的单键 `F12`。
    pub fn handle_hotkey(&mut self, chord: InputChord) -> bool {
        let Some(expected) = self.toggle_hotkey else {
            return false;
        };
        if chord.normalized() == expected {
            let _ = self.toggle();
            true
        } else {
            false
        }
    }

    /// 切换 3D 调试面板显示状态并返回切换后的可见性。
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

    /// 返回当前激活的 3D 调试线框可视化开关副本。
    #[must_use]
    pub const fn viz_toggles(&self) -> DebugVizToggles {
        self.viz_toggles
    }

    /// 返回 3D 调试线框可视化开关的可变引用。
    #[must_use]
    pub fn viz_toggles_mut(&mut self) -> &mut DebugVizToggles {
        &mut self.viz_toggles
    }

    /// 替换当前激活的 3D 调试线框可视化开关集合。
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

    /// 生成面向 `unbound-app` 统一性能浮层（`Ctrl+Shift+O`）的 3D 渲染与帧统计 [`CustomMetric`] 列表。
    ///
    /// 统一汇入 `FixedUpdate` 步数、3D DrawCall、三角形数、Render Graph Pass 执行/剔除统计、
    /// 实例剔除统计与 3D 显存占用，避免在 3D 调试层重复维护独立 FPS 小窗。
    #[must_use]
    pub fn performance_custom_metrics(&self) -> Vec<CustomMetric> {
        let executed_pass_names: Vec<&str> = self
            .diagnostics
            .passes
            .iter()
            .filter(|p| p.status == RenderPassStatus::Executed)
            .map(|p| p.name.as_str())
            .collect();

        let mut render_passes_metric = CustomMetric::new(
            PERF_METRIC_RENDER_PASSES,
            format!(
                "{} exec / {} culled",
                self.diagnostics.executed_pass_count, self.diagnostics.culled_pass_count
            ),
        )
        .with_group(PERF_METRIC_GROUP_3D);
        if !executed_pass_names.is_empty() {
            render_passes_metric = render_passes_metric.with_detail(executed_pass_names.join(", "));
        }

        vec![
            CustomMetric::new(
                PERF_METRIC_FIXED_UPDATE,
                format!("{} steps", self.timing.last_fixed_steps()),
            )
            .with_detail(format!(
                "tick {} | frame {} | avg {:.2} ms",
                self.timing.last_tick(),
                self.timing.last_frame_count(),
                self.timing.avg_frame_ms()
            ))
            .with_group(PERF_METRIC_GROUP_3D),
            CustomMetric::new(
                PERF_METRIC_DRAW_CALLS,
                self.diagnostics.draw_calls.to_string(),
            )
            .with_detail(format!(
                "{} batches",
                self.diagnostics.culling.total_batches
            ))
            .with_group(PERF_METRIC_GROUP_3D),
            CustomMetric::new(
                PERF_METRIC_TRIANGLES,
                self.diagnostics.triangles.to_string(),
            )
            .with_group(PERF_METRIC_GROUP_3D),
            render_passes_metric,
            CustomMetric::new(
                PERF_METRIC_CULLING,
                format!(
                    "{}/{} visible",
                    self.diagnostics.culling.visible_instances,
                    self.diagnostics.culling.total_instances
                ),
            )
            .with_detail(format!(
                "main -{} | shadow -{}",
                self.diagnostics.culling.main_view_culled_instances,
                self.diagnostics.culling.shadow_view_culled_instances
            ))
            .with_group(PERF_METRIC_GROUP_3D),
            CustomMetric::new(
                PERF_METRIC_VRAM,
                format_vram_bytes(self.diagnostics.vram_bytes),
            )
            .with_detail(format!("{} B", self.diagnostics.vram_bytes))
            .with_group(PERF_METRIC_GROUP_3D),
        ]
    }

    /// 将当前 3D 渲染与帧统计指标推送至 `unbound-app` 的 [`AppContext`] 统一性能浮层通道。
    pub fn sync_performance_metrics(&self, ctx: &mut AppContext) {
        for metric in self.performance_custom_metrics() {
            ctx.set_custom_perf_metric(metric.label, metric.value, metric.detail);
        }
    }

    /// 清空已推送至 [`AppContext`] 统一性能浮层的自定义指标（用于退出 PIE 或卸载场景）。
    pub fn clear_performance_metrics(ctx: &mut AppContext) {
        ctx.clear_custom_perf_metrics();
    }

    /// 将当前 3D 渲染与帧统计指标按 `label` 幂等合并写入 [`PerformanceSnapshot::custom_metrics`]。
    ///
    /// 保留快照中已有的非 3D 业务自定义指标，更新同名 3D 指标并追加缺失项。
    pub fn apply_to_performance_snapshot(&self, snapshot: &mut PerformanceSnapshot) {
        for metric in self.performance_custom_metrics() {
            if let Some(existing) = snapshot
                .custom_metrics
                .iter_mut()
                .find(|entry| entry.label == metric.label)
            {
                *existing = metric;
            } else {
                snapshot.custom_metrics.push(metric);
            }
        }
    }

    /// 导出结构化 3D 调试面板摘要（供 UI 渲染或无头断言消费）。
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
            toggle_hotkey: self.toggle_hotkey,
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

    /// 彻底重置调试覆盖层瞬态运行态（保留调用方配置的切换热键，清空计时、诊断、选中实体与线框开关，遵循 PIE 零泄漏）。
    pub fn reset(&mut self) {
        self.visible = false;
        self.timing.reset();
        self.diagnostics = RenderDiagnosticsSnapshot::default();
        self.inspected_entity = None;
        self.viz_toggles.reset();
    }
}

/// 将 64 位显存字节数格式化为紧凑英文单位字符串。
#[must_use]
fn format_vram_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    if bytes >= 1_073_741_824 {
        format!("{:.2} GiB", bytes as f64 / GIB)
    } else if bytes >= 1_048_576 {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use unbound_3d_render::{
        CullingDiagnostics, RenderDiagnosticsSnapshot, RenderPassDiagnostics, RenderPassStatus,
    };
    use unbound_engine_core::FrameReport;
    use unbound_ui::app::AppContext;
    use unbound_ui::input::InputChord;
    use unbound_ui::math::Vec2 as UiVec2;
    use unbound_ui::widgets::{CustomMetric, PerformanceSnapshot};

    use super::{
        DEFAULT_DEBUG_OVERLAY_HOTKEY, DebugOverlayState, PERF_METRIC_CULLING,
        PERF_METRIC_DRAW_CALLS, PERF_METRIC_FIXED_UPDATE, PERF_METRIC_GROUP_3D,
        PERF_METRIC_RENDER_PASSES, PERF_METRIC_TRIANGLES, PERF_METRIC_VRAM,
    };

    #[test]
    fn default_hotkey_is_ctrl_shift_d_and_ignores_bare_f12() {
        let mut overlay = DebugOverlayState::new();
        assert_eq!(overlay.toggle_hotkey(), Some(DEFAULT_DEBUG_OVERLAY_HOTKEY));
        assert!(!overlay.is_visible());

        // 单键 F12 不再触发调试层。
        assert!(!overlay.handle_hotkey(InputChord::function(12)));
        assert!(!overlay.is_visible());

        // 缺少修饰键的 D 键不触发。
        assert!(!overlay.handle_hotkey(InputChord::character('d')));
        assert!(!overlay.handle_hotkey(InputChord::character('d').with_ctrl()));
        assert!(!overlay.is_visible());

        // 默认热键 Ctrl+Shift+D（含大写 Shift+D 变体）正常切换。
        assert!(overlay.handle_hotkey(InputChord::character('d').with_ctrl().with_shift()));
        assert!(overlay.is_visible());
        assert!(overlay.handle_hotkey(InputChord::character('D').with_ctrl().with_shift()));
        assert!(!overlay.is_visible());
    }

    #[test]
    fn caller_can_override_disable_and_restore_toggle_hotkey() {
        let custom = InputChord::character('k').with_ctrl().with_alt();
        let mut overlay = DebugOverlayState::new().with_toggle_hotkey(Some(custom));
        assert_eq!(overlay.toggle_hotkey(), Some(custom));

        // 覆写后旧默认键 Ctrl+Shift+D 失效，新热键生效。
        assert!(!overlay.handle_hotkey(DEFAULT_DEBUG_OVERLAY_HOTKEY));
        assert!(overlay.handle_hotkey(InputChord::character('K').with_ctrl().with_alt()));
        assert!(overlay.is_visible());

        // PIE reset 保留调用方自定义热键配置，但清空可见态。
        overlay.reset();
        assert!(!overlay.is_visible());
        assert_eq!(overlay.toggle_hotkey(), Some(custom));

        // 传入 None 禁用热键触发。
        overlay.set_toggle_hotkey(None);
        assert_eq!(overlay.toggle_hotkey(), None);
        assert!(!overlay.handle_hotkey(custom));
        assert!(!overlay.is_visible());

        // 恢复默认热键后 Ctrl+Shift+D 重新生效。
        overlay.reset_toggle_hotkey();
        assert_eq!(overlay.toggle_hotkey(), Some(DEFAULT_DEBUG_OVERLAY_HOTKEY));
        assert!(overlay.handle_hotkey(DEFAULT_DEBUG_OVERLAY_HOTKEY));
        assert!(overlay.is_visible());
    }

    #[test]
    fn performance_metrics_feed_into_unified_snapshot_and_app_context() {
        let mut overlay = DebugOverlayState::new();
        let report = FrameReport {
            fixed_steps: 2,
            tick: 42,
            frame_count: 100,
            alpha: 0.25,
        };
        let diag = RenderDiagnosticsSnapshot {
            passes: vec![
                RenderPassDiagnostics {
                    name: "gbuffer".to_owned(),
                    execution_order: Some(0),
                    status: RenderPassStatus::Executed,
                    reads: Vec::new(),
                    writes: vec!["albedo".to_owned()],
                    draw_calls: 12,
                    triangles: 24_000,
                    cpu_record_time_us: 120,
                },
                RenderPassDiagnostics {
                    name: "dead_ssr".to_owned(),
                    execution_order: None,
                    status: RenderPassStatus::Culled,
                    reads: Vec::new(),
                    writes: Vec::new(),
                    draw_calls: 0,
                    triangles: 0,
                    cpu_record_time_us: 0,
                },
            ],
            executed_pass_count: 1,
            culled_pass_count: 1,
            draw_calls: 12,
            triangles: 24_000,
            culling: CullingDiagnostics {
                total_batches: 4,
                total_instances: 50,
                visible_instances: 32,
                main_view_culled_instances: 10,
                shadow_view_culled_instances: 8,
            },
            vram_bytes: 3 * 1_048_576,
            ..RenderDiagnosticsSnapshot::default()
        };
        overlay.update_frame(1.0 / 60.0, report, diag);

        let metrics = overlay.performance_custom_metrics();
        assert_eq!(metrics.len(), 6);
        assert!(
            metrics
                .iter()
                .all(|m| m.group.as_deref() == Some(PERF_METRIC_GROUP_3D))
        );

        let find = |label: &str| {
            metrics
                .iter()
                .find(|m| m.label == label)
                .expect("expected 3D custom metric")
        };
        assert_eq!(find(PERF_METRIC_FIXED_UPDATE).value, "2 steps");
        assert_eq!(find(PERF_METRIC_DRAW_CALLS).value, "12");
        assert_eq!(find(PERF_METRIC_TRIANGLES).value, "24000");
        assert_eq!(find(PERF_METRIC_RENDER_PASSES).value, "1 exec / 1 culled");
        assert_eq!(
            find(PERF_METRIC_RENDER_PASSES).detail.as_deref(),
            Some("gbuffer")
        );
        assert_eq!(find(PERF_METRIC_CULLING).value, "32/50 visible");
        assert_eq!(find(PERF_METRIC_VRAM).value, "3.0 MiB");

        // 幂等合并写入 PerformanceSnapshot：保留非 3D 自定义指标并按 label 覆盖更新。
        let mut snapshot = PerformanceSnapshot {
            custom_metrics: vec![CustomMetric::new("Audio Voices", "16")],
            ..PerformanceSnapshot::default()
        };
        overlay.apply_to_performance_snapshot(&mut snapshot);
        assert_eq!(snapshot.custom_metrics.len(), 7);
        assert_eq!(snapshot.custom_metrics[0].label, "Audio Voices");

        // 二次写入不产生重复条目。
        overlay.apply_to_performance_snapshot(&mut snapshot);
        assert_eq!(snapshot.custom_metrics.len(), 7);

        // 推送与清空 AppContext 统一性能浮层通道不应 panic。
        let mut ctx = AppContext::new(UiVec2::new(1280.0, 720.0));
        overlay.sync_performance_metrics(&mut ctx);
        DebugOverlayState::clear_performance_metrics(&mut ctx);
    }
}

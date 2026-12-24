//! 渲染诊断快照资源桥接（暴露至 `unbound-engine-core::Resources` 供 Inspector 与无头测试读取）。

use unbound_3d_host::{HostDiagnosticsSnapshot, Viewport3DHostController};
use unbound_3d_render::RenderDiagnosticsSnapshot;

use crate::retained::RenderExtractStats;

/// 存放于 `unbound-engine-core::Resources` 的只读渲染诊断桥接资源。
///
/// 聚合上游 `unbound-3d` 导出的 [`RenderDiagnosticsSnapshot`]、宿主桥接状态
/// [`HostDiagnosticsSnapshot`] 以及本层 `RenderExtract` 增量同步统计 [`RenderExtractStats`]，
/// 并提供剥离墙钟耗时的确定性比对接口（对齐 `RenderDiagnosticsSnapshot::without_timings()` 契约）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderDiagnosticsResource {
    snapshot: RenderDiagnosticsSnapshot,
    host: HostDiagnosticsSnapshot,
    extract: RenderExtractStats,
    revision: u64,
}

impl RenderDiagnosticsResource {
    /// 创建空诊断资源。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 返回最近一帧上游 `unbound-3d` 导出的原始渲染诊断快照。
    #[inline]
    #[must_use]
    pub const fn snapshot(&self) -> &RenderDiagnosticsSnapshot {
        &self.snapshot
    }

    /// 返回剥离墙钟录制耗时（`cpu_record_time_us = 0`）的确定性诊断快照副本。
    #[must_use]
    pub fn deterministic_snapshot(&self) -> RenderDiagnosticsSnapshot {
        self.snapshot.without_timings()
    }

    /// 返回最近一帧 `unbound-3d-host` 桥接生命周期与显存诊断快照。
    #[inline]
    #[must_use]
    pub const fn host(&self) -> HostDiagnosticsSnapshot {
        self.host
    }

    /// 返回最近一帧 `RenderExtract` 保留式增量同步统计。
    #[inline]
    #[must_use]
    pub const fn extract(&self) -> &RenderExtractStats {
        &self.extract
    }

    /// 返回资源更新修订号（每次同步后递增）。
    #[inline]
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// 从 [`Viewport3DHostController`] 拉取最新渲染诊断与宿主统计并写入资源。
    pub fn update_from_host(
        &mut self,
        controller: &Viewport3DHostController,
        extract: RenderExtractStats,
    ) {
        self.snapshot = controller.render_diagnostics();
        self.host = controller.diagnostics();
        self.extract = extract;
        self.revision = self.revision.wrapping_add(1);
    }

    /// 直接写入诊断快照与同步统计（供纯 CPU 无头测试与回放断言使用）。
    pub fn update_snapshot(
        &mut self,
        snapshot: RenderDiagnosticsSnapshot,
        host: HostDiagnosticsSnapshot,
        extract: RenderExtractStats,
    ) {
        self.snapshot = snapshot;
        self.host = host;
        self.extract = extract;
        self.revision = self.revision.wrapping_add(1);
    }

    /// 仅刷新 `RenderExtract` 统计（无宿主控制器绑定时保持上游快照不变）。
    pub fn update_extract_stats(&mut self, extract: RenderExtractStats) {
        self.extract = extract;
        self.revision = self.revision.wrapping_add(1);
    }

    /// PIE 退出或场景重建时重置诊断资源至默认初态（零快照与修订号残留）。
    pub fn reset_for_pie(&mut self) {
        *self = Self::new();
    }

    /// 忽略 `cpu_record_time_us` 墙钟耗时，判断两份诊断资源的确定性内容是否完全一致。
    #[must_use]
    pub fn eq_deterministic(&self, other: &Self) -> bool {
        self.snapshot.eq_deterministic(&other.snapshot)
            && self.host == other.host
            && self.extract == other.extract
    }
}

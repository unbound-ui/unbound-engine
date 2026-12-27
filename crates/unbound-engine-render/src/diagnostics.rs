use unbound_3d_host::{HostDiagnosticsSnapshot, Viewport3DHostController};
use unbound_3d_pipelines::{PbrExecutionBackend, PbrGeometryPath, PbrShadowPath};
use unbound_3d_render::{
    AsyncComputeDiagnostics, PipelineCacheLoadOutcome, RenderDiagnosticsSnapshot,
};

use crate::retained::RenderExtractStats;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderDiagnosticsResource {
    snapshot: RenderDiagnosticsSnapshot,
    host: HostDiagnosticsSnapshot,
    extract: RenderExtractStats,
    execution_backend: PbrExecutionBackend,
    geometry_path: PbrGeometryPath,
    shadow_path: PbrShadowPath,
    async_compute: Option<AsyncComputeDiagnostics>,
    pipeline_cache_outcome: Option<PipelineCacheLoadOutcome>,
    revision: u64,
}

impl RenderDiagnosticsResource {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    #[must_use]
    pub const fn snapshot(&self) -> &RenderDiagnosticsSnapshot {
        &self.snapshot
    }

    #[must_use]
    pub fn deterministic_snapshot(&self) -> RenderDiagnosticsSnapshot {
        self.snapshot.without_timings()
    }

    #[inline]
    #[must_use]
    pub const fn host(&self) -> HostDiagnosticsSnapshot {
        self.host
    }

    #[inline]
    #[must_use]
    pub const fn extract(&self) -> &RenderExtractStats {
        &self.extract
    }

    #[inline]
    #[must_use]
    pub const fn execution_backend(&self) -> PbrExecutionBackend {
        self.execution_backend
    }

    #[inline]
    #[must_use]
    pub const fn geometry_path(&self) -> PbrGeometryPath {
        self.geometry_path
    }

    #[inline]
    #[must_use]
    pub const fn shadow_path(&self) -> PbrShadowPath {
        self.shadow_path
    }

    #[inline]
    #[must_use]
    pub const fn async_compute(&self) -> Option<AsyncComputeDiagnostics> {
        self.async_compute
    }

    #[inline]
    #[must_use]
    pub const fn pipeline_cache_outcome(&self) -> Option<PipelineCacheLoadOutcome> {
        self.pipeline_cache_outcome
    }

    #[inline]
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    pub fn update_from_host(
        &mut self,
        controller: &Viewport3DHostController,
        extract: RenderExtractStats,
    ) {
        self.snapshot = controller.render_diagnostics();
        self.host = controller.diagnostics();
        self.extract = extract;
        self.execution_backend = controller.pbr_execution_backend();
        self.async_compute = controller.async_compute_diagnostics();
        self.pipeline_cache_outcome = controller.pipeline_cache_load_outcome();
        self.revision = self.revision.wrapping_add(1);
    }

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

    pub fn update_extract_stats(&mut self, extract: RenderExtractStats) {
        self.extract = extract;
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn set_execution_backend(&mut self, execution_backend: PbrExecutionBackend) {
        if self.execution_backend != execution_backend {
            self.execution_backend = execution_backend;
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn set_geometry_path(&mut self, geometry_path: PbrGeometryPath) {
        if self.geometry_path != geometry_path {
            self.geometry_path = geometry_path;
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn set_shadow_path(&mut self, shadow_path: PbrShadowPath) {
        if self.shadow_path != shadow_path {
            self.shadow_path = shadow_path;
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn set_async_compute(&mut self, async_compute: Option<AsyncComputeDiagnostics>) {
        if self.async_compute != async_compute {
            self.async_compute = async_compute;
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn set_pipeline_cache_outcome(
        &mut self,
        pipeline_cache_outcome: Option<PipelineCacheLoadOutcome>,
    ) {
        if self.pipeline_cache_outcome != pipeline_cache_outcome {
            self.pipeline_cache_outcome = pipeline_cache_outcome;
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn update_r7_diagnostics(
        &mut self,
        execution_backend: PbrExecutionBackend,
        async_compute: Option<AsyncComputeDiagnostics>,
        pipeline_cache_outcome: Option<PipelineCacheLoadOutcome>,
    ) {
        self.execution_backend = execution_backend;
        self.async_compute = async_compute;
        self.pipeline_cache_outcome = pipeline_cache_outcome;
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn update_r8_diagnostics(
        &mut self,
        execution_backend: PbrExecutionBackend,
        geometry_path: PbrGeometryPath,
        shadow_path: PbrShadowPath,
        async_compute: Option<AsyncComputeDiagnostics>,
        pipeline_cache_outcome: Option<PipelineCacheLoadOutcome>,
    ) {
        self.execution_backend = execution_backend;
        self.geometry_path = geometry_path;
        self.shadow_path = shadow_path;
        self.async_compute = async_compute;
        self.pipeline_cache_outcome = pipeline_cache_outcome;
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn reset_for_pie(&mut self) {
        *self = Self::new();
    }

    #[must_use]
    pub fn eq_deterministic(&self, other: &Self) -> bool {
        self.snapshot.eq_deterministic(&other.snapshot)
            && self.host == other.host
            && self.extract == other.extract
            && self.execution_backend == other.execution_backend
            && self.geometry_path == other.geometry_path
            && self.shadow_path == other.shadow_path
            && self.async_compute == other.async_compute
            && self.pipeline_cache_outcome == other.pipeline_cache_outcome
    }
}

use unbound_3d_host::{HostDiagnosticsSnapshot, Viewport3DHostController};
use unbound_3d_render::RenderDiagnosticsSnapshot;

use crate::retained::RenderExtractStats;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderDiagnosticsResource {
    snapshot: RenderDiagnosticsSnapshot,
    host: HostDiagnosticsSnapshot,
    extract: RenderExtractStats,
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

    pub fn reset_for_pie(&mut self) {
        *self = Self::new();
    }

    #[must_use]
    pub fn eq_deterministic(&self, other: &Self) -> bool {
        self.snapshot.eq_deterministic(&other.snapshot)
            && self.host == other.host
            && self.extract == other.extract
    }
}

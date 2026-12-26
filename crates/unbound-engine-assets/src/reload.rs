use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::diagnostics::{AssetDiagnostic, format_diagnostics_json};
use crate::error::AssetError;
use crate::uid::{AssetKind, AssetUid, normalize_asset_path};

pub const SLANG_SHADER_EXTENSION: &str = "slang";

#[must_use]
pub fn is_slang_shader_path(path: impl AsRef<Path>) -> bool {
    path.as_ref()
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(SLANG_SHADER_EXTENSION))
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PartitionedReadyReloads {
    pub asset_paths: Vec<String>,
    pub slang_paths: Vec<PathBuf>,
}

pub const DEFAULT_RELOAD_DEBOUNCE_MS: u64 = 150;

pub const DEFAULT_RELOAD_RETRY_BACKOFF_MS: [u64; 3] = [50, 100, 200];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetReloaded {
    pub uid: AssetUid,
    pub kind: AssetKind,
    pub path: String,
    pub new_version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetReloadFailed {
    pub uid: AssetUid,
    pub path: String,
    pub kept_version: u64,
    pub error: AssetError,
}

impl AssetReloadFailed {
    #[must_use]
    pub fn to_diagnostic(&self) -> AssetDiagnostic {
        AssetDiagnostic::from_reload_failed(self)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReloadReport {
    pub reloaded: Vec<AssetReloaded>,
    pub failed: Vec<AssetReloadFailed>,
    pub skipped_unchanged: usize,
    pub retries_scheduled: usize,
}

impl ReloadReport {
    #[must_use]
    pub fn diagnostics(&self) -> Vec<AssetDiagnostic> {
        AssetDiagnostic::from_reload_report(self)
    }

    #[must_use]
    pub fn format_diagnostics_terminal(&self) -> String {
        let diags = self.diagnostics();
        if diags.is_empty() {
            return format!(
                "Hot Reload OK (reloaded={}, skipped_unchanged={}, retries_scheduled={})",
                self.reloaded.len(),
                self.skipped_unchanged,
                self.retries_scheduled
            );
        }
        let mut lines = vec![format!(
            "Hot Reload Diagnostics (reloaded={}, failed={}, skipped_unchanged={}, retries_scheduled={})",
            self.reloaded.len(),
            self.failed.len(),
            self.skipped_unchanged,
            self.retries_scheduled
        )];
        for diag in diags {
            lines.push(diag.format_terminal());
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn format_diagnostics_json(&self) -> String {
        format_diagnostics_json(&self.diagnostics(), false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingReload {
    due_ms: u64,
    retry_count: usize,
}

#[derive(Debug, Clone)]
pub struct ReloadDebounceQueue {
    debounce_ms: u64,
    retry_backoff_ms: Vec<u64>,
    pending: BTreeMap<String, PendingReload>,
}

impl Default for ReloadDebounceQueue {
    fn default() -> Self {
        Self::new(DEFAULT_RELOAD_DEBOUNCE_MS)
    }
}

impl ReloadDebounceQueue {
    #[must_use]
    pub fn new(debounce_ms: u64) -> Self {
        Self::with_retry_backoff(debounce_ms, DEFAULT_RELOAD_RETRY_BACKOFF_MS.to_vec())
    }

    #[must_use]
    pub fn with_retry_backoff(debounce_ms: u64, retry_backoff_ms: Vec<u64>) -> Self {
        Self {
            debounce_ms,
            retry_backoff_ms,
            pending: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn debounce_ms(&self) -> u64 {
        self.debounce_ms
    }

    pub fn set_debounce_ms(&mut self, debounce_ms: u64) {
        self.debounce_ms = debounce_ms;
    }

    #[must_use]
    pub fn retry_backoff_ms(&self) -> &[u64] {
        &self.retry_backoff_ms
    }

    pub fn set_retry_backoff_ms(&mut self, retry_backoff_ms: Vec<u64>) {
        self.retry_backoff_ms = retry_backoff_ms;
    }

    pub fn enqueue(&mut self, raw_path: &str, now_ms: u64) {
        let key = normalize_asset_path(raw_path).unwrap_or_else(|_| raw_path.to_owned());
        let due_ms = now_ms.saturating_add(self.debounce_ms);
        self.pending.insert(
            key,
            PendingReload {
                due_ms,
                retry_count: 0,
            },
        );
    }

    pub fn enqueue_batch<I, S>(&mut self, raw_paths: I, now_ms: u64)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for path in raw_paths {
            self.enqueue(path.as_ref(), now_ms);
        }
    }

    pub fn schedule_retry(
        &mut self,
        raw_path: &str,
        now_ms: u64,
        completed_retries: usize,
    ) -> Option<u64> {
        let delay_ms = self.retry_backoff_ms.get(completed_retries).copied()?;
        let key = normalize_asset_path(raw_path).unwrap_or_else(|_| raw_path.to_owned());
        let due_ms = now_ms.saturating_add(delay_ms);
        self.pending.insert(
            key,
            PendingReload {
                due_ms,
                retry_count: completed_retries + 1,
            },
        );
        Some(due_ms)
    }

    #[must_use]
    pub fn drain_ready(&mut self, now_ms: u64) -> Vec<String> {
        self.drain_ready_with_attempts(now_ms)
            .into_iter()
            .map(|(path, _)| path)
            .collect()
    }

    #[must_use]
    pub fn drain_ready_partitioned(&mut self, now_ms: u64) -> PartitionedReadyReloads {
        let mut partitioned = PartitionedReadyReloads::default();
        for path in self.drain_ready(now_ms) {
            if is_slang_shader_path(&path) {
                partitioned.slang_paths.push(PathBuf::from(path));
            } else {
                partitioned.asset_paths.push(path);
            }
        }
        partitioned
    }

    #[must_use]
    pub fn route_ready_slang_paths<F>(
        &mut self,
        now_ms: u64,
        asset_root: Option<&Path>,
        notify_shader_paths_changed: F,
    ) -> Vec<String>
    where
        F: FnOnce(&[PathBuf]),
    {
        let partitioned = self.drain_ready_partitioned(now_ms);
        if !partitioned.slang_paths.is_empty() {
            let resolved: Vec<PathBuf> = match asset_root {
                Some(root) => partitioned
                    .slang_paths
                    .iter()
                    .map(|rel| root.join(rel))
                    .collect(),
                None => partitioned.slang_paths,
            };
            notify_shader_paths_changed(&resolved);
        }
        partitioned.asset_paths
    }

    #[must_use]
    pub(crate) fn drain_ready_with_attempts(&mut self, now_ms: u64) -> Vec<(String, usize)> {
        let ready: Vec<(String, usize)> = self
            .pending
            .iter()
            .filter_map(|(path, entry)| {
                if entry.due_ms <= now_ms {
                    Some((path.clone(), entry.retry_count))
                } else {
                    None
                }
            })
            .collect();
        for (path, _) in &ready {
            self.pending.remove(path);
        }
        ready
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub fn pending_retry_len(&self) -> usize {
        self.pending
            .values()
            .filter(|entry| entry.retry_count > 0)
            .count()
    }

    pub fn clear(&mut self) {
        self.pending.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_RELOAD_RETRY_BACKOFF_MS, ReloadDebounceQueue};

    #[test]
    fn debounce_coalesces_burst_writes_deterministically() {
        let mut queue = ReloadDebounceQueue::new(150);
        queue.enqueue("scenes/level.scene.ron", 10);
        queue.enqueue("scenes/level.scene.ron", 30);
        queue.enqueue("scenes/level.scene.ron", 50);

        assert!(queue.drain_ready(199).is_empty());
        assert_eq!(queue.pending_len(), 1);
        assert_eq!(queue.pending_retry_len(), 0);

        let ready = queue.drain_ready(200);
        assert_eq!(ready, vec![String::from("scenes/level.scene.ron")]);
        assert_eq!(queue.pending_len(), 0);
    }

    #[test]
    fn retry_backoff_follows_50_100_200_ms_and_clears_on_pie_exit() {
        let mut queue = ReloadDebounceQueue::new(100);
        assert_eq!(queue.retry_backoff_ms(), &DEFAULT_RELOAD_RETRY_BACKOFF_MS);

        assert_eq!(
            queue.schedule_retry("scenes/arena.scene.ron", 400, 0),
            Some(450)
        );
        assert_eq!(queue.pending_len(), 1);
        assert_eq!(queue.pending_retry_len(), 1);
        assert!(queue.drain_ready_with_attempts(449).is_empty());
        assert_eq!(
            queue.drain_ready_with_attempts(450),
            vec![(String::from("scenes/arena.scene.ron"), 1)]
        );

        assert_eq!(
            queue.schedule_retry("scenes/arena.scene.ron", 450, 1),
            Some(550)
        );
        assert!(queue.drain_ready_with_attempts(549).is_empty());
        assert_eq!(
            queue.drain_ready_with_attempts(550),
            vec![(String::from("scenes/arena.scene.ron"), 2)]
        );

        assert_eq!(
            queue.schedule_retry("scenes/arena.scene.ron", 550, 2),
            Some(750)
        );
        assert!(queue.drain_ready_with_attempts(749).is_empty());
        assert_eq!(
            queue.drain_ready_with_attempts(750),
            vec![(String::from("scenes/arena.scene.ron"), 3)]
        );

        assert_eq!(queue.schedule_retry("scenes/arena.scene.ron", 750, 3), None);

        queue.enqueue("scenes/a.scene.ron", 1000);
        queue.schedule_retry("scenes/b.scene.ron", 1000, 0);
        assert_eq!(queue.pending_len(), 2);
        assert_eq!(queue.pending_retry_len(), 1);
        queue.clear();
        assert_eq!(queue.pending_len(), 0);
        assert_eq!(queue.pending_retry_len(), 0);
        assert!(queue.drain_ready(u64::MAX).is_empty());
    }

    #[test]
    fn slang_shader_paths_are_detected_and_routed_without_polluting_asset_reloads() {
        use std::path::{Path, PathBuf};

        use super::{SLANG_SHADER_EXTENSION, is_slang_shader_path};

        assert_eq!(SLANG_SHADER_EXTENSION, "slang");
        assert!(is_slang_shader_path("shaders/toon_body.slang"));
        assert!(is_slang_shader_path("shaders/PBR_MAIN.SLANG"));
        assert!(!is_slang_shader_path("materials/hero.ron"));
        assert!(!is_slang_shader_path("shaders/toon_body.slang.bak"));

        let mut queue = ReloadDebounceQueue::new(100);
        queue.enqueue("shaders/toon_body.slang", 10);
        queue.enqueue("shaders/pbr_colonnade.SLANG", 20);
        queue.enqueue("scenes/lookdev.scene.ron", 20);

        let mut routed: Vec<PathBuf> = Vec::new();
        let remaining_assets =
            queue.route_ready_slang_paths(120, Some(Path::new("/project/assets")), |paths| {
                routed.extend_from_slice(paths);
            });

        assert_eq!(
            remaining_assets,
            vec![String::from("scenes/lookdev.scene.ron")]
        );
        assert_eq!(
            routed,
            vec![
                PathBuf::from("/project/assets/shaders/pbr_colonnade.SLANG"),
                PathBuf::from("/project/assets/shaders/toon_body.slang"),
            ]
        );

        queue.enqueue("scenes/only_scene.scene.ron", 200);
        let mut called = false;
        let only_assets = queue.route_ready_slang_paths(300, None, |_| {
            called = true;
        });
        assert!(!called);
        assert_eq!(
            only_assets,
            vec![String::from("scenes/only_scene.scene.ron")]
        );
    }
}

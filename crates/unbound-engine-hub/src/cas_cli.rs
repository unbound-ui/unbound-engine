use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_assets::{
    AssetDependencyGraph, AssetDiagnostic, AssetIndex, AssetUid, CAS_SCHEMA_VERSION, CasError,
    CasLookupOutcome, CasRecipeRecord, ClosureNodeReason, CookRecipeHash, CookedPayloadHash,
    DIAG_CODE_HOT_RELOAD_DEFERRED_REPLAY, DiagnosticCategory, DiagnosticSeverity, DirectoryMount,
    HotReloadShadowed, HotReloadTxError, LocalCasStore, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_DLC,
    MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, MountFileChange, ScanOptions, VirtualMountStack,
    compute_impact_plan, filter_winning_layer_changes, normalize_asset_path,
};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_CAS_CORRUPTED, EXIT_CAS_GC_FAILED, EXIT_IO, EXIT_OK, EXIT_RELOAD_PLAN_FAILED, HubError,
};

pub const CAS_INSPECT_JSON_SCHEMA_VERSION: u64 = 1;
pub const CAS_VERIFY_JSON_SCHEMA_VERSION: u64 = 1;
pub const CAS_GC_JSON_SCHEMA_VERSION: u64 = 1;
pub const CAS_PLAN_RELOAD_JSON_SCHEMA_VERSION: u64 = 1;

const MOUNT_PRIORITY_DEV_OVERLAY: i32 = 250;
const DEFAULT_DEV_MOUNT_ID: &str = "dev:workspace";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasInspectCliReport {
    pub cas_dir: String,
    pub schema_version: u32,
    pub total_recipes: usize,
    pub valid_recipes: usize,
    pub corrupted_recipes: usize,
    pub total_blobs: usize,
    pub valid_blobs: usize,
    pub corrupted_blobs: usize,
    pub referenced_blobs: usize,
    pub orphan_blobs: usize,
    pub dedup_shared_recipes: usize,
    pub total_recipe_bytes: u64,
    pub total_blob_bytes: u64,
    pub logical_payload_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub corrupted_entries: Vec<String>,
}

impl CasInspectCliReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.corrupted_entries.is_empty()
    }

    #[must_use]
    pub fn to_plain_text(&self, command: &str) -> String {
        let status = if self.is_clean() { "ok" } else { "corrupted" };
        let mut lines = Vec::with_capacity(self.corrupted_entries.len() + 12);
        lines.push(format!(
            "cas {command}: status={status} dir={}",
            self.cas_dir
        ));
        lines.push(format!("cas_schema_version: {}", self.schema_version));
        lines.push(format!(
            "recipes: total={} valid={} corrupted={} bytes={}",
            self.total_recipes, self.valid_recipes, self.corrupted_recipes, self.total_recipe_bytes
        ));
        lines.push(format!(
            "blobs: total={} valid={} corrupted={} referenced={} orphan={} bytes={}",
            self.total_blobs,
            self.valid_blobs,
            self.corrupted_blobs,
            self.referenced_blobs,
            self.orphan_blobs,
            self.total_blob_bytes
        ));
        lines.push(format!(
            "dedup: shared_recipes={} logical_payload_bytes={} saved_bytes={}",
            self.dedup_shared_recipes, self.logical_payload_bytes, self.dedup_saved_bytes
        ));
        lines.push(format!(
            "corrupted_entries: {}",
            self.corrupted_entries.len()
        ));
        for entry in &self.corrupted_entries {
            lines.push(format!("  - {entry}"));
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self, command: &str, json_schema_version: u64, exit_code: u8) -> String {
        let status = if self.is_clean() { "ok" } else { "corrupted" };
        let corrupted_json = self
            .corrupted_entries
            .iter()
            .map(JsonValue::string)
            .collect();
        JsonValue::object([
            ("cas_dir", JsonValue::string(&self.cas_dir)),
            (
                "cas_schema_version",
                JsonValue::U64(u64::from(self.schema_version)),
            ),
            ("clean", JsonValue::Bool(self.is_clean())),
            ("command", JsonValue::string(command)),
            ("corrupted_blobs", JsonValue::usize(self.corrupted_blobs)),
            ("corrupted_entries", JsonValue::Array(corrupted_json)),
            (
                "corrupted_recipes",
                JsonValue::usize(self.corrupted_recipes),
            ),
            ("dedup_saved_bytes", JsonValue::U64(self.dedup_saved_bytes)),
            (
                "dedup_shared_recipes",
                JsonValue::usize(self.dedup_shared_recipes),
            ),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            (
                "logical_payload_bytes",
                JsonValue::U64(self.logical_payload_bytes),
            ),
            ("orphan_blobs", JsonValue::usize(self.orphan_blobs)),
            ("referenced_blobs", JsonValue::usize(self.referenced_blobs)),
            ("schema_version", JsonValue::U64(json_schema_version)),
            ("status", JsonValue::string(status)),
            ("total_blob_bytes", JsonValue::U64(self.total_blob_bytes)),
            ("total_blobs", JsonValue::usize(self.total_blobs)),
            (
                "total_recipe_bytes",
                JsonValue::U64(self.total_recipe_bytes),
            ),
            ("total_recipes", JsonValue::usize(self.total_recipes)),
            ("valid_blobs", JsonValue::usize(self.valid_blobs)),
            ("valid_recipes", JsonValue::usize(self.valid_recipes)),
        ])
        .to_pretty_string()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CasGcRootSet {
    pub recipes: BTreeSet<CookRecipeHash>,
    pub blobs: BTreeSet<CookedPayloadHash>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasGcCliReport {
    pub cas_dir: String,
    pub dry_run: bool,
    pub reachable_recipes: usize,
    pub reachable_blobs: usize,
    pub kept_recipes: usize,
    pub kept_blobs: usize,
    pub removed_recipes: usize,
    pub removed_blobs: usize,
    pub kept_bytes: u64,
    pub freed_bytes: u64,
    pub reclaimable_recipe_hashes: Vec<String>,
    pub reclaimable_blob_hashes: Vec<String>,
}

impl CasGcCliReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mode = if self.dry_run { "dry-run" } else { "applied" };
        let mut lines = Vec::with_capacity(
            self.reclaimable_recipe_hashes.len() + self.reclaimable_blob_hashes.len() + 8,
        );
        lines.push(format!(
            "cas gc: status=ok mode={mode} dir={}",
            self.cas_dir
        ));
        lines.push(format!(
            "reachable: recipes={} blobs={}",
            self.reachable_recipes, self.reachable_blobs
        ));
        lines.push(format!(
            "kept: recipes={} blobs={} bytes={}",
            self.kept_recipes, self.kept_blobs, self.kept_bytes
        ));
        lines.push(format!(
            "reclaimed: recipes={} blobs={} freed_bytes={}",
            self.removed_recipes, self.removed_blobs, self.freed_bytes
        ));
        lines.push(format!(
            "reclaimable_recipes: {}",
            self.reclaimable_recipe_hashes.len()
        ));
        for hash in &self.reclaimable_recipe_hashes {
            lines.push(format!("  - {hash}"));
        }
        lines.push(format!(
            "reclaimable_blobs: {}",
            self.reclaimable_blob_hashes.len()
        ));
        for hash in &self.reclaimable_blob_hashes {
            lines.push(format!("  - {hash}"));
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let reclaimable_recipes = self
            .reclaimable_recipe_hashes
            .iter()
            .map(JsonValue::string)
            .collect();
        let reclaimable_blobs = self
            .reclaimable_blob_hashes
            .iter()
            .map(JsonValue::string)
            .collect();
        JsonValue::object([
            ("cas_dir", JsonValue::string(&self.cas_dir)),
            ("command", JsonValue::string("cas-gc")),
            ("dry_run", JsonValue::Bool(self.dry_run)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("freed_bytes", JsonValue::U64(self.freed_bytes)),
            ("kept_blobs", JsonValue::usize(self.kept_blobs)),
            ("kept_bytes", JsonValue::U64(self.kept_bytes)),
            ("kept_recipes", JsonValue::usize(self.kept_recipes)),
            ("reachable_blobs", JsonValue::usize(self.reachable_blobs)),
            (
                "reachable_recipes",
                JsonValue::usize(self.reachable_recipes),
            ),
            ("reclaimable_blobs", JsonValue::Array(reclaimable_blobs)),
            ("reclaimable_recipes", JsonValue::Array(reclaimable_recipes)),
            ("removed_blobs", JsonValue::usize(self.removed_blobs)),
            ("removed_recipes", JsonValue::usize(self.removed_recipes)),
            ("schema_version", JsonValue::U64(CAS_GC_JSON_SCHEMA_VERSION)),
            ("status", JsonValue::string("ok")),
        ])
        .to_pretty_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadMountSpec {
    pub mount_id: String,
    pub priority: i32,
    pub dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadPlanNode {
    pub uid: String,
    pub path: String,
    pub depth: usize,
    pub reason: String,
    pub triggered_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadPlanCliReport {
    pub planned_action: String,
    pub replay_locked: bool,
    pub mounts: Vec<(String, i32)>,
    pub accepted_paths: Vec<String>,
    pub slang_paths: Vec<String>,
    pub shadowed: Vec<HotReloadShadowed>,
    pub direct_roots: Vec<(String, String)>,
    pub transitive_dependents: Vec<(String, String)>,
    pub topological_order: Vec<ReloadPlanNode>,
    pub diagnostics: Vec<AssetDiagnostic>,
}

impl ReloadPlanCliReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "cas plan-reload: status=ok action={} replay_locked={}",
            self.planned_action, self.replay_locked
        ));
        lines.push(format!("mounts: {}", self.mounts.len()));
        for (id, priority) in &self.mounts {
            lines.push(format!("  - {id} priority={priority}"));
        }
        lines.push(format!("accepted_paths: {}", self.accepted_paths.len()));
        for path in &self.accepted_paths {
            lines.push(format!("  - {path}"));
        }
        lines.push(format!("slang_paths: {}", self.slang_paths.len()));
        for path in &self.slang_paths {
            lines.push(format!("  - {path}"));
        }
        lines.push(format!("shadowed: {}", self.shadowed.len()));
        for item in &self.shadowed {
            lines.push(format!(
                "  - {} source={} winner={} priority={}",
                item.path, item.source_mount_id, item.winning_mount_id, item.winning_priority
            ));
        }
        lines.push(format!(
            "impact_closure: direct={} transitive={} total={}",
            self.direct_roots.len(),
            self.transitive_dependents.len(),
            self.topological_order.len()
        ));
        for node in &self.topological_order {
            lines.push(format!(
                "  - [depth={}] {} uid={} reason={}",
                node.depth, node.path, node.uid, node.reason
            ));
        }
        lines.push(format!("diagnostics: {}", self.diagnostics.len()));
        for diag in &self.diagnostics {
            lines.push(format!(
                "  - [{}][{}] {}: {}",
                diag.severity.as_str(),
                diag.category.as_str(),
                diag.code,
                diag.message
            ));
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mounts_json = self
            .mounts
            .iter()
            .map(|(id, priority)| {
                JsonValue::object([
                    ("mount_id", JsonValue::string(id)),
                    ("priority", JsonValue::I64(i64::from(*priority))),
                ])
            })
            .collect();
        let accepted_json = self.accepted_paths.iter().map(JsonValue::string).collect();
        let slang_json = self.slang_paths.iter().map(JsonValue::string).collect();
        let shadowed_json = self
            .shadowed
            .iter()
            .map(|item| {
                JsonValue::object([
                    ("path", JsonValue::string(&item.path)),
                    ("source_mount_id", JsonValue::string(&item.source_mount_id)),
                    (
                        "winning_mount_id",
                        JsonValue::string(&item.winning_mount_id),
                    ),
                    (
                        "winning_priority",
                        JsonValue::I64(i64::from(item.winning_priority)),
                    ),
                ])
            })
            .collect();
        let direct_json = self
            .direct_roots
            .iter()
            .map(|(uid, path)| {
                JsonValue::object([
                    ("path", JsonValue::string(path)),
                    ("uid", JsonValue::string(uid)),
                ])
            })
            .collect();
        let transitive_json = self
            .transitive_dependents
            .iter()
            .map(|(uid, path)| {
                JsonValue::object([
                    ("path", JsonValue::string(path)),
                    ("uid", JsonValue::string(uid)),
                ])
            })
            .collect();
        let topo_json = self
            .topological_order
            .iter()
            .map(|node| {
                let triggers = node.triggered_by.iter().map(JsonValue::string).collect();
                JsonValue::object([
                    ("depth", JsonValue::usize(node.depth)),
                    ("path", JsonValue::string(&node.path)),
                    ("reason", JsonValue::string(&node.reason)),
                    ("triggered_by", JsonValue::Array(triggers)),
                    ("uid", JsonValue::string(&node.uid)),
                ])
            })
            .collect();
        let diagnostics_json = self.diagnostics.iter().map(diagnostic_to_json).collect();

        JsonValue::object([
            (
                "accepted_count",
                JsonValue::usize(self.accepted_paths.len()),
            ),
            ("accepted_paths", JsonValue::Array(accepted_json)),
            (
                "closure_size",
                JsonValue::usize(self.topological_order.len()),
            ),
            ("command", JsonValue::string("cas-plan-reload")),
            ("diagnostics", JsonValue::Array(diagnostics_json)),
            ("direct_roots", JsonValue::Array(direct_json)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("mounts", JsonValue::Array(mounts_json)),
            ("planned_action", JsonValue::string(&self.planned_action)),
            ("replay_locked", JsonValue::Bool(self.replay_locked)),
            (
                "schema_version",
                JsonValue::U64(CAS_PLAN_RELOAD_JSON_SCHEMA_VERSION),
            ),
            ("shadowed", JsonValue::Array(shadowed_json)),
            ("shadowed_count", JsonValue::usize(self.shadowed.len())),
            ("slang_count", JsonValue::usize(self.slang_paths.len())),
            ("slang_paths", JsonValue::Array(slang_json)),
            ("status", JsonValue::string("ok")),
            ("topological_order", JsonValue::Array(topo_json)),
            ("transitive_dependents", JsonValue::Array(transitive_json)),
        ])
        .to_pretty_string()
    }
}

#[must_use]
pub fn cas_usage_text() -> String {
    [
        "unbound-engine-hub cas - ADR-0008 CAS cook-cache verification, deterministic GC, and hot-reload planner",
        "",
        "USAGE:",
        "  unbound-engine-hub cas inspect <cas_dir> [--fail-on-corrupt] [--json]",
        "  unbound-engine-hub cas verify <cas_dir> [--json]",
        "  unbound-engine-hub cas gc <cas_dir> [--keep-recipe <hex>]... [--keep-blob <hex>]... [--roots-file <path>]... [--dry-run] [--json]",
        "  unbound-engine-hub cas plan-reload [--mount <id>@<priority>=<dir>]... [--assets-dir <dir>] [--dep <dependent>=<dependency>]... --change [<mount_id>@]<path>... [--replay-locked] [--json]",
    ]
    .join("\n")
}

pub fn inspect_cas_dir(cas_dir: &Path) -> Result<CasInspectCliReport, CasError> {
    if !cas_dir.exists() {
        return Err(CasError::Io {
            path: normalize_display_path(cas_dir),
            message: String::from("CAS directory does not exist"),
        });
    }
    if !cas_dir.is_dir() {
        return Err(CasError::Io {
            path: normalize_display_path(cas_dir),
            message: String::from("CAS path is not a directory"),
        });
    }

    let store = LocalCasStore::new(cas_dir);
    let verify_report = store.verify_all()?;

    let recipe_files = collect_files_sorted(&store.recipes_root(), "ron")?;
    let blob_files = collect_files_sorted(&store.blobs_root(), "blob")?;

    let mut total_recipe_bytes = 0_u64;
    let mut referenced_blob_set = BTreeSet::new();
    let mut logical_payload_bytes = 0_u64;
    for recipe_file in &recipe_files {
        let meta = fs::metadata(recipe_file)
            .map_err(|err| CasError::io(normalize_display_path(recipe_file), &err))?;
        total_recipe_bytes = total_recipe_bytes.saturating_add(meta.len());

        if let Some(stem) = recipe_file.file_stem().and_then(|s| s.to_str())
            && let Ok(recipe_hash) = CookRecipeHash::from_hex(stem)
            && let Ok(CasLookupOutcome::Hit { record, .. }) = store.get(recipe_hash)
        {
            referenced_blob_set.insert(record.cooked_hash);
            logical_payload_bytes = logical_payload_bytes.saturating_add(record.payload_len);
        }
    }

    let mut total_blob_bytes = 0_u64;
    let mut valid_blob_hashes = BTreeSet::new();
    let mut referenced_blob_bytes = 0_u64;
    for blob_file in &blob_files {
        let meta = fs::metadata(blob_file)
            .map_err(|err| CasError::io(normalize_display_path(blob_file), &err))?;
        total_blob_bytes = total_blob_bytes.saturating_add(meta.len());

        if let Some(stem) = blob_file.file_stem().and_then(|s| s.to_str())
            && let Ok(cooked_hash) = CookedPayloadHash::from_hex(stem)
            && store
                .get_blob_verified(cooked_hash)
                .ok()
                .flatten()
                .is_some()
        {
            valid_blob_hashes.insert(cooked_hash);
            if referenced_blob_set.contains(&cooked_hash) {
                referenced_blob_bytes = referenced_blob_bytes.saturating_add(meta.len());
            }
        }
    }

    let orphan_blobs = valid_blob_hashes.difference(&referenced_blob_set).count();
    let dedup_shared_recipes = verify_report
        .valid_recipes
        .saturating_sub(referenced_blob_set.len());
    let dedup_saved_bytes = logical_payload_bytes.saturating_sub(referenced_blob_bytes);
    let corrupted_recipes = recipe_files
        .len()
        .saturating_sub(verify_report.valid_recipes);
    let corrupted_blobs = blob_files.len().saturating_sub(verify_report.valid_blobs);

    let mut corrupted_entries: Vec<String> = verify_report
        .corrupted_entries
        .into_iter()
        .map(|entry| entry.replace('\\', "/"))
        .collect();
    corrupted_entries.sort();

    Ok(CasInspectCliReport {
        cas_dir: normalize_display_path(cas_dir),
        schema_version: CAS_SCHEMA_VERSION,
        total_recipes: recipe_files.len(),
        valid_recipes: verify_report.valid_recipes,
        corrupted_recipes,
        total_blobs: blob_files.len(),
        valid_blobs: verify_report.valid_blobs,
        corrupted_blobs,
        referenced_blobs: referenced_blob_set.len(),
        orphan_blobs,
        dedup_shared_recipes,
        total_recipe_bytes,
        total_blob_bytes,
        logical_payload_bytes,
        dedup_saved_bytes,
        corrupted_entries,
    })
}

pub fn gc_cas_dir(
    cas_dir: &Path,
    roots: &CasGcRootSet,
    dry_run: bool,
) -> Result<CasGcCliReport, CasError> {
    if !cas_dir.exists() {
        return Err(CasError::Io {
            path: normalize_display_path(cas_dir),
            message: String::from("CAS directory does not exist"),
        });
    }
    if !cas_dir.is_dir() {
        return Err(CasError::Io {
            path: normalize_display_path(cas_dir),
            message: String::from("CAS path is not a directory"),
        });
    }

    let store = LocalCasStore::new(cas_dir);
    let reachable_recipes = roots.recipes.clone();
    let mut reachable_blobs = roots.blobs.clone();

    // Expand reachability from every kept recipe to its referenced cooked payload blob.
    for &recipe_hash in &reachable_recipes {
        let recipe_file = store.recipe_path(recipe_hash);
        if recipe_file.exists()
            && let Ok(text) = fs::read_to_string(&recipe_file)
            && let Ok(record) = CasRecipeRecord::from_ron(&text)
            && record.schema_version == CAS_SCHEMA_VERSION
            && record.recipe_hash == recipe_hash
        {
            reachable_blobs.insert(record.cooked_hash);
        }
    }

    let recipe_files = collect_files_sorted(&store.recipes_root(), "ron")?;
    let blob_files = collect_files_sorted(&store.blobs_root(), "blob")?;

    let mut kept_recipes = 0_usize;
    let mut kept_bytes = 0_u64;
    let mut freed_bytes = 0_u64;
    let mut reclaimable_recipe_hashes = Vec::new();

    for recipe_file in &recipe_files {
        let size = fs::metadata(recipe_file)
            .map_err(|err| CasError::io(normalize_display_path(recipe_file), &err))?
            .len();
        let stem = recipe_file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let keep = CookRecipeHash::from_hex(stem)
            .ok()
            .is_some_and(|hash| reachable_recipes.contains(&hash));
        if keep {
            kept_recipes += 1;
            kept_bytes = kept_bytes.saturating_add(size);
        } else {
            freed_bytes = freed_bytes.saturating_add(size);
            reclaimable_recipe_hashes.push(if stem.is_empty() {
                normalize_display_path(recipe_file)
            } else {
                stem.to_owned()
            });
        }
    }

    let mut kept_blobs = 0_usize;
    let mut reclaimable_blob_hashes = Vec::new();

    for blob_file in &blob_files {
        let size = fs::metadata(blob_file)
            .map_err(|err| CasError::io(normalize_display_path(blob_file), &err))?
            .len();
        let stem = blob_file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let keep = CookedPayloadHash::from_hex(stem)
            .ok()
            .is_some_and(|hash| reachable_blobs.contains(&hash));
        if keep {
            kept_blobs += 1;
            kept_bytes = kept_bytes.saturating_add(size);
        } else {
            freed_bytes = freed_bytes.saturating_add(size);
            reclaimable_blob_hashes.push(if stem.is_empty() {
                normalize_display_path(blob_file)
            } else {
                stem.to_owned()
            });
        }
    }

    reclaimable_recipe_hashes.sort();
    reclaimable_blob_hashes.sort();

    let (removed_recipes, removed_blobs, final_kept_recipes, final_kept_blobs) = if dry_run {
        (
            reclaimable_recipe_hashes.len(),
            reclaimable_blob_hashes.len(),
            kept_recipes,
            kept_blobs,
        )
    } else {
        let gc = store.gc_keep_reachable(&reachable_recipes, &reachable_blobs)?;
        (
            gc.removed_recipes,
            gc.removed_blobs,
            gc.kept_recipes,
            gc.kept_blobs,
        )
    };

    Ok(CasGcCliReport {
        cas_dir: normalize_display_path(cas_dir),
        dry_run,
        reachable_recipes: reachable_recipes.len(),
        reachable_blobs: reachable_blobs.len(),
        kept_recipes: final_kept_recipes,
        kept_blobs: final_kept_blobs,
        removed_recipes,
        removed_blobs,
        kept_bytes,
        freed_bytes,
        reclaimable_recipe_hashes,
        reclaimable_blob_hashes,
    })
}

pub fn plan_hot_reload_offline(
    mounts: &[ReloadMountSpec],
    assets_dir: Option<&Path>,
    extra_deps: &[(String, String)],
    changes: &[MountFileChange],
    replay_locked: bool,
) -> Result<ReloadPlanCliReport, HubError> {
    let mut stack = VirtualMountStack::new();
    for spec in mounts {
        let dir_mount =
            DirectoryMount::open(&spec.dir).map_err(|err| HubError::ReloadPlanFailed {
                code: "MOUNT_OPEN_FAILED",
                report: format!(
                    "cas plan-reload: failed to open mount `{}` at `{}`: {err}",
                    spec.mount_id,
                    normalize_display_path(&spec.dir)
                ),
                is_io: true,
            })?;
        stack
            .mount(&spec.mount_id, spec.priority, Box::new(dir_mount))
            .map_err(|err| HubError::ReloadPlanFailed {
                code: "MOUNT_REGISTER_FAILED",
                report: format!(
                    "cas plan-reload: failed to mount `{}` (priority {}): {err}",
                    spec.mount_id, spec.priority
                ),
                is_io: false,
            })?;
    }

    let mut sorted_changes = changes.to_vec();
    sorted_changes.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.source_mount_id.cmp(&b.source_mount_id))
    });

    let phase0 = filter_winning_layer_changes(&stack, &sorted_changes);
    let mut graph = AssetDependencyGraph::new();
    let mut uid_by_path: BTreeMap<String, AssetUid> = BTreeMap::new();
    let mut path_by_uid: BTreeMap<AssetUid, String> = BTreeMap::new();

    if let Some(dir) = assets_dir {
        let index = AssetIndex::scan_directory(dir, ScanOptions::default()).map_err(|err| {
            HubError::ReloadPlanFailed {
                code: "ASSETS_SCAN_FAILED",
                report: format!(
                    "cas plan-reload: failed to scan assets dir `{}`: {err}",
                    normalize_display_path(dir)
                ),
                is_io: matches!(err, unbound_engine_assets::AssetError::Io { .. }),
            }
        })?;
        graph = AssetDependencyGraph::from_directory(dir, &index).map_err(|err| {
            HubError::ReloadPlanFailed {
                code: "DEPENDENCY_GRAPH_FAILED",
                report: format!(
                    "cas plan-reload: failed to build dependency graph from `{}`: {err}",
                    normalize_display_path(dir)
                ),
                is_io: matches!(err, unbound_engine_assets::AssetError::Io { .. }),
            }
        })?;
        for record in index.iter() {
            uid_by_path.insert(record.path.clone(), record.uid);
            path_by_uid.insert(record.uid, record.path.clone());
        }
    }

    for (raw_dependent, raw_dependency) in extra_deps {
        let dependent =
            normalize_asset_path(raw_dependent).map_err(|err| HubError::ReloadPlanFailed {
                code: "INVALID_DEPENDENCY_PATH",
                report: format!("cas plan-reload: invalid dependent path `{raw_dependent}`: {err}"),
                is_io: false,
            })?;
        let dependency =
            normalize_asset_path(raw_dependency).map_err(|err| HubError::ReloadPlanFailed {
                code: "INVALID_DEPENDENCY_PATH",
                report: format!(
                    "cas plan-reload: invalid dependency path `{raw_dependency}`: {err}"
                ),
                is_io: false,
            })?;
        let dep_uid = resolve_or_register_uid(&dependent, &mut uid_by_path, &mut path_by_uid);
        let target_uid = resolve_or_register_uid(&dependency, &mut uid_by_path, &mut path_by_uid);
        graph.add_dependency(dep_uid, target_uid);
    }

    let mut changed_uids = Vec::with_capacity(phase0.accepted_paths.len());
    for path in &phase0.accepted_paths {
        let uid = resolve_or_register_uid(path, &mut uid_by_path, &mut path_by_uid);
        graph.register_node(uid);
        changed_uids.push(uid);
    }

    let mut diagnostics = phase0.diagnostics;
    let (direct_roots, transitive_dependents, topological_order) = if changed_uids.is_empty() {
        (Vec::new(), Vec::new(), Vec::new())
    } else {
        let plan = compute_impact_plan(&graph, &changed_uids).map_err(|err| match err {
            HotReloadTxError::DependencyCycle { ref chain } => {
                let rendered: Vec<String> = chain
                    .iter()
                    .map(|uid| {
                        path_by_uid
                            .get(uid)
                            .cloned()
                            .unwrap_or_else(|| uid.to_hex())
                    })
                    .collect();
                HubError::ReloadPlanFailed {
                    code: "DEPENDENCY_CYCLE",
                    report: format!(
                        "cas plan-reload: dependency cycle detected: {}",
                        rendered.join(" -> ")
                    ),
                    is_io: false,
                }
            }
            other => HubError::ReloadPlanFailed {
                code: "IMPACT_PLAN_FAILED",
                report: format!("cas plan-reload: {other}"),
                is_io: false,
            },
        })?;

        let direct = plan
            .impact
            .direct_roots
            .iter()
            .map(|uid| {
                (
                    uid.to_hex(),
                    path_by_uid
                        .get(uid)
                        .cloned()
                        .unwrap_or_else(|| uid.to_hex()),
                )
            })
            .collect();
        let transitive = plan
            .impact
            .transitive_dependents
            .iter()
            .map(|uid| {
                (
                    uid.to_hex(),
                    path_by_uid
                        .get(uid)
                        .cloned()
                        .unwrap_or_else(|| uid.to_hex()),
                )
            })
            .collect();
        let topo = plan
            .topological_order
            .iter()
            .map(|uid| {
                let path = path_by_uid
                    .get(uid)
                    .cloned()
                    .unwrap_or_else(|| uid.to_hex());
                let depth = plan.depth_map.get(uid).copied().unwrap_or(0);
                let (reason, triggered_by) = match plan.reasons.get(uid) {
                    Some(ClosureNodeReason::DirectChange) | None => {
                        (String::from("direct_change"), Vec::new())
                    }
                    Some(ClosureNodeReason::TransitiveDependent { triggered_by }) => {
                        let triggers = triggered_by
                            .iter()
                            .map(|src| {
                                path_by_uid
                                    .get(src)
                                    .cloned()
                                    .unwrap_or_else(|| src.to_hex())
                            })
                            .collect();
                        (String::from("transitive_dependent"), triggers)
                    }
                };
                ReloadPlanNode {
                    uid: uid.to_hex(),
                    path,
                    depth,
                    reason,
                    triggered_by,
                }
            })
            .collect();
        (direct, transitive, topo)
    };

    let slang_paths: Vec<String> = phase0
        .slang_paths
        .iter()
        .map(|path| normalize_display_path(path))
        .collect();

    let planned_action = if phase0.accepted_paths.is_empty() {
        if !phase0.shadowed.is_empty() {
            String::from("shadowed_only")
        } else if !slang_paths.is_empty() {
            String::from("slang_only")
        } else {
            String::from("idle")
        }
    } else if replay_locked {
        diagnostics.push(AssetDiagnostic {
            code: String::from(DIAG_CODE_HOT_RELOAD_DEFERRED_REPLAY),
            severity: DiagnosticSeverity::Info,
            category: DiagnosticCategory::HotReload,
            asset_uid: None,
            asset_path: phase0.accepted_paths.first().cloned(),
            field: None,
            message: format!(
                "deferred hot-reload plan ({} accepted asset(s)) while deterministic replay is active",
                phase0.accepted_paths.len()
            ),
            hint: String::from(
                "Exit replay recording/playback to apply deferred asset reloads at the next frame-boundary safepoint.",
            ),
            related_assets: phase0.accepted_paths.clone(),
        });
        String::from("deferred_during_replay")
    } else {
        String::from("commit_at_safepoint")
    };

    let mounts_summary = stack
        .mounts()
        .into_iter()
        .map(|desc| (desc.mount_id, desc.priority))
        .collect();

    Ok(ReloadPlanCliReport {
        planned_action,
        replay_locked,
        mounts: mounts_summary,
        accepted_paths: phase0.accepted_paths,
        slang_paths,
        shadowed: phase0.shadowed,
        direct_roots,
        transitive_dependents,
        topological_order,
        diagnostics,
    })
}

pub(crate) fn run_cas_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing subcommand for `cas`\n\n{}",
            cas_usage_text()
        )));
    };
    let rest = &args[1..];
    match subcommand {
        "inspect" => run_cas_inspect(rest, false),
        "verify" => run_cas_inspect(rest, true),
        "gc" => run_cas_gc(rest),
        "plan-reload" => run_cas_plan_reload(rest),
        "help" | "--help" | "-h" => Ok(cas_usage_text()),
        other => Err(HubError::InvalidArguments(format!(
            "unknown `cas` subcommand `{other}`\n\n{}",
            cas_usage_text()
        ))),
    }
}

fn run_cas_inspect(args: &[String], verify_mode: bool) -> Result<String, HubError> {
    let command_label = if verify_mode { "verify" } else { "inspect" };
    let json_command = if verify_mode {
        "cas-verify"
    } else {
        "cas-inspect"
    };
    let schema_version = if verify_mode {
        CAS_VERIFY_JSON_SCHEMA_VERSION
    } else {
        CAS_INSPECT_JSON_SCHEMA_VERSION
    };

    let mut cas_dir: Option<&str> = None;
    let mut json_output = false;
    let mut fail_on_corrupt = verify_mode;

    for arg in args {
        let arg = arg.as_str();
        if arg == "--json" {
            json_output = true;
        } else if arg == "--fail-on-corrupt" && !verify_mode {
            fail_on_corrupt = true;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `cas {command_label}`"
            )));
        } else if cas_dir.is_none() {
            cas_dir = Some(arg);
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `cas {command_label}`"
            )));
        }
    }

    let Some(dir_str) = cas_dir else {
        return Err(HubError::InvalidArguments(format!(
            "usage: unbound-engine-hub cas {command_label} <cas_dir> [--json]"
        )));
    };

    let dir_path = Path::new(dir_str);
    let display_dir = normalize_display_path(dir_path);

    let report = match inspect_cas_dir(dir_path) {
        Ok(report) => report,
        Err(err) => {
            let is_io = matches!(err, CasError::Io { .. });
            let exit_code = if is_io { EXIT_IO } else { EXIT_CAS_CORRUPTED };
            let code = if is_io { "IO_ERROR" } else { "CAS_ERROR" };
            let message = err.to_string();
            if is_io {
                if json_output {
                    return Err(HubError::CasGcFailed {
                        code,
                        report: format_cas_error_json(
                            json_command,
                            schema_version,
                            exit_code,
                            code,
                            &display_dir,
                            &message,
                        ),
                        is_io: true,
                    });
                }
                return Err(HubError::Io {
                    path: display_dir,
                    message,
                });
            }
            let rendered = if json_output {
                format_cas_error_json(
                    json_command,
                    schema_version,
                    exit_code,
                    code,
                    &display_dir,
                    &message,
                )
            } else {
                format!("cas {command_label}: status=failed dir={display_dir}\nerror: {message}")
            };
            return Err(HubError::CasCorrupted {
                code,
                report: rendered,
            });
        }
    };

    if fail_on_corrupt && !report.is_clean() {
        let rendered = if json_output {
            report.to_json_string(json_command, schema_version, EXIT_CAS_CORRUPTED)
        } else {
            report.to_plain_text(command_label)
        };
        return Err(HubError::CasCorrupted {
            code: "CAS_CORRUPTED",
            report: rendered,
        });
    }

    if json_output {
        Ok(report.to_json_string(json_command, schema_version, EXIT_OK))
    } else {
        Ok(report.to_plain_text(command_label))
    }
}

fn run_cas_gc(args: &[String]) -> Result<String, HubError> {
    let mut cas_dir: Option<&str> = None;
    let mut keep_recipes_raw: Vec<String> = Vec::new();
    let mut keep_blobs_raw: Vec<String> = Vec::new();
    let mut roots_files: Vec<String> = Vec::new();
    let mut dry_run = false;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--keep-recipe" {
            let Some(value) = args.get(idx + 1) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--keep-recipe`",
                )));
            };
            keep_recipes_raw.push(value.clone());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--keep-recipe=") {
            keep_recipes_raw.push(value.to_owned());
            idx += 1;
        } else if arg == "--keep-blob" {
            let Some(value) = args.get(idx + 1) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--keep-blob`",
                )));
            };
            keep_blobs_raw.push(value.clone());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--keep-blob=") {
            keep_blobs_raw.push(value.to_owned());
            idx += 1;
        } else if arg == "--roots-file" {
            let Some(value) = args.get(idx + 1) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--roots-file`",
                )));
            };
            roots_files.push(value.clone());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--roots-file=") {
            roots_files.push(value.to_owned());
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `cas gc`"
            )));
        } else if cas_dir.is_none() {
            cas_dir = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `cas gc`"
            )));
        }
    }

    let Some(dir_str) = cas_dir else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub cas gc <cas_dir> [--keep-recipe <hex>]... [--keep-blob <hex>]... [--roots-file <path>]... [--dry-run] [--json]",
        )));
    };

    let dir_path = Path::new(dir_str);
    let display_dir = normalize_display_path(dir_path);
    let mut roots = CasGcRootSet::default();

    for raw in &keep_recipes_raw {
        for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let hash = CookRecipeHash::from_hex(token).map_err(|err| {
                build_cas_gc_error(
                    json_output,
                    &display_dir,
                    "INVALID_RECIPE_HASH",
                    false,
                    &format!("invalid `--keep-recipe` `{token}`: {err}"),
                )
            })?;
            roots.recipes.insert(hash);
        }
    }

    for raw in &keep_blobs_raw {
        for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let hash = CookedPayloadHash::from_hex(token).map_err(|err| {
                build_cas_gc_error(
                    json_output,
                    &display_dir,
                    "INVALID_BLOB_HASH",
                    false,
                    &format!("invalid `--keep-blob` `{token}`: {err}"),
                )
            })?;
            roots.blobs.insert(hash);
        }
    }

    for file_str in &roots_files {
        let file_path = Path::new(file_str);
        load_roots_file(file_path, &mut roots).map_err(|(code, is_io, msg)| {
            build_cas_gc_error(json_output, &display_dir, code, is_io, &msg)
        })?;
    }

    let report = gc_cas_dir(dir_path, &roots, dry_run).map_err(|err| {
        let is_io = matches!(err, CasError::Io { .. });
        let code = if is_io { "IO_ERROR" } else { "CAS_GC_ERROR" };
        build_cas_gc_error(json_output, &display_dir, code, is_io, &err.to_string())
    })?;

    if json_output {
        Ok(report.to_json_string())
    } else {
        Ok(report.to_plain_text())
    }
}

fn run_cas_plan_reload(args: &[String]) -> Result<String, HubError> {
    let mut mounts: Vec<ReloadMountSpec> = Vec::new();
    let mut assets_dir: Option<PathBuf> = None;
    let mut extra_deps: Vec<(String, String)> = Vec::new();
    let mut changes: Vec<MountFileChange> = Vec::new();
    let mut replay_locked = false;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--mount" {
            let Some(value) = args.get(idx + 1) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--mount` (expected `<id>@<priority>=<dir>`)",
                )));
            };
            mounts.push(parse_mount_spec(value)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mount=") {
            mounts.push(parse_mount_spec(value)?);
            idx += 1;
        } else if arg == "--assets-dir" {
            let Some(value) = args.get(idx + 1) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--assets-dir`",
                )));
            };
            assets_dir = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--assets-dir=") {
            assets_dir = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--dep" {
            let Some(value) = args.get(idx + 1) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--dep` (expected `<dependent>=<dependency>`)",
                )));
            };
            extra_deps.push(parse_dep_spec(value)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--dep=") {
            extra_deps.push(parse_dep_spec(value)?);
            idx += 1;
        } else if arg == "--change" {
            let Some(value) = args.get(idx + 1) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--change` (expected `[<mount_id>@]<path>`)",
                )));
            };
            changes.push(parse_change_spec(value)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--change=") {
            changes.push(parse_change_spec(value)?);
            idx += 1;
        } else if arg == "--replay-locked" {
            replay_locked = true;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `cas plan-reload`"
            )));
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `cas plan-reload`"
            )));
        }
    }

    if changes.is_empty() {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub cas plan-reload [--mount <id>@<priority>=<dir>]... [--assets-dir <dir>] [--dep <dependent>=<dependency>]... --change [<mount_id>@]<path>... [--replay-locked] [--json]",
        )));
    }

    match plan_hot_reload_offline(
        &mounts,
        assets_dir.as_deref(),
        &extra_deps,
        &changes,
        replay_locked,
    ) {
        Ok(report) => Ok(if json_output {
            report.to_json_string()
        } else {
            report.to_plain_text()
        }),
        Err(HubError::ReloadPlanFailed {
            code,
            report,
            is_io,
        }) => {
            if json_output {
                let exit_code = if is_io {
                    EXIT_IO
                } else {
                    EXIT_RELOAD_PLAN_FAILED
                };
                let json = JsonValue::object([
                    ("command", JsonValue::string("cas-plan-reload")),
                    ("error_code", JsonValue::string(code)),
                    ("exit_code", JsonValue::U64(u64::from(exit_code))),
                    ("message", JsonValue::string(&report)),
                    (
                        "schema_version",
                        JsonValue::U64(CAS_PLAN_RELOAD_JSON_SCHEMA_VERSION),
                    ),
                    ("status", JsonValue::string("failed")),
                ])
                .to_pretty_string();
                Err(HubError::ReloadPlanFailed {
                    code,
                    report: json,
                    is_io,
                })
            } else {
                Err(HubError::ReloadPlanFailed {
                    code,
                    report,
                    is_io,
                })
            }
        }
        Err(other) => Err(other),
    }
}

fn parse_mount_spec(raw: &str) -> Result<ReloadMountSpec, HubError> {
    let Some((lhs, dir_str)) = raw.split_once('=') else {
        return Err(HubError::InvalidArguments(format!(
            "invalid `--mount` `{raw}`: expected `<id>@<priority>=<dir>`"
        )));
    };
    let Some((mount_id, priority_str)) = lhs.rsplit_once('@') else {
        return Err(HubError::InvalidArguments(format!(
            "invalid `--mount` `{raw}`: expected `<id>@<priority>=<dir>`"
        )));
    };
    if mount_id.trim().is_empty() || dir_str.trim().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "invalid `--mount` `{raw}`: mount id and directory must not be empty"
        )));
    }
    let priority = parse_mount_priority(priority_str)?;
    Ok(ReloadMountSpec {
        mount_id: mount_id.to_owned(),
        priority,
        dir: PathBuf::from(dir_str),
    })
}

fn parse_mount_priority(raw: &str) -> Result<i32, HubError> {
    match raw {
        "base" => Ok(MOUNT_PRIORITY_BASE),
        "dlc" => Ok(MOUNT_PRIORITY_DLC),
        "mod" => Ok(MOUNT_PRIORITY_MOD),
        "patch" => Ok(MOUNT_PRIORITY_PATCH),
        "dev" => Ok(MOUNT_PRIORITY_DEV_OVERLAY),
        other => other.parse::<i32>().map_err(|_| {
            HubError::InvalidArguments(format!(
                "invalid mount priority `{other}` (expected integer or base|dlc|mod|patch|dev)"
            ))
        }),
    }
}

fn parse_dep_spec(raw: &str) -> Result<(String, String), HubError> {
    let Some((dependent, dependency)) = raw.split_once('=') else {
        return Err(HubError::InvalidArguments(format!(
            "invalid `--dep` `{raw}`: expected `<dependent>=<dependency>`"
        )));
    };
    if dependent.trim().is_empty() || dependency.trim().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "invalid `--dep` `{raw}`: dependent and dependency paths must not be empty"
        )));
    }
    Ok((dependent.to_owned(), dependency.to_owned()))
}

fn parse_change_spec(raw: &str) -> Result<MountFileChange, HubError> {
    let (mount_id, path) = match raw.split_once('@') {
        Some((mount_id, path)) => (mount_id, path),
        None => (DEFAULT_DEV_MOUNT_ID, raw),
    };
    if mount_id.trim().is_empty() || path.trim().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "invalid `--change` `{raw}`: mount id and path must not be empty"
        )));
    }
    Ok(MountFileChange::new(mount_id, path))
}

fn load_roots_file(
    path: &Path,
    roots: &mut CasGcRootSet,
) -> Result<(), (&'static str, bool, String)> {
    let display = normalize_display_path(path);
    let content = fs::read_to_string(path).map_err(|err| {
        (
            "IO_ERROR",
            true,
            format!("failed to read roots file `{display}`: {err}"),
        )
    })?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    if trimmed.starts_with('{') {
        let parsed = ParsedJson::parse(trimmed).map_err(|err| {
            (
                "INVALID_ROOTS_FILE",
                false,
                format!("invalid JSON roots file `{display}`: {err}"),
            )
        })?;
        let obj = parsed.as_object().map_err(|err| {
            (
                "INVALID_ROOTS_FILE",
                false,
                format!("roots file `{display}` must be a JSON object: {err}"),
            )
        })?;
        if let Some(recipes_val) = obj.get("recipes") {
            let items = recipes_val.as_array().map_err(|err| {
                (
                    "INVALID_ROOTS_FILE",
                    false,
                    format!("`recipes` in `{display}` must be a JSON array: {err}"),
                )
            })?;
            for item in items {
                let hex = item.as_str().map_err(|err| {
                    (
                        "INVALID_ROOTS_FILE",
                        false,
                        format!("recipe entry in `{display}` must be a string: {err}"),
                    )
                })?;
                let hash = CookRecipeHash::from_hex(hex).map_err(|err| {
                    (
                        "INVALID_RECIPE_HASH",
                        false,
                        format!("invalid recipe hash `{hex}` in `{display}`: {err}"),
                    )
                })?;
                roots.recipes.insert(hash);
            }
        }
        if let Some(blobs_val) = obj.get("blobs") {
            let items = blobs_val.as_array().map_err(|err| {
                (
                    "INVALID_ROOTS_FILE",
                    false,
                    format!("`blobs` in `{display}` must be a JSON array: {err}"),
                )
            })?;
            for item in items {
                let hex = item.as_str().map_err(|err| {
                    (
                        "INVALID_ROOTS_FILE",
                        false,
                        format!("blob entry in `{display}` must be a string: {err}"),
                    )
                })?;
                let hash = CookedPayloadHash::from_hex(hex).map_err(|err| {
                    (
                        "INVALID_BLOB_HASH",
                        false,
                        format!("invalid blob hash `{hex}` in `{display}`: {err}"),
                    )
                })?;
                roots.blobs.insert(hash);
            }
        }
        return Ok(());
    }

    for (line_idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(hex) = line.strip_prefix("recipe:") {
            let hash = CookRecipeHash::from_hex(hex.trim()).map_err(|err| {
                (
                    "INVALID_RECIPE_HASH",
                    false,
                    format!(
                        "invalid recipe hash at `{display}` line {}: {err}",
                        line_idx + 1
                    ),
                )
            })?;
            roots.recipes.insert(hash);
        } else if let Some(hex) = line.strip_prefix("blob:") {
            let hash = CookedPayloadHash::from_hex(hex.trim()).map_err(|err| {
                (
                    "INVALID_BLOB_HASH",
                    false,
                    format!(
                        "invalid blob hash at `{display}` line {}: {err}",
                        line_idx + 1
                    ),
                )
            })?;
            roots.blobs.insert(hash);
        } else {
            return Err((
                "INVALID_ROOTS_FILE",
                false,
                format!(
                    "invalid entry `{line}` at `{display}` line {} (expected `recipe:<hex>` or `blob:<hex>`)",
                    line_idx + 1
                ),
            ));
        }
    }

    Ok(())
}

fn build_cas_gc_error(
    json_output: bool,
    display_dir: &str,
    code: &'static str,
    is_io: bool,
    message: &str,
) -> HubError {
    let exit_code = if is_io { EXIT_IO } else { EXIT_CAS_GC_FAILED };
    let report = if json_output {
        format_cas_error_json(
            "cas-gc",
            CAS_GC_JSON_SCHEMA_VERSION,
            exit_code,
            code,
            display_dir,
            message,
        )
    } else {
        format!("cas gc: status=failed code={code} dir={display_dir}\nerror: {message}")
    };
    HubError::CasGcFailed {
        code,
        report,
        is_io,
    }
}

fn format_cas_error_json(
    command: &str,
    schema_version: u64,
    exit_code: u8,
    error_code: &str,
    cas_dir: &str,
    message: &str,
) -> String {
    JsonValue::object([
        ("cas_dir", JsonValue::string(cas_dir)),
        ("command", JsonValue::string(command)),
        ("error_code", JsonValue::string(error_code)),
        ("exit_code", JsonValue::U64(u64::from(exit_code))),
        ("message", JsonValue::string(message)),
        ("schema_version", JsonValue::U64(schema_version)),
        ("status", JsonValue::string("failed")),
    ])
    .to_pretty_string()
}

fn resolve_or_register_uid(
    normalized_path: &str,
    uid_by_path: &mut BTreeMap<String, AssetUid>,
    path_by_uid: &mut BTreeMap<AssetUid, String>,
) -> AssetUid {
    if let Some(&uid) = uid_by_path.get(normalized_path) {
        return uid;
    }
    let uid = AssetUid::from_path(normalized_path);
    uid_by_path.insert(normalized_path.to_owned(), uid);
    path_by_uid.insert(uid, normalized_path.to_owned());
    uid
}

fn diagnostic_to_json(diag: &AssetDiagnostic) -> JsonValue {
    let related = diag.related_assets.iter().map(JsonValue::string).collect();
    JsonValue::object([
        (
            "asset_path",
            match &diag.asset_path {
                Some(path) => JsonValue::string(path),
                None => JsonValue::Null,
            },
        ),
        (
            "asset_uid",
            match diag.asset_uid {
                Some(uid) => JsonValue::string(uid.to_hex()),
                None => JsonValue::Null,
            },
        ),
        ("category", JsonValue::string(diag.category.as_str())),
        ("code", JsonValue::string(&diag.code)),
        (
            "field",
            match &diag.field {
                Some(field) => JsonValue::string(field),
                None => JsonValue::Null,
            },
        ),
        ("hint", JsonValue::string(&diag.hint)),
        ("message", JsonValue::string(&diag.message)),
        ("related_assets", JsonValue::Array(related)),
        ("severity", JsonValue::string(diag.severity.as_str())),
    ])
}

fn collect_files_sorted(root: &Path, ext: &str) -> Result<Vec<PathBuf>, CasError> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    collect_files_recursive(root, ext, 0, &mut out)?;
    out.sort();
    Ok(out)
}

const MAX_CAS_WALK_DEPTH: usize = 32;

fn collect_files_recursive(
    dir: &Path,
    ext: &str,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), CasError> {
    if depth > MAX_CAS_WALK_DEPTH {
        return Ok(());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| CasError::io(normalize_display_path(dir), &err))? {
        let entry = entry.map_err(|err| CasError::io(normalize_display_path(dir), &err))?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_files_recursive(&path, ext, depth + 1, out)?;
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s == ext)
        {
            out.push(path);
        }
    }
    Ok(())
}

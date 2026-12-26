//! `unbound-engine-assets`：L1 纯 CPU、零 GPU/窗口依赖的资产与场景子系统。
//!
//! 提供分散式 `.meta` 文本边车与确定性内存索引、强类型代际句柄 [`Handle<T>`]、
//! Dev 直读热重载与 Ship 离线 Cook/只读 VFS 双模管线、多挂载点虚拟文件系统栈、
//! 资产依赖图影响面分析与拓扑加载序导出，以及基于 `RON 0.12.3` 与
//! `#[derive(Inspectable)]` 的 `.scene.ron` / `.prefab.ron` 稀疏覆写序列化能力。

pub mod dep_graph;
pub mod error;
pub mod handle;
pub mod loader;
pub mod meta;
pub mod reload;
pub mod scene;
pub mod server;
pub mod streaming;
pub mod uid;
pub mod vfs;
pub mod virtual_mounts;

pub use dep_graph::{AssetDependencyGraph, ImpactClosure};
pub use error::{AssetError, ValidationIssue, ValidationMode, ValidationSeverity};
pub use handle::{Asset, FallbackAsset, Handle, LoadState, UntypedHandle};
pub use loader::{
    AssetLoader, AudioAssetLoader, AudioFormat, AudioSourceAsset, BinaryAsset, BinaryAssetLoader,
    EnvironmentImageAssetLoader, EnvironmentImageFormat, EnvironmentImageSourceAsset,
    GltfAssetLoader, GltfSourceAsset, ImageAssetLoader, ImageFormat, ImageSourceAsset,
    LIGHT_PROBE_VOLUME_BLOB_MAGIC, LIGHT_PROBE_VOLUME_BLOB_VERSION,
    LIGHT_PROBE_VOLUME_HEADER_BYTES, LightProbeVolumeBlobAsset, LightProbeVolumeBlobAssetLoader,
    OPENEXR_MAGIC, RADIANCE_HDR_MAGIC, RADIANCE_RGBE_MAGIC, RonAssetLoader, SH9_PROBE_STRIDE_BYTES,
    TextAsset, TextAssetLoader,
};
pub use meta::{
    AssetIndex, AssetMeta, AssetRecord, META_EXTENSION, META_SCHEMA_VERSION, ScanOptions,
    is_meta_path, meta_path_for,
};
pub use reload::{
    AssetReloadFailed, AssetReloaded, DEFAULT_RELOAD_DEBOUNCE_MS, DEFAULT_RELOAD_RETRY_BACKOFF_MS,
    ReloadDebounceQueue, ReloadReport,
};
pub use scene::{
    ComponentData, ComponentRegistry, EntityBlueprint, FieldOverride, LocalId,
    PREFAB_SCHEMA_VERSION, PrefabAsset, PrefabAssetLoader, PrefabInstance, PrefabResolver,
    ResolvedEntity, ResolvedScene, SCENE_SCHEMA_VERSION, SceneAsset, SceneAssetLoader,
    SerializedFieldValue, resolve_scene,
};
pub use server::{AssetServer, AssetsPlugin};
pub use streaming::{
    AssetStreamingScheduler, DEFAULT_MAX_BYTES_PER_STEP, DEFAULT_MAX_LOADS_PER_STEP,
    DEFAULT_MAX_RESIDENT_BYTES, ResidentAsset, StreamingBudgetConfig, StreamingPriority,
    StreamingRequest, StreamingStepReport, StreamingTelemetry,
};
pub use uid::{AssetKind, AssetRef, AssetUid, normalize_asset_path};
pub use vfs::{
    AssetSource, COOK_PACK_MAGIC, COOK_PACK_VERSION, CookEntryStatus, CookOptions, CookReport,
    CookReportEntry, DevFsSource, IncrementalCookPlan, PipelineMode, ShipVfsSource, UbpkDiffEntry,
    UbpkEntryChangeKind, UbpkManifestDiff, UbpkModifiedEntry, UbpkVerificationReport,
    UbpkVerifiedEntry, cook_directory, cook_directory_incremental,
    cook_directory_incremental_to_bytes, cook_directory_to_bytes, diff_ship_vfs, diff_ubpk_bytes,
    diff_ubpk_manifests, plan_incremental_ship_cook, validate_asset_directory, verify_ubpk_bundle,
    verify_ubpk_bundle_file,
};
pub use virtual_mounts::{
    DirectoryMount, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, MemoryMount,
    MountDescriptor, ResolvedVirtualFile, ShipVfsMount, VirtualDirEntry, VirtualFileEntry,
    VirtualMountBackend, VirtualMountStack, normalize_virtual_dir_path, normalize_virtual_path,
};

/// L1 资产子系统标识标记类型。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AssetsSubsystem;

#[cfg(test)]
mod tests {
    use super::AssetsSubsystem;

    #[test]
    fn subsystem_skeleton_compiles_headless() {
        let _subsystem = AssetsSubsystem;
        let clock = unbound_engine_core::FixedTimestepClock::default();
        assert!(clock.fixed_dt() > 0.0);
    }
}

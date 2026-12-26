//! 统一资产服务 [`AssetServer`] 与核心引擎插件 [`AssetsPlugin`]。
//!
//! 对上层提供完全一致的 `AssetServer` / `Handle<T>` 接口，底层无缝切换
//! [`crate::vfs::DevFsSource`] 与 [`crate::vfs::ShipVfsSource`]，并内置热重载防抖、
//! `50/100/200ms` 半写退避重试、`BLAKE3` 空保存跳过与坏资产保旧机制。

use std::any::{Any, TypeId};
use std::collections::BTreeMap;
use std::path::Path;

use unbound_engine_core::{EngineApp, EventRegistry, Plugin};

use crate::dep_graph::AssetDependencyGraph;
use crate::error::{AssetError, ValidationMode};
use crate::handle::{Asset, AssetStorage, FallbackAsset, Handle, LoadState};
use crate::loader::{
    AssetLoader, AudioAssetLoader, BinaryAssetLoader, EnvironmentImageAssetLoader, GltfAssetLoader,
    ImageAssetLoader, LightProbeVolumeBlobAssetLoader, TextAssetLoader,
};
use crate::meta::{AssetIndex, AssetMeta, ScanOptions};
use crate::reload::{
    AssetReloadFailed, AssetReloaded, DEFAULT_RELOAD_DEBOUNCE_MS, ReloadDebounceQueue, ReloadReport,
};
use crate::scene::{
    PrefabAsset, PrefabAssetLoader, PrefabResolver, ResolvedScene, SceneAsset, SceneAssetLoader,
    resolve_scene,
};
use crate::streaming::{AssetStreamingScheduler, StreamingBudgetConfig};
use crate::uid::{AssetKind, AssetRef, AssetUid};
use crate::vfs::{AssetSource, DevFsSource, PipelineMode, ShipVfsSource};

enum ReloadAttempt {
    NotLoaded,
    SkippedUnchanged,
    Reloaded(AssetReloaded),
    DecodeFailed(AssetError),
}

trait AnyAssetStorage: Send + Sync {
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
    fn try_reload_with_loader(
        &mut self,
        loader: &dyn Any,
        uid: AssetUid,
        path: &str,
        bytes: &[u8],
        content_hash: [u8; 32],
        meta: &AssetMeta,
    ) -> ReloadAttempt;
    fn record_reload_failure(&mut self, uid: AssetUid, path: String, error: AssetError) -> u64;
}

impl<T: Asset> AnyAssetStorage for AssetStorage<T> {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn try_reload_with_loader(
        &mut self,
        loader: &dyn Any,
        uid: AssetUid,
        path: &str,
        bytes: &[u8],
        content_hash: [u8; 32],
        meta: &AssetMeta,
    ) -> ReloadAttempt {
        let Some(slot) = self.slot_by_uid(uid) else {
            return ReloadAttempt::NotLoaded;
        };
        if slot.content_hash == content_hash && slot.value.is_some() && slot.version > 0 {
            return ReloadAttempt::SkippedUnchanged;
        }
        let Some(typed_loader) = loader.downcast_ref::<Box<dyn AssetLoader<T>>>() else {
            return ReloadAttempt::NotLoaded;
        };
        match typed_loader.load(bytes, meta) {
            Ok(asset) => {
                let (_handle, new_version) =
                    self.insert_loaded(uid, path.to_owned(), content_hash, asset);
                ReloadAttempt::Reloaded(AssetReloaded {
                    uid,
                    kind: T::KIND,
                    path: path.to_owned(),
                    new_version,
                })
            }
            Err(error) => ReloadAttempt::DecodeFailed(error),
        }
    }

    fn record_reload_failure(&mut self, uid: AssetUid, path: String, error: AssetError) -> u64 {
        self.record_failure(uid, path, error)
    }
}

/// 统一双模资产服务器（Dev 直读热重载与 Ship VFS 共用同一套 API）。
pub struct AssetServer {
    source: Box<dyn AssetSource>,
    storages: BTreeMap<TypeId, Box<dyn AnyAssetStorage>>,
    loaders: BTreeMap<TypeId, Box<dyn Any + Send + Sync>>,
    uid_types: BTreeMap<AssetUid, TypeId>,
    path_to_uid: BTreeMap<String, AssetUid>,
    reload_queue: ReloadDebounceQueue,
    dependency_graph: AssetDependencyGraph,
    streaming_scheduler: AssetStreamingScheduler,
    validation_mode: ValidationMode,
}

impl std::fmt::Debug for AssetServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssetServer")
            .field("mode", &self.source.mode())
            .field("indexed_assets", &self.source.index().len())
            .field("loaded_storages", &self.storages.len())
            .field("pending_reloads", &self.reload_queue.pending_len())
            .field("pending_retries", &self.reload_queue.pending_retry_len())
            .finish()
    }
}

impl AssetServer {
    /// 以指定底层 [`AssetSource`] 创建服务器，并预注册全部内置纯 CPU 加载器。
    #[must_use]
    pub fn with_source(source: Box<dyn AssetSource>) -> Self {
        let validation_mode = match source.mode() {
            PipelineMode::Dev => ValidationMode::Dev,
            PipelineMode::Ship => ValidationMode::ShipCook,
        };
        let mut server = Self {
            source,
            storages: BTreeMap::new(),
            loaders: BTreeMap::new(),
            uid_types: BTreeMap::new(),
            path_to_uid: BTreeMap::new(),
            reload_queue: ReloadDebounceQueue::new(DEFAULT_RELOAD_DEBOUNCE_MS),
            dependency_graph: AssetDependencyGraph::new(),
            streaming_scheduler: AssetStreamingScheduler::new(StreamingBudgetConfig::default()),
            validation_mode,
        };
        server.register_builtin_loaders();
        server
    }

    /// 打开开发模式源目录并构造 [`AssetServer`]。
    pub fn from_dev_dir(
        root: impl AsRef<Path>,
        scan_options: ScanOptions,
    ) -> Result<Self, AssetError> {
        let source = DevFsSource::open(root, scan_options)?;
        Ok(Self::with_source(Box::new(source)))
    }

    /// 打开离线 Cook `.ubpk` 文件并构造发布模式只读 [`AssetServer`]。
    pub fn from_ship_pack_file(pak_path: impl AsRef<Path>) -> Result<Self, AssetError> {
        let source = ShipVfsSource::from_file(pak_path)?;
        Ok(Self::with_source(Box::new(source)))
    }

    /// 从内存 `.ubpk` 字节流构造发布模式只读 [`AssetServer`]。
    pub fn from_ship_pack_bytes(bytes: Vec<u8>) -> Result<Self, AssetError> {
        let source = ShipVfsSource::from_bytes(bytes)?;
        Ok(Self::with_source(Box::new(source)))
    }

    fn register_builtin_loaders(&mut self) {
        self.register_loader(BinaryAssetLoader);
        self.register_loader(TextAssetLoader);
        self.register_loader(GltfAssetLoader);
        self.register_loader(ImageAssetLoader);
        self.register_loader(EnvironmentImageAssetLoader);
        self.register_loader(LightProbeVolumeBlobAssetLoader);
        self.register_loader(AudioAssetLoader);
        self.register_loader(PrefabAssetLoader);
        self.register_loader(SceneAssetLoader);
    }

    /// 注册或覆盖特定资产类型的 [`AssetLoader`]。
    pub fn register_loader<T: Asset, L: AssetLoader<T> + 'static>(&mut self, loader: L) {
        let boxed: Box<dyn AssetLoader<T>> = Box::new(loader);
        self.loaders.insert(TypeId::of::<T>(), Box::new(boxed));
    }

    /// 设置热重载防抖窗口时长（毫秒），保留当前半写重试退避配置。
    pub fn set_reload_debounce_ms(&mut self, debounce_ms: u64) {
        self.reload_queue.set_debounce_ms(debounce_ms);
    }

    /// 设置热重载半写退避重试间隔序列（毫秒），默认 `[50, 100, 200]`。
    pub fn set_reload_retry_backoff_ms(&mut self, backoff_ms: Vec<u64>) {
        self.reload_queue.set_retry_backoff_ms(backoff_ms);
    }

    /// 返回当前运行模式（`Dev` 或 `Ship`）。
    #[must_use]
    pub fn mode(&self) -> PipelineMode {
        self.source.mode()
    }

    /// 返回只读内存资产索引。
    #[must_use]
    pub fn index(&self) -> &AssetIndex {
        self.source.index()
    }

    /// 返回当前校验严格度模式。
    #[must_use]
    pub const fn validation_mode(&self) -> ValidationMode {
        self.validation_mode
    }

    /// 返回当前待处理热重载队列（含防抖与退避重试）总条目数。
    #[must_use]
    pub fn pending_reload_count(&self) -> usize {
        self.reload_queue.pending_len()
    }

    /// 返回当前处于半写退避重试等待中的路径数。
    #[must_use]
    pub fn pending_retry_count(&self) -> usize {
        self.reload_queue.pending_retry_len()
    }

    /// Returns the read-only asset dependency graph and reverse invalidation index.
    #[must_use]
    pub fn dependency_graph(&self) -> &AssetDependencyGraph {
        &self.dependency_graph
    }

    /// Returns a mutable reference to the asset dependency graph.
    pub fn dependency_graph_mut(&mut self) -> &mut AssetDependencyGraph {
        &mut self.dependency_graph
    }

    /// Rebuilds the deterministic dependency graph from all indexed `Scene` and `Prefab` assets.
    pub fn rebuild_dependency_graph(&mut self) -> Result<&AssetDependencyGraph, AssetError> {
        let mut graph = AssetDependencyGraph::new();
        let records: Vec<_> = self.source.index().iter().cloned().collect();
        for record in &records {
            graph.register_node(record.uid);
        }
        for record in &records {
            match record.kind {
                AssetKind::Scene => {
                    let bytes = self.source.read_bytes_by_uid(record.uid)?;
                    let scene = SceneAssetLoader.load(&bytes, &record.meta)?;
                    for instance in &scene.prefab_instances {
                        let target = self.source.index().resolve(&instance.prefab)?;
                        graph.add_dependency(record.uid, target.uid);
                    }
                }
                AssetKind::Prefab => {
                    let bytes = self.source.read_bytes_by_uid(record.uid)?;
                    let prefab = PrefabAssetLoader.load(&bytes, &record.meta)?;
                    for nested in &prefab.nested_prefabs {
                        let target = self.source.index().resolve(&nested.prefab)?;
                        graph.add_dependency(record.uid, target.uid);
                    }
                }
                _ => {}
            }
        }
        self.dependency_graph = graph;
        Ok(&self.dependency_graph)
    }

    /// 通过稳定 [`AssetUid`] 加载资产（推荐用于运行时零路径硬编码）。
    pub fn load_by_uid<T: Asset>(&mut self, uid: AssetUid) -> Result<Handle<T>, AssetError> {
        self.load(&AssetRef::by_uid(uid))
    }

    /// 通过规范化相对路径加载资产。
    pub fn load_by_path<T: Asset>(&mut self, path: &str) -> Result<Handle<T>, AssetError> {
        self.load(&AssetRef::by_path(path))
    }

    /// 通过 [`AssetRef`]（`AssetUid` 优先 + 原路径兜底）加载或复用已缓存的资产。
    pub fn load<T: Asset>(&mut self, reference: &AssetRef) -> Result<Handle<T>, AssetError> {
        let record = self.source.index().resolve(reference)?.clone();
        let type_id = TypeId::of::<T>();

        if let Some(storage) = self.storage_ref::<T>()
            && let Some(slot) = storage.slot_by_uid(record.uid)
            && slot.value.is_some()
            && slot.version > 0
        {
            return Ok(Handle::new(record.uid, slot.generation));
        }

        let bytes = self.source.read_bytes_by_uid(record.uid)?;
        let content_hash = *blake3::hash(&bytes).as_bytes();
        let loaded = self.decode_with_loader::<T>(&bytes, &record.meta);

        let path = record.path.clone();
        let storage = self.storage_mut::<T>();
        match loaded {
            Ok(asset) => {
                let (handle, _version) =
                    storage.insert_loaded(record.uid, record.path, content_hash, asset);
                self.uid_types.insert(record.uid, type_id);
                self.path_to_uid.insert(path, record.uid);
                Ok(handle)
            }
            Err(err) => {
                storage.record_failure(record.uid, record.path, err.clone());
                self.uid_types.insert(record.uid, type_id);
                self.path_to_uid.insert(path, record.uid);
                Err(err)
            }
        }
    }

    /// 加载资产；失败时不 panic，返回内置占位资产对应的有效 [`Handle<T>`] 与结构化错误。
    ///
    /// 适用于开发态零崩溃降级：上层仍可通过返回句柄读取只读占位数据，并在后续修复保存后无缝热重载。
    pub fn load_or_fallback<T: FallbackAsset>(
        &mut self,
        reference: &AssetRef,
    ) -> (Handle<T>, Option<AssetError>) {
        match self.load::<T>(reference) {
            Ok(handle) => (handle, None),
            Err(err) => {
                let (uid, path) = match self.source.index().resolve(reference) {
                    Ok(record) => (record.uid, record.path.clone()),
                    Err(_) => {
                        let desc = reference.describe();
                        let fallback_uid =
                            reference.uid.unwrap_or_else(|| AssetUid::from_path(&desc));
                        (fallback_uid, desc)
                    }
                };
                let type_id = TypeId::of::<T>();
                let handle = self.storage_mut::<T>().record_failure_with_fallback(
                    uid,
                    path.clone(),
                    err.clone(),
                    T::fallback(),
                );
                self.uid_types.insert(uid, type_id);
                self.path_to_uid.insert(path, uid);
                (handle, Some(err))
            }
        }
    }

    /// 通过代际 [`Handle<T>`] 获取只读资产引用（若已卸载或代际不匹配则返回 `None`）。
    #[must_use]
    pub fn get<T: Asset>(&self, handle: Handle<T>) -> Option<&T> {
        self.storage_ref::<T>()?.get(handle)
    }

    /// 查询句柄当前对应的加载状态机。
    #[must_use]
    pub fn load_state<T: Asset>(&self, handle: Handle<T>) -> LoadState {
        self.storage_ref::<T>()
            .map_or(LoadState::Unloaded, |storage| storage.state(handle))
    }

    /// 查询句柄当前生效的单调递增版本号（未加载或已卸载时返回 `None`）。
    #[must_use]
    pub fn asset_version<T: Asset>(&self, handle: Handle<T>) -> Option<u64> {
        self.storage_ref::<T>()?.version(handle)
    }

    /// 卸载指定资产并递增代际号，使所有既有 [`Handle<T>`] 立即失效。
    pub fn unload<T: Asset>(&mut self, handle: Handle<T>) -> bool {
        let Some(storage) = self.storage_mut_existing::<T>() else {
            return false;
        };
        storage.unload(handle)
    }

    /// 手动向防抖队列注入一条路径变更通知（适合外部文件监视器或确定性测试驱动）。
    pub fn notify_path_changed(&mut self, path: &str, now_ms: u64) {
        if self.source.mode() == PipelineMode::Dev {
            self.reload_queue.enqueue(path, now_ms);
        }
    }

    /// 在 Dev 模式下扫描源目录变更（通过 `BLAKE3` 跳过空保存），并将变更路径推入防抖队列。
    pub fn poll_dev_changes(&mut self, now_ms: u64) -> Result<Vec<String>, AssetError> {
        if self.source.mode() != PipelineMode::Dev {
            return Ok(Vec::new());
        }
        let changed = self.source.refresh_changed_paths()?;
        for path in &changed {
            self.reload_queue.enqueue(path, now_ms);
        }
        Ok(changed)
    }

    /// 执行到期防抖与退避重试路径的原子热重载，并可选向 [`EventRegistry`] 广播事件。
    ///
    /// - 字节 `BLAKE3` 未变化时跳过，不递增版本号；
    /// - 解析或读取失败时按逻辑时钟阶梯退避（默认 `50/100/200ms`）调度重试，重试期间保留旧有效资产；
    /// - 解析成功时原子替换资产并递增版本号、发送 [`AssetReloaded`]；
    /// - 重试耗尽仍失败时**保留旧有效资产且不递增版本号**，发送 [`AssetReloadFailed`]。
    pub fn process_reloads(
        &mut self,
        now_ms: u64,
        mut events: Option<&mut EventRegistry>,
    ) -> ReloadReport {
        let mut report = ReloadReport::default();
        if self.source.mode() != PipelineMode::Dev {
            return report;
        }

        let ready_entries = self.reload_queue.drain_ready_with_attempts(now_ms);
        if ready_entries.is_empty() {
            return report;
        }
        let _ = self.source.refresh_changed_paths();

        for (path, retry_count) in ready_entries {
            let (uid, resolved_path, meta_opt) =
                if let Some(record) = self.source.index().get_by_path(&path).cloned() {
                    self.path_to_uid.insert(record.path.clone(), record.uid);
                    (record.uid, record.path, Some(record.meta))
                } else if let Some(&uid) = self.path_to_uid.get(&path) {
                    (uid, path, None)
                } else {
                    continue;
                };

            let Some(&type_id) = self.uid_types.get(&uid) else {
                continue;
            };

            let attempt = if let Some(meta) = meta_opt {
                match self.source.read_bytes_by_uid(uid) {
                    Ok(bytes) => {
                        let content_hash = *blake3::hash(&bytes).as_bytes();
                        let Some(loader) = self.loaders.get(&type_id) else {
                            continue;
                        };
                        let Some(storage) = self.storages.get_mut(&type_id) else {
                            continue;
                        };
                        storage.try_reload_with_loader(
                            loader.as_ref(),
                            uid,
                            &resolved_path,
                            &bytes,
                            content_hash,
                            &meta,
                        )
                    }
                    Err(error) => ReloadAttempt::DecodeFailed(error),
                }
            } else {
                ReloadAttempt::DecodeFailed(AssetError::NotFound {
                    reference: resolved_path.clone(),
                })
            };

            match attempt {
                ReloadAttempt::NotLoaded => {}
                ReloadAttempt::SkippedUnchanged => {
                    report.skipped_unchanged += 1;
                }
                ReloadAttempt::Reloaded(ev) => {
                    if let Some(bus) = events.as_deref_mut() {
                        bus.send(ev.clone());
                    }
                    report.reloaded.push(ev);
                }
                ReloadAttempt::DecodeFailed(error) => {
                    if self
                        .reload_queue
                        .schedule_retry(&resolved_path, now_ms, retry_count)
                        .is_some()
                    {
                        report.retries_scheduled += 1;
                    } else if let Some(storage) = self.storages.get_mut(&type_id) {
                        let kept_version = storage.record_reload_failure(
                            uid,
                            resolved_path.clone(),
                            error.clone(),
                        );
                        let failed = AssetReloadFailed {
                            uid,
                            path: resolved_path,
                            kept_version,
                            error,
                        };
                        if let Some(bus) = events.as_deref_mut() {
                            bus.send(failed.clone());
                        }
                        report.failed.push(failed);
                    }
                }
            }
        }

        report
    }

    /// 清空全部尚未处理的防抖与退避重试热重载队列（供 PIE 退出清理）。
    pub fn clear_pending_reloads(&mut self) {
        self.reload_queue.clear();
    }

    /// Returns the read-only deterministic asset streaming scheduler.
    #[must_use]
    pub fn streaming_scheduler(&self) -> &AssetStreamingScheduler {
        &self.streaming_scheduler
    }

    /// Returns a mutable reference to the deterministic asset streaming scheduler.
    pub fn streaming_scheduler_mut(&mut self) -> &mut AssetStreamingScheduler {
        &mut self.streaming_scheduler
    }

    /// Resets transient PIE runtime state (pending hot-reload queue and streaming scheduler)
    /// with zero residual state across PIE enter/exit cycles.
    pub fn reset_for_pie(&mut self) {
        self.reload_queue.clear();
        self.streaming_scheduler.reset_for_pie();
    }

    /// 加载并展开指定 `.scene.ron` 及其全部嵌套 `.prefab.ron`（应用稀疏覆写）。
    pub fn load_and_resolve_scene(
        &mut self,
        scene_ref: &AssetRef,
    ) -> Result<ResolvedScene, AssetError> {
        let handle = self.load::<SceneAsset>(scene_ref)?;
        let scene = self
            .get(handle)
            .cloned()
            .ok_or_else(|| AssetError::NotFound {
                reference: scene_ref.describe(),
            })?;
        let mode = self.validation_mode;
        resolve_scene(&scene, self, mode)
    }

    fn decode_with_loader<T: Asset>(
        &self,
        bytes: &[u8],
        meta: &AssetMeta,
    ) -> Result<T, AssetError> {
        let loader_any = self
            .loaders
            .get(&TypeId::of::<T>())
            .ok_or(AssetError::MissingLoader {
                type_name: T::TYPE_NAME,
            })?;
        let typed = loader_any.downcast_ref::<Box<dyn AssetLoader<T>>>().ok_or(
            AssetError::MissingLoader {
                type_name: T::TYPE_NAME,
            },
        )?;
        typed.load(bytes, meta)
    }

    fn storage_ref<T: Asset>(&self) -> Option<&AssetStorage<T>> {
        self.storages
            .get(&TypeId::of::<T>())
            .and_then(|s| s.as_any().downcast_ref::<AssetStorage<T>>())
    }

    fn storage_mut_existing<T: Asset>(&mut self) -> Option<&mut AssetStorage<T>> {
        self.storages
            .get_mut(&TypeId::of::<T>())
            .and_then(|s| s.as_any_mut().downcast_mut::<AssetStorage<T>>())
    }

    fn storage_mut<T: Asset>(&mut self) -> &mut AssetStorage<T> {
        let entry = self
            .storages
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Box::new(AssetStorage::<T>::default()));
        entry
            .as_any_mut()
            .downcast_mut::<AssetStorage<T>>()
            .unwrap_or_else(|| unreachable!("storage type mismatch for exact TypeId key"))
    }
}

impl PrefabResolver for AssetServer {
    fn resolve_prefab(
        &mut self,
        reference: &AssetRef,
    ) -> Result<(AssetUid, String, PrefabAsset), AssetError> {
        let record = self.source.index().resolve(reference)?.clone();
        let handle = self.load::<PrefabAsset>(&AssetRef::by_uid(record.uid))?;
        let prefab = self
            .get(handle)
            .cloned()
            .ok_or_else(|| AssetError::NotFound {
                reference: reference.describe(),
            })?;
        Ok((record.uid, record.path, prefab))
    }
}

/// 面向 [`EngineApp`] 的资产子系统集成插件。
///
/// 负责向主循环事件注册表注册 [`AssetReloaded`] 与 [`AssetReloadFailed`] 双缓冲通道。
#[derive(Debug, Default, Clone, Copy)]
pub struct AssetsPlugin;

impl Plugin for AssetsPlugin {
    fn name(&self) -> &'static str {
        "unbound-engine-assets"
    }

    fn build(&self, app: &mut EngineApp) {
        app.register_event::<AssetReloaded>();
        app.register_event::<AssetReloadFailed>();
    }
}

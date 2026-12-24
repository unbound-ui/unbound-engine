//! 强类型代际资产句柄 [`Handle<T>`] 与加载状态机。

use std::any::TypeId;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;

use crate::error::AssetError;
use crate::uid::{AssetKind, AssetUid};

/// 所有由 [`crate::server::AssetServer`] 托管的资产类型必须实现的标记 Trait。
pub trait Asset: Send + Sync + 'static {
    /// 稳定的人类可读类型名称，用于错误报告与调试诊断。
    const TYPE_NAME: &'static str;

    /// 对应的逻辑资产分类。
    const KIND: AssetKind;
}

/// 支持在开发态加载失败时提供内置只读占位资产的扩展 Trait（零 panic 降级）。
pub trait FallbackAsset: Asset {
    /// 构造确定性纯 CPU 只读占位资产实例。
    #[must_use]
    fn fallback() -> Self;
}

/// 轻量强类型代际资产句柄。
///
/// 句柄仅携带 [`AssetUid`] 与卸载代际 `generation`，不直接持有资产内存所有权，
/// 支持安全拷贝与跨帧引用，热重载成功时保持句柄有效且仅递增资产版本号。
pub struct Handle<T: Asset> {
    uid: AssetUid,
    generation: u32,
    _marker: PhantomData<fn() -> T>,
}

impl<T: Asset> Handle<T> {
    /// 构造指定 `uid` 与 `generation` 的强类型句柄。
    #[must_use]
    pub const fn new(uid: AssetUid, generation: u32) -> Self {
        Self {
            uid,
            generation,
            _marker: PhantomData,
        }
    }

    /// 返回关联的稳定 [`AssetUid`]。
    #[must_use]
    pub const fn uid(self) -> AssetUid {
        self.uid
    }

    /// 返回句柄代际号（用于检测已卸载的悬挂句柄）。
    #[must_use]
    pub const fn generation(self) -> u32 {
        self.generation
    }

    /// 擦除静态类型参数，转换为 [`UntypedHandle`]。
    #[must_use]
    pub fn untyped(self) -> UntypedHandle {
        UntypedHandle {
            uid: self.uid,
            generation: self.generation,
            type_id: TypeId::of::<T>(),
            type_name: T::TYPE_NAME,
        }
    }
}

impl<T: Asset> Clone for Handle<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: Asset> Copy for Handle<T> {}

impl<T: Asset> PartialEq for Handle<T> {
    fn eq(&self, other: &Self) -> bool {
        self.uid == other.uid && self.generation == other.generation
    }
}

impl<T: Asset> Eq for Handle<T> {}

impl<T: Asset> PartialOrd for Handle<T> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T: Asset> Ord for Handle<T> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.uid
            .cmp(&other.uid)
            .then_with(|| self.generation.cmp(&other.generation))
    }
}

impl<T: Asset> Hash for Handle<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.uid.hash(state);
        self.generation.hash(state);
    }
}

impl<T: Asset> fmt::Debug for Handle<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handle")
            .field("type", &T::TYPE_NAME)
            .field("uid", &self.uid)
            .field("generation", &self.generation)
            .finish()
    }
}

/// 类型擦除后的代际资产句柄。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UntypedHandle {
    /// 关联的稳定 [`AssetUid`]。
    pub uid: AssetUid,
    /// 句柄代际号。
    pub generation: u32,
    /// 目标资产 Rust `TypeId`。
    pub type_id: TypeId,
    /// 目标资产类型名。
    pub type_name: &'static str,
}

/// 资产加载状态机。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadState {
    /// 尚未加载或已被卸载。
    Unloaded,
    /// 正在加载或等待异步管线完成。
    Loading,
    /// 已加载可用，附带严格单调递增版本号 `version`。
    Loaded {
        /// 当前生效版本号（从 `1` 开始递增）。
        version: u64,
    },
    /// 最近一次加载或重载失败（若 `kept_version > 0` 表示仍保留上一份有效数据）。
    Failed {
        /// 仍保留的上一次有效版本号（首次加载失败时为 `0`）。
        kept_version: u64,
        /// 结构化失败原因。
        error: AssetError,
    },
}

/// 内部单槽位资产存储。
#[derive(Debug)]
pub(crate) struct AssetSlot<T: Asset> {
    pub generation: u32,
    pub version: u64,
    pub content_hash: [u8; 32],
    pub path: String,
    pub state: LoadState,
    pub value: Option<T>,
}

/// 按类型隔离的确定性资产存储池（内部采用 `BTreeMap`）。
#[derive(Debug)]
pub(crate) struct AssetStorage<T: Asset> {
    slots: BTreeMap<AssetUid, AssetSlot<T>>,
}

impl<T: Asset> Default for AssetStorage<T> {
    fn default() -> Self {
        Self {
            slots: BTreeMap::new(),
        }
    }
}

impl<T: Asset> AssetStorage<T> {
    pub(crate) fn insert_loaded(
        &mut self,
        uid: AssetUid,
        path: String,
        content_hash: [u8; 32],
        value: T,
    ) -> (Handle<T>, u64) {
        if let Some(slot) = self.slots.get_mut(&uid) {
            slot.version = slot.version.saturating_add(1).max(1);
            slot.content_hash = content_hash;
            slot.path = path;
            slot.value = Some(value);
            slot.state = LoadState::Loaded {
                version: slot.version,
            };
            return (Handle::new(uid, slot.generation), slot.version);
        }

        let slot = AssetSlot {
            generation: 1,
            version: 1,
            content_hash,
            path,
            state: LoadState::Loaded { version: 1 },
            value: Some(value),
        };
        self.slots.insert(uid, slot);
        (Handle::new(uid, 1), 1)
    }

    pub(crate) fn record_failure(&mut self, uid: AssetUid, path: String, error: AssetError) -> u64 {
        if let Some(slot) = self.slots.get_mut(&uid) {
            // 坏资产保旧原则：保留已有有效 value 且不递增 version。
            let kept = slot.version;
            slot.state = LoadState::Failed {
                kept_version: kept,
                error,
            };
            return kept;
        }

        let slot = AssetSlot {
            generation: 1,
            version: 0,
            content_hash: [0_u8; 32],
            path,
            state: LoadState::Failed {
                kept_version: 0,
                error,
            },
            value: None,
        };
        self.slots.insert(uid, slot);
        0
    }

    pub(crate) fn record_failure_with_fallback(
        &mut self,
        uid: AssetUid,
        path: String,
        error: AssetError,
        fallback: T,
    ) -> Handle<T> {
        if let Some(slot) = self.slots.get_mut(&uid) {
            let kept = slot.version;
            if slot.value.is_none() {
                slot.value = Some(fallback);
            }
            slot.state = LoadState::Failed {
                kept_version: kept,
                error,
            };
            return Handle::new(uid, slot.generation);
        }

        let slot = AssetSlot {
            generation: 1,
            version: 0,
            content_hash: [0_u8; 32],
            path,
            state: LoadState::Failed {
                kept_version: 0,
                error,
            },
            value: Some(fallback),
        };
        self.slots.insert(uid, slot);
        Handle::new(uid, 1)
    }

    pub(crate) fn get(&self, handle: Handle<T>) -> Option<&T> {
        let slot = self.slots.get(&handle.uid)?;
        if slot.generation != handle.generation {
            return None;
        }
        slot.value.as_ref()
    }

    pub(crate) fn state(&self, handle: Handle<T>) -> LoadState {
        match self.slots.get(&handle.uid) {
            Some(slot) if slot.generation == handle.generation => slot.state.clone(),
            _ => LoadState::Unloaded,
        }
    }

    pub(crate) fn version(&self, handle: Handle<T>) -> Option<u64> {
        let slot = self.slots.get(&handle.uid)?;
        if slot.generation != handle.generation || slot.version == 0 {
            return None;
        }
        Some(slot.version)
    }

    pub(crate) fn slot_by_uid(&self, uid: AssetUid) -> Option<&AssetSlot<T>> {
        self.slots.get(&uid)
    }

    pub(crate) fn unload(&mut self, handle: Handle<T>) -> bool {
        let Some(slot) = self.slots.get_mut(&handle.uid) else {
            return false;
        };
        if slot.generation != handle.generation {
            return false;
        }
        slot.generation = slot.generation.saturating_add(1);
        slot.value = None;
        slot.state = LoadState::Unloaded;
        true
    }
}

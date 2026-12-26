use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crate::ecs::{Entity, World};
use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

const SCENE_STACK_HASH_DOMAIN: &str = "unbound.core.scene_stack.v1";

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SceneHandle {
    pub instance_id: u64,
    pub generation: u32,
}

impl Default for SceneHandle {
    fn default() -> Self {
        Self::INVALID
    }
}

impl SceneHandle {
    pub const INVALID: Self = Self {
        instance_id: 0,
        generation: 0,
    };

    #[must_use]
    pub const fn new(instance_id: u64, generation: u32) -> Self {
        Self {
            instance_id,
            generation,
        }
    }

    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.instance_id != 0
    }

    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 12] {
        let id = self.instance_id.to_le_bytes();
        let gen_bytes = self.generation.to_le_bytes();
        [
            id[0],
            id[1],
            id[2],
            id[3],
            id[4],
            id[5],
            id[6],
            id[7],
            gen_bytes[0],
            gen_bytes[1],
            gen_bytes[2],
            gen_bytes[3],
        ]
    }
}

impl fmt::Display for SceneHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "scene:{}#{}", self.instance_id, self.generation)
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SceneLoadMode {
    Replace = 0,
    Additive = 1,
}

impl SceneLoadMode {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SceneLifecyclePhase {
    Loading = 0,
    Active = 1,
    Unloading = 2,
}

impl SceneLifecyclePhase {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SceneLifecycleEvent {
    pub seq: u64,
    pub tick: u64,
    pub handle: SceneHandle,
    pub scene_id: String,
    pub mode: SceneLoadMode,
    pub from_phase: Option<SceneLifecyclePhase>,
    pub to_phase: Option<SceneLifecyclePhase>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SceneEntry {
    pub handle: SceneHandle,
    pub scene_id: String,
    pub mode: SceneLoadMode,
    pub phase: SceneLifecyclePhase,
    pub persistent: bool,
    pub loaded_at_tick: u64,
    pub phase_changed_tick: u64,
    pub load_order: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SceneStackError {
    InvalidHandle {
        handle: SceneHandle,
    },
    AlreadyUnloading {
        handle: SceneHandle,
    },
    InvalidTransition {
        handle: SceneHandle,
        from: SceneLifecyclePhase,
        attempted: SceneLifecyclePhase,
    },
    DuplicateAdditiveScene {
        scene_id: String,
        existing: SceneHandle,
    },
    EmptySceneId,
}

impl fmt::Display for SceneStackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHandle { handle } => write!(f, "invalid or stale scene handle {handle}"),
            Self::AlreadyUnloading { handle } => {
                write!(f, "scene {handle} is already in unloading phase")
            }
            Self::InvalidTransition {
                handle,
                from,
                attempted,
            } => write!(
                f,
                "invalid lifecycle transition for scene {handle}: {from:?} -> {attempted:?}"
            ),
            Self::DuplicateAdditiveScene { scene_id, existing } => write!(
                f,
                "additive scene `{scene_id}` already exists on stack as {existing}"
            ),
            Self::EmptySceneId => write!(f, "scene_id must not be empty"),
        }
    }
}

impl Error for SceneStackError {}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SceneMembership {
    pub owner: SceneHandle,
    pub persistent: bool,
}

impl SceneMembership {
    #[must_use]
    pub const fn new(owner: SceneHandle, persistent: bool) -> Self {
        Self { owner, persistent }
    }

    #[must_use]
    pub const fn owned(owner: SceneHandle) -> Self {
        Self {
            owner,
            persistent: false,
        }
    }

    #[must_use]
    pub const fn persistent(owner: SceneHandle) -> Self {
        Self {
            owner,
            persistent: true,
        }
    }
}

#[must_use]
pub fn collect_entities_for_scene(world: &World, handle: SceneHandle) -> Vec<Entity> {
    let mut matched = Vec::new();
    for entity in world.entities_sorted() {
        if let Ok(membership) = world.get::<SceneMembership>(entity)
            && membership.owner == handle
            && !membership.persistent
        {
            matched.push(entity);
        }
    }
    matched
}

#[derive(Clone, Debug)]
struct SceneStackPieSnapshot {
    entries: BTreeMap<SceneHandle, SceneEntry>,
    order: Vec<SceneHandle>,
    next_instance_id: u64,
    current_generation: u32,
    next_event_seq: u64,
    next_load_order: u64,
    allow_duplicate_additive: bool,
}

#[derive(Clone, Debug)]
pub struct SceneStack {
    entries: BTreeMap<SceneHandle, SceneEntry>,
    order: Vec<SceneHandle>,
    next_instance_id: u64,
    current_generation: u32,
    next_event_seq: u64,
    next_load_order: u64,
    allow_duplicate_additive: bool,
    pie_snapshot: Option<SceneStackPieSnapshot>,
}

impl Default for SceneStack {
    fn default() -> Self {
        Self::new()
    }
}

impl SceneStack {
    #[must_use]
    pub fn new() -> Self {
        Self::with_policy(false)
    }

    #[must_use]
    pub fn with_policy(allow_duplicate_additive: bool) -> Self {
        Self {
            entries: BTreeMap::new(),
            order: Vec::new(),
            next_instance_id: 1,
            current_generation: 1,
            next_event_seq: 1,
            next_load_order: 1,
            allow_duplicate_additive,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn allow_duplicate_additive(&self) -> bool {
        self.allow_duplicate_additive
    }

    #[must_use]
    pub const fn current_generation(&self) -> u32 {
        self.current_generation
    }

    #[must_use]
    pub const fn next_event_seq(&self) -> u64 {
        self.next_event_seq
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn get(&self, handle: SceneHandle) -> Option<&SceneEntry> {
        if !handle.is_valid() || handle.generation != self.current_generation {
            return None;
        }
        self.entries.get(&handle)
    }

    #[must_use]
    pub fn contains(&self, handle: SceneHandle) -> bool {
        self.get(handle).is_some()
    }

    #[must_use]
    pub fn handles_in_order(&self) -> &[SceneHandle] {
        &self.order
    }

    #[must_use]
    pub fn entries_in_order(&self) -> Vec<&SceneEntry> {
        self.order
            .iter()
            .filter_map(|handle| self.entries.get(handle))
            .collect()
    }

    #[must_use]
    pub fn find_by_scene_id(&self, scene_id: &str) -> Vec<&SceneEntry> {
        let mut matched: Vec<&SceneEntry> = self
            .entries
            .values()
            .filter(|entry| entry.scene_id == scene_id)
            .collect();
        matched.sort_unstable_by_key(|entry| entry.load_order);
        matched
    }

    #[must_use]
    pub fn active_scenes(&self) -> Vec<&SceneEntry> {
        self.order
            .iter()
            .filter_map(|handle| self.entries.get(handle))
            .filter(|entry| entry.phase == SceneLifecyclePhase::Active)
            .collect()
    }

    #[must_use]
    pub fn unloading_scenes(&self) -> Vec<&SceneEntry> {
        self.order
            .iter()
            .filter_map(|handle| self.entries.get(handle))
            .filter(|entry| entry.phase == SceneLifecyclePhase::Unloading)
            .collect()
    }

    #[must_use]
    pub fn persistent_scenes(&self) -> Vec<&SceneEntry> {
        self.order
            .iter()
            .filter_map(|handle| self.entries.get(handle))
            .filter(|entry| entry.persistent)
            .collect()
    }

    pub fn begin_load(
        &mut self,
        scene_id: impl Into<String>,
        mode: SceneLoadMode,
        persistent: bool,
        tick: u64,
    ) -> Result<(SceneHandle, Vec<SceneLifecycleEvent>), SceneStackError> {
        let scene_id = scene_id.into();
        if scene_id.trim().is_empty() {
            return Err(SceneStackError::EmptySceneId);
        }

        if mode == SceneLoadMode::Additive && !self.allow_duplicate_additive {
            for &existing_handle in &self.order {
                if let Some(entry) = self.entries.get(&existing_handle)
                    && entry.scene_id == scene_id
                    && matches!(
                        entry.phase,
                        SceneLifecyclePhase::Loading | SceneLifecyclePhase::Active
                    )
                {
                    return Err(SceneStackError::DuplicateAdditiveScene {
                        scene_id,
                        existing: existing_handle,
                    });
                }
            }
        }

        let mut events = Vec::new();
        if mode == SceneLoadMode::Replace {
            let reverse_handles: Vec<SceneHandle> = self.order.iter().rev().copied().collect();
            for existing_handle in reverse_handles {
                let unload_info = self.entries.get_mut(&existing_handle).and_then(|entry| {
                    if !entry.persistent && entry.phase != SceneLifecyclePhase::Unloading {
                        let from_phase = entry.phase;
                        entry.phase = SceneLifecyclePhase::Unloading;
                        entry.phase_changed_tick = tick;
                        Some((entry.scene_id.clone(), entry.mode, from_phase))
                    } else {
                        None
                    }
                });
                if let Some((existing_scene_id, existing_mode, from_phase)) = unload_info {
                    let seq = self.alloc_event_seq();
                    events.push(SceneLifecycleEvent {
                        seq,
                        tick,
                        handle: existing_handle,
                        scene_id: existing_scene_id,
                        mode: existing_mode,
                        from_phase: Some(from_phase),
                        to_phase: Some(SceneLifecyclePhase::Unloading),
                    });
                }
            }
        }

        let handle = SceneHandle {
            instance_id: self.next_instance_id,
            generation: self.current_generation,
        };
        self.next_instance_id = self.next_instance_id.saturating_add(1);
        let load_order = self.next_load_order;
        self.next_load_order = self.next_load_order.saturating_add(1);

        let entry = SceneEntry {
            handle,
            scene_id: scene_id.clone(),
            mode,
            phase: SceneLifecyclePhase::Loading,
            persistent,
            loaded_at_tick: tick,
            phase_changed_tick: tick,
            load_order,
        };
        self.entries.insert(handle, entry);
        self.order.push(handle);

        let seq = self.alloc_event_seq();
        events.push(SceneLifecycleEvent {
            seq,
            tick,
            handle,
            scene_id,
            mode,
            from_phase: None,
            to_phase: Some(SceneLifecyclePhase::Loading),
        });

        Ok((handle, events))
    }

    pub fn mark_active(
        &mut self,
        handle: SceneHandle,
        tick: u64,
    ) -> Result<SceneLifecycleEvent, SceneStackError> {
        if !handle.is_valid() || handle.generation != self.current_generation {
            return Err(SceneStackError::InvalidHandle { handle });
        }
        let Some(entry) = self.entries.get_mut(&handle) else {
            return Err(SceneStackError::InvalidHandle { handle });
        };
        if entry.phase != SceneLifecyclePhase::Loading {
            return Err(SceneStackError::InvalidTransition {
                handle,
                from: entry.phase,
                attempted: SceneLifecyclePhase::Active,
            });
        }
        entry.phase = SceneLifecyclePhase::Active;
        entry.phase_changed_tick = tick;
        let scene_id = entry.scene_id.clone();
        let mode = entry.mode;
        let seq = self.alloc_event_seq();
        Ok(SceneLifecycleEvent {
            seq,
            tick,
            handle,
            scene_id,
            mode,
            from_phase: Some(SceneLifecyclePhase::Loading),
            to_phase: Some(SceneLifecyclePhase::Active),
        })
    }

    pub fn begin_unload(
        &mut self,
        handle: SceneHandle,
        tick: u64,
    ) -> Result<SceneLifecycleEvent, SceneStackError> {
        if !handle.is_valid() || handle.generation != self.current_generation {
            return Err(SceneStackError::InvalidHandle { handle });
        }
        let Some(entry) = self.entries.get_mut(&handle) else {
            return Err(SceneStackError::InvalidHandle { handle });
        };
        if entry.phase == SceneLifecyclePhase::Unloading {
            return Err(SceneStackError::AlreadyUnloading { handle });
        }
        let from_phase = entry.phase;
        entry.phase = SceneLifecyclePhase::Unloading;
        entry.phase_changed_tick = tick;
        let scene_id = entry.scene_id.clone();
        let mode = entry.mode;
        let seq = self.alloc_event_seq();
        Ok(SceneLifecycleEvent {
            seq,
            tick,
            handle,
            scene_id,
            mode,
            from_phase: Some(from_phase),
            to_phase: Some(SceneLifecyclePhase::Unloading),
        })
    }

    pub fn finalize_unload(
        &mut self,
        handle: SceneHandle,
        tick: u64,
    ) -> Result<SceneLifecycleEvent, SceneStackError> {
        if !handle.is_valid() || handle.generation != self.current_generation {
            return Err(SceneStackError::InvalidHandle { handle });
        }
        let Some(existing_phase) = self.entries.get(&handle).map(|entry| entry.phase) else {
            return Err(SceneStackError::InvalidHandle { handle });
        };
        if existing_phase != SceneLifecyclePhase::Unloading {
            return Err(SceneStackError::InvalidTransition {
                handle,
                from: existing_phase,
                attempted: SceneLifecyclePhase::Unloading,
            });
        }
        let Some(removed) = self.entries.remove(&handle) else {
            return Err(SceneStackError::InvalidHandle { handle });
        };
        self.order.retain(|&candidate| candidate != handle);
        let seq = self.alloc_event_seq();
        Ok(SceneLifecycleEvent {
            seq,
            tick,
            handle,
            scene_id: removed.scene_id,
            mode: removed.mode,
            from_phase: Some(SceneLifecyclePhase::Unloading),
            to_phase: None,
        })
    }

    fn alloc_event_seq(&mut self) -> u64 {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        seq
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(SCENE_STACK_HASH_DOMAIN);
        hasher.write_u64(self.next_instance_id);
        hasher.write_u32(self.current_generation);
        hasher.write_u64(self.next_event_seq);
        hasher.write_u64(self.next_load_order);
        hasher.write_bool(self.allow_duplicate_additive);
        hasher.write_u64(self.order.len() as u64);
        for &handle in &self.order {
            if let Some(entry) = self.entries.get(&handle) {
                hasher.write_bytes(&entry.handle.to_le_bytes());
                hasher.write_str(&entry.scene_id);
                hasher.write_bytes(&[entry.mode.as_u8(), entry.phase.as_u8()]);
                hasher.write_bool(entry.persistent);
                hasher.write_u64(entry.loaded_at_tick);
                hasher.write_u64(entry.phase_changed_tick);
                hasher.write_u64(entry.load_order);
            }
        }
        hasher.finalize()
    }
}

impl PieParticipant for SceneStack {
    fn participant_name(&self) -> &'static str {
        "scene_stack"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(SceneStackPieSnapshot {
            entries: self.entries.clone(),
            order: self.order.clone(),
            next_instance_id: self.next_instance_id,
            current_generation: self.current_generation,
            next_event_seq: self.next_event_seq,
            next_load_order: self.next_load_order,
            allow_duplicate_additive: self.allow_duplicate_additive,
        });
    }

    fn reset_pie_state(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.current_generation = self.current_generation.wrapping_add(1);
        if self.current_generation == 0 {
            self.current_generation = 1;
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.entries = saved.entries;
            self.order = saved.order;
            self.next_instance_id = saved.next_instance_id;
            self.current_generation = saved.current_generation;
            self.next_event_seq = saved.next_event_seq;
            self.next_load_order = saved.next_load_order;
            self.allow_duplicate_additive = saved.allow_duplicate_additive;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

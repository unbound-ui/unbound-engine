use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, Entity, PieParticipant, SceneHandle};

use crate::id::{PersistentId, PersistentIdMap};

const SCENE_SCOPE_HASH_DOMAIN: &str = "unbound.persist.scene_scope.v1";

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PersistenceScope {
    Global,
    Scene(SceneHandle),
}

impl PersistenceScope {
    #[must_use]
    pub const fn is_global(self) -> bool {
        matches!(self, Self::Global)
    }

    #[must_use]
    pub const fn scene_handle(self) -> Option<SceneHandle> {
        match self {
            Self::Global => None,
            Self::Scene(handle) => Some(handle),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProtectedDetachEntry {
    pub child_id: PersistentId,
    pub child_entity: Entity,
    pub child_scope: PersistenceScope,
    pub former_parent_entity: Entity,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SceneUnloadPlan {
    pub scene: SceneHandle,
    pub entities_to_despawn: Vec<(PersistentId, Entity)>,
    pub protected_children_to_detach: Vec<ProtectedDetachEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SceneScopeError {
    DuplicatePersistentId {
        id: PersistentId,
        existing_entity: Entity,
        existing_scope: PersistenceScope,
    },
    EntityAlreadyRegistered {
        entity: Entity,
        existing_id: PersistentId,
        existing_scope: PersistenceScope,
    },
    EntityNotRegistered {
        entity: Entity,
    },
    GlobalEntityUnloadForbidden {
        id: PersistentId,
        entity: Entity,
    },
}

impl fmt::Display for SceneScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicatePersistentId {
                id,
                existing_entity,
                existing_scope,
            } => write!(
                f,
                "persistent id {id} is already registered to entity {existing_entity:?} in scope {existing_scope:?}"
            ),
            Self::EntityAlreadyRegistered {
                entity,
                existing_id,
                existing_scope,
            } => write!(
                f,
                "entity {entity:?} is already registered with persistent id {existing_id} in scope {existing_scope:?}"
            ),
            Self::EntityNotRegistered { entity } => {
                write!(f, "entity {entity:?} is not registered in scene scope")
            }
            Self::GlobalEntityUnloadForbidden { id, entity } => write!(
                f,
                "cannot unload global entity {entity:?} ({id}) via scene unload"
            ),
        }
    }
}

impl Error for SceneScopeError {}

#[derive(Clone, Debug)]
struct SceneScopePieSnapshot {
    id_map: PersistentIdMap,
    scope_by_id: BTreeMap<PersistentId, PersistenceScope>,
    ids_by_scene: BTreeMap<SceneHandle, BTreeSet<PersistentId>>,
    global_ids: BTreeSet<PersistentId>,
}

#[derive(Clone, Debug, Default)]
pub struct SceneScopedPersistentRegistry {
    id_map: PersistentIdMap,
    scope_by_id: BTreeMap<PersistentId, PersistenceScope>,
    ids_by_scene: BTreeMap<SceneHandle, BTreeSet<PersistentId>>,
    global_ids: BTreeSet<PersistentId>,
    pie_snapshot: Option<SceneScopePieSnapshot>,
}

impl SceneScopedPersistentRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.id_map.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.id_map.is_empty()
    }

    #[must_use]
    pub const fn id_map(&self) -> &PersistentIdMap {
        &self.id_map
    }

    #[must_use]
    pub fn entity_of(&self, id: PersistentId) -> Option<Entity> {
        self.id_map.entity_of(id)
    }

    #[must_use]
    pub fn persistent_of(&self, entity: Entity) -> Option<PersistentId> {
        self.id_map.persistent_of(entity)
    }

    #[must_use]
    pub fn scope_of_id(&self, id: PersistentId) -> Option<PersistenceScope> {
        self.scope_by_id.get(&id).copied()
    }

    #[must_use]
    pub fn scope_of_entity(&self, entity: Entity) -> Option<PersistenceScope> {
        let id = self.id_map.persistent_of(entity)?;
        self.scope_of_id(id)
    }

    #[must_use]
    pub const fn global_ids(&self) -> &BTreeSet<PersistentId> {
        &self.global_ids
    }

    #[must_use]
    pub fn scene_ids(&self, scene: SceneHandle) -> Option<&BTreeSet<PersistentId>> {
        self.ids_by_scene.get(&scene)
    }

    #[must_use]
    pub fn scene_bucket_count(&self) -> usize {
        self.ids_by_scene.len()
    }

    pub fn register(
        &mut self,
        id: PersistentId,
        entity: Entity,
        scope: PersistenceScope,
    ) -> Result<(), SceneScopeError> {
        if let Some(existing_entity) = self.id_map.entity_of(id) {
            let existing_scope = self
                .scope_by_id
                .get(&id)
                .copied()
                .unwrap_or(PersistenceScope::Global);
            return Err(SceneScopeError::DuplicatePersistentId {
                id,
                existing_entity,
                existing_scope,
            });
        }
        if let Some(existing_id) = self.id_map.persistent_of(entity) {
            let existing_scope = self
                .scope_by_id
                .get(&existing_id)
                .copied()
                .unwrap_or(PersistenceScope::Global);
            return Err(SceneScopeError::EntityAlreadyRegistered {
                entity,
                existing_id,
                existing_scope,
            });
        }

        self.insert_unchecked(id, entity, scope);
        Ok(())
    }

    pub fn register_batch(
        &mut self,
        entries: &[(PersistentId, Entity, PersistenceScope)],
    ) -> Result<(), SceneScopeError> {
        let mut seen_ids: BTreeMap<PersistentId, (Entity, PersistenceScope)> = BTreeMap::new();
        let mut seen_entities: BTreeMap<Entity, (PersistentId, PersistenceScope)> = BTreeMap::new();

        for &(id, entity, scope) in entries {
            if let Some(existing_entity) = self.id_map.entity_of(id) {
                let existing_scope = self
                    .scope_by_id
                    .get(&id)
                    .copied()
                    .unwrap_or(PersistenceScope::Global);
                return Err(SceneScopeError::DuplicatePersistentId {
                    id,
                    existing_entity,
                    existing_scope,
                });
            }
            if let Some(&(existing_entity, existing_scope)) = seen_ids.get(&id) {
                return Err(SceneScopeError::DuplicatePersistentId {
                    id,
                    existing_entity,
                    existing_scope,
                });
            }
            if let Some(existing_id) = self.id_map.persistent_of(entity) {
                let existing_scope = self
                    .scope_by_id
                    .get(&existing_id)
                    .copied()
                    .unwrap_or(PersistenceScope::Global);
                return Err(SceneScopeError::EntityAlreadyRegistered {
                    entity,
                    existing_id,
                    existing_scope,
                });
            }
            if let Some(&(existing_id, existing_scope)) = seen_entities.get(&entity) {
                return Err(SceneScopeError::EntityAlreadyRegistered {
                    entity,
                    existing_id,
                    existing_scope,
                });
            }
            seen_ids.insert(id, (entity, scope));
            seen_entities.insert(entity, (id, scope));
        }

        for &(id, entity, scope) in entries {
            self.insert_unchecked(id, entity, scope);
        }
        Ok(())
    }

    pub fn validate_batch_available(
        &self,
        candidates: &[PersistentId],
        unloading_scenes: &[SceneHandle],
    ) -> Result<(), SceneScopeError> {
        let unloading_set: BTreeSet<SceneHandle> = unloading_scenes.iter().copied().collect();
        for &candidate in candidates {
            if let Some(&existing_scope) = self.scope_by_id.get(&candidate) {
                let allowed_reuse = match existing_scope {
                    PersistenceScope::Scene(handle) => unloading_set.contains(&handle),
                    PersistenceScope::Global => false,
                };
                if !allowed_reuse {
                    let existing_entity =
                        self.id_map.entity_of(candidate).unwrap_or(Entity::DANGLING);
                    return Err(SceneScopeError::DuplicatePersistentId {
                        id: candidate,
                        existing_entity,
                        existing_scope,
                    });
                }
            }
        }
        Ok(())
    }

    pub fn unregister_entity(
        &mut self,
        entity: Entity,
    ) -> Result<(PersistentId, PersistenceScope), SceneScopeError> {
        let Some(id) = self.id_map.persistent_of(entity) else {
            return Err(SceneScopeError::EntityNotRegistered { entity });
        };
        let scope = self
            .scope_by_id
            .remove(&id)
            .unwrap_or(PersistenceScope::Global);
        self.id_map.unbind_entity(entity);
        self.remove_from_scope_bucket(id, scope);
        Ok((id, scope))
    }

    pub fn unregister_scene_entity(
        &mut self,
        scene: SceneHandle,
        entity: Entity,
    ) -> Result<PersistentId, SceneScopeError> {
        let Some(id) = self.id_map.persistent_of(entity) else {
            return Err(SceneScopeError::EntityNotRegistered { entity });
        };
        let Some(&scope) = self.scope_by_id.get(&id) else {
            return Err(SceneScopeError::EntityNotRegistered { entity });
        };
        match scope {
            PersistenceScope::Global => {
                Err(SceneScopeError::GlobalEntityUnloadForbidden { id, entity })
            }
            PersistenceScope::Scene(owner) if owner == scene => {
                self.scope_by_id.remove(&id);
                self.id_map.unbind_entity(entity);
                self.remove_from_scope_bucket(id, scope);
                Ok(id)
            }
            PersistenceScope::Scene(_) => Err(SceneScopeError::EntityNotRegistered { entity }),
        }
    }

    pub fn promote_to_global(&mut self, entity: Entity) -> Result<PersistentId, SceneScopeError> {
        let Some(id) = self.id_map.persistent_of(entity) else {
            return Err(SceneScopeError::EntityNotRegistered { entity });
        };
        let Some(&current_scope) = self.scope_by_id.get(&id) else {
            return Err(SceneScopeError::EntityNotRegistered { entity });
        };
        if current_scope == PersistenceScope::Global {
            return Ok(id);
        }
        self.remove_from_scope_bucket(id, current_scope);
        self.global_ids.insert(id);
        self.scope_by_id.insert(id, PersistenceScope::Global);
        Ok(id)
    }

    pub fn transfer_scene(
        &mut self,
        entity: Entity,
        target_scene: SceneHandle,
    ) -> Result<PersistentId, SceneScopeError> {
        let Some(id) = self.id_map.persistent_of(entity) else {
            return Err(SceneScopeError::EntityNotRegistered { entity });
        };
        let Some(&current_scope) = self.scope_by_id.get(&id) else {
            return Err(SceneScopeError::EntityNotRegistered { entity });
        };
        let target_scope = PersistenceScope::Scene(target_scene);
        if current_scope == target_scope {
            return Ok(id);
        }
        self.remove_from_scope_bucket(id, current_scope);
        self.ids_by_scene
            .entry(target_scene)
            .or_default()
            .insert(id);
        self.scope_by_id.insert(id, target_scope);
        Ok(id)
    }

    #[must_use]
    pub fn plan_scene_unload<F>(&self, scene: SceneHandle, mut parent_of: F) -> SceneUnloadPlan
    where
        F: FnMut(Entity) -> Option<Entity>,
    {
        let mut entities_to_despawn = Vec::new();
        let mut unloading_entities = BTreeSet::new();

        if let Some(ids) = self.ids_by_scene.get(&scene) {
            entities_to_despawn.reserve(ids.len());
            for &id in ids {
                if let Some(entity) = self.id_map.entity_of(id) {
                    entities_to_despawn.push((id, entity));
                    unloading_entities.insert(entity);
                }
            }
        }

        if unloading_entities.is_empty() {
            return SceneUnloadPlan {
                scene,
                entities_to_despawn,
                protected_children_to_detach: Vec::new(),
            };
        }

        let target_scope = PersistenceScope::Scene(scene);
        let mut protected_children_to_detach = Vec::new();

        for (&child_id, &child_scope) in &self.scope_by_id {
            if child_scope == target_scope {
                continue;
            }
            let Some(child_entity) = self.id_map.entity_of(child_id) else {
                continue;
            };
            let Some(former_parent_entity) = parent_of(child_entity) else {
                continue;
            };

            let mut visited = BTreeSet::new();
            visited.insert(child_entity);
            let mut cursor = former_parent_entity;
            let mut ancestor_hit = false;

            while visited.insert(cursor) {
                if unloading_entities.contains(&cursor) {
                    ancestor_hit = true;
                    break;
                }
                match parent_of(cursor) {
                    Some(next_parent) => cursor = next_parent,
                    None => break,
                }
            }

            if ancestor_hit {
                protected_children_to_detach.push(ProtectedDetachEntry {
                    child_id,
                    child_entity,
                    child_scope,
                    former_parent_entity,
                });
            }
        }

        SceneUnloadPlan {
            scene,
            entities_to_despawn,
            protected_children_to_detach,
        }
    }

    pub fn commit_scene_unload(&mut self, scene: SceneHandle) -> Vec<(PersistentId, Entity)> {
        let Some(ids) = self.ids_by_scene.remove(&scene) else {
            return Vec::new();
        };
        let mut removed = Vec::with_capacity(ids.len());
        for id in ids {
            self.scope_by_id.remove(&id);
            if let Some(entity) = self.id_map.unbind_persistent(id) {
                removed.push((id, entity));
            }
        }
        removed
    }

    fn insert_unchecked(&mut self, id: PersistentId, entity: Entity, scope: PersistenceScope) {
        self.id_map.bind(id, entity);
        self.scope_by_id.insert(id, scope);
        match scope {
            PersistenceScope::Global => {
                self.global_ids.insert(id);
            }
            PersistenceScope::Scene(scene) => {
                self.ids_by_scene.entry(scene).or_default().insert(id);
            }
        }
    }

    fn remove_from_scope_bucket(&mut self, id: PersistentId, scope: PersistenceScope) {
        match scope {
            PersistenceScope::Global => {
                self.global_ids.remove(&id);
            }
            PersistenceScope::Scene(scene) => {
                let remove_bucket = if let Some(bucket) = self.ids_by_scene.get_mut(&scene) {
                    bucket.remove(&id);
                    bucket.is_empty()
                } else {
                    false
                };
                if remove_bucket {
                    self.ids_by_scene.remove(&scene);
                }
            }
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(SCENE_SCOPE_HASH_DOMAIN);
        hasher.write_u64(self.global_ids.len() as u64);
        for &id in &self.global_ids {
            hasher.write_u64(id.raw());
        }
        hasher.write_u64(self.ids_by_scene.len() as u64);
        for (&scene, ids) in &self.ids_by_scene {
            hasher.write_bytes(&scene.to_le_bytes());
            hasher.write_u64(ids.len() as u64);
            for &id in ids {
                hasher.write_u64(id.raw());
            }
        }
        hasher.finalize()
    }
}

impl PieParticipant for SceneScopedPersistentRegistry {
    fn participant_name(&self) -> &'static str {
        "persist_scene_scope"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(SceneScopePieSnapshot {
            id_map: self.id_map.clone(),
            scope_by_id: self.scope_by_id.clone(),
            ids_by_scene: self.ids_by_scene.clone(),
            global_ids: self.global_ids.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.id_map = PersistentIdMap::new();
        self.scope_by_id.clear();
        self.ids_by_scene.clear();
        self.global_ids.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.id_map = saved.id_map;
            self.scope_by_id = saved.scope_by_id;
            self.ids_by_scene = saved.ids_by_scene;
            self.global_ids = saved.global_ids;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

//! Unified `EditorController` orchestrating `EditorShell`, PIE lifecycle,
//! taint protection, multi-viewport read-only observation, and Gizmo drag coalescing.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{ComponentRegistry, SceneAsset, SerializedFieldValue};
use unbound_engine_core::{EngineApp, Entity, FieldValue, GlobalTransform, Transform, Vec3, World};
use unbound_ui::app::{HostCapabilities, HostProfile, ViewBuilder};
use unbound_ui::input::{InputChord, TriggerPhase};
use unbound_ui::math::{Rect, Vec2 as UiVec2};
use unbound_ui::widgets::{
    PropertyGridDesc, ShortcutDispatchOutcome, TreeSelectionModifiers, ViewportPointerAction,
    ViewportPointerOutcome, ViewportWheelOutcome,
};

use crate::editor::{EditorDockLayout, EditorShell};
use crate::error::InspectorError;
use crate::pie::{PieExitReport, PieParticipant, PieState, PieStepOutcome};
use crate::protocol::compute_app_world_hash;
use crate::registry::{EntitySnapshot, InspectorComponentRegistry};
use crate::undo::{FieldEditCommand, MergeKey};

/// Health state of the editor host after PIE rollback verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EditorHealth {
    /// Editing state is clean and verified zero-leak.
    Healthy,
    /// Rollback verification detected residual contamination or mismatch.
    Tainted {
        /// Deterministic diagnostic summary describing the detected leak or mismatch.
        reason: String,
    },
}

impl EditorHealth {
    /// Returns `true` when the editor health state is [`EditorHealth::Healthy`].
    #[must_use]
    pub const fn is_healthy(&self) -> bool {
        matches!(self, Self::Healthy)
    }

    /// Returns `true` when the editor health state is [`EditorHealth::Tainted`].
    #[must_use]
    pub const fn is_tainted(&self) -> bool {
        matches!(self, Self::Tainted { .. })
    }
}

/// Outcome of attempting to step gameplay logic through the editor's play-mode gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlayStepGateOutcome {
    /// Play step executed cleanly while in [`PieState::Playing`].
    Stepped,
    /// Play step panicked, was caught by `catch_unwind`, and transitioned to [`PieState::Aborted`].
    Panicked {
        /// Captured panic message.
        reason: String,
    },
    /// Step was rejected because gameplay simulation is halted outside [`PieState::Playing`].
    Halted {
        /// Active PIE state that caused the gate to reject stepping.
        state: PieState,
    },
}

/// Summary returned when exiting PIE through [`EditorController::exit_pie`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorPieExitSummary {
    /// Detailed rollback and zero-leak verification report from [`crate::PieSession`].
    pub report: PieExitReport,
    /// Resulting editor health state after verifying `report.is_zero_leak()`.
    pub health: EditorHealth,
    /// Whether taint detection forced a `.scene.ron` auto-snapshot reload on the editing world.
    pub forced_taint_reload: bool,
}

/// Deterministic world-space axis-aligned bounding box for read-only viewport observation.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EntityBounds {
    /// Minimum corner `[x, y, z]`.
    pub min: [f32; 3],
    /// Maximum corner `[x, y, z]`.
    pub max: [f32; 3],
}

/// Read-only runtime observation of a single entity captured during PIE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewportEntityObservation {
    /// Entity bit identifier (`Entity::to_bits().get()`).
    pub entity_bits: u64,
    /// Deterministic inspectable component snapshot from the play world.
    pub snapshot: EntitySnapshot,
    /// Deterministic world-space bounding box of the entity.
    pub bounds: EntityBounds,
}

/// Read-only observation snapshot produced by a bound observer viewport during PIE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewportObservationSnapshot {
    /// Unique observer viewport identifier.
    pub viewport_id: u64,
    /// Human-readable viewport label.
    pub label: String,
    /// Current fixed simulation tick of the observed play world.
    pub tick: u64,
    /// Deterministically ordered (`entity_bits` ascending) entity observations.
    pub entities: Vec<ViewportEntityObservation>,
}

/// Unified Layer-3 editor controller orchestrating [`EditorShell`], PIE lifecycle,
/// taint recovery, multi-viewport read-only observation, and Gizmo drag coalescing.
#[derive(Debug)]
pub struct EditorController {
    shell: EditorShell,
    health: EditorHealth,
    last_auto_snapshot_ron: Option<String>,
    observer_viewports: BTreeMap<u64, String>,
    next_gizmo_drag_session_id: u64,
    active_gizmo_drag: Option<MergeKey>,
}

impl Default for EditorController {
    fn default() -> Self {
        Self::new("default_scene")
    }
}

impl EditorController {
    /// Creates a new [`EditorController`] bound to the given active scene identifier.
    #[must_use]
    pub fn new(active_scene_id: impl Into<String>) -> Self {
        Self {
            shell: EditorShell::new(active_scene_id),
            health: EditorHealth::Healthy,
            last_auto_snapshot_ron: None,
            observer_viewports: BTreeMap::new(),
            next_gizmo_drag_session_id: 0,
            active_gizmo_drag: None,
        }
    }

    /// 返回编辑器整窗的宿主形态预设（恒为 [`HostProfile::DesktopApp`]，进出 PIE 永不改写）。
    #[must_use]
    pub const fn host_profile(&self) -> HostProfile {
        self.shell.host_profile()
    }

    /// 返回编辑器整窗的宿主能力集（恒为 `DesktopApp`，进出 PIE 永不改写）。
    #[must_use]
    pub const fn host_capabilities(&self) -> HostCapabilities {
        self.shell.host_capabilities()
    }

    /// 返回当前是否已对 PIE 视口节点启用局部输入直通域标记。
    #[must_use]
    pub const fn is_pie_passthrough_enabled(&self) -> bool {
        self.shell.viewport.is_pie_passthrough_enabled()
    }

    /// 返回当前是否正因 PIE 视口聚焦或指针命中而生效 `BareSurface` 局部输入直通规则。
    #[must_use]
    pub const fn is_pie_viewport_passthrough_active(&self) -> bool {
        self.shell.viewport.is_bare_surface_passthrough_active()
    }

    /// 更新 3D 视口键盘焦点状态，驱动 PIE 局部直通域与外围面板桌面交互的无缝切换。
    pub fn set_viewport_focused(&mut self, focused: bool) {
        self.shell.viewport.set_viewport_focused(focused);
    }

    /// 通过主 3D 视口仲裁器路由滚轮事件，并同步局部输入直通域的指针命中状态。
    pub fn route_viewport_wheel(&mut self, pos: UiVec2) -> ViewportWheelOutcome {
        self.shell.viewport.route_wheel_and_sync(pos)
    }

    /// 在 [`ViewBuilder`] 中挂载编辑器主视口作用域节点：PIE 期间自动启用 `input_passthrough_scope`。
    pub fn mount_viewport_scope(
        &self,
        view: &mut ViewBuilder<'_>,
        build: impl FnOnce(&mut ViewBuilder<'_>),
    ) {
        self.shell.viewport.mount_viewport_scope(view, build);
    }

    /// Returns a read-only reference to the underlying [`EditorShell`].
    #[must_use]
    pub const fn shell(&self) -> &EditorShell {
        &self.shell
    }

    /// Returns a mutable reference to the underlying [`EditorShell`].
    #[must_use]
    pub fn shell_mut(&mut self) -> &mut EditorShell {
        &mut self.shell
    }

    /// Returns the active scene identifier used for scene-isolated Undo/Redo.
    #[must_use]
    pub fn active_scene_id(&self) -> &str {
        &self.shell.active_scene_id
    }

    /// Switches the active scene identifier used for Undo/Redo isolation.
    pub fn set_active_scene_id(&mut self, scene_id: impl Into<String>) {
        self.shell.active_scene_id = scene_id.into();
        self.active_gizmo_drag = None;
    }

    /// Returns the current editor health state.
    #[must_use]
    pub const fn health(&self) -> &EditorHealth {
        &self.health
    }

    /// Clears a [`EditorHealth::Tainted`] status after explicit recovery or acknowledgment.
    pub fn clear_tainted(&mut self) {
        self.health = EditorHealth::Healthy;
    }

    /// Returns the current PIE lifecycle state.
    #[must_use]
    pub const fn pie_state(&self) -> &PieState {
        self.shell.pie.state()
    }

    /// Returns `true` when gameplay is actively running in PIE mode.
    #[must_use]
    pub const fn is_playing(&self) -> bool {
        self.shell.pie.is_playing()
    }

    /// Returns the Undo stack depth for the active scene.
    #[must_use]
    pub fn undo_len(&self) -> usize {
        self.shell
            .undo
            .stack(&self.shell.active_scene_id)
            .map_or(0, |stack| stack.undo_len())
    }

    /// Returns the Redo stack depth for the active scene.
    #[must_use]
    pub fn redo_len(&self) -> usize {
        self.shell
            .undo
            .stack(&self.shell.active_scene_id)
            .map_or(0, |stack| stack.redo_len())
    }

    /// Synchronizes the hierarchy panel from the given [`World`].
    pub fn sync_hierarchy(&mut self, world: &World) {
        self.shell.hierarchy.sync_from_world(world);
    }

    /// Selects an entity in the scene hierarchy panel with optional selection modifiers.
    pub fn select_entity(&mut self, entity_bits: u64, modifiers: TreeSelectionModifiers) -> bool {
        self.shell.hierarchy.select_entity(entity_bits, modifiers)
    }

    /// Builds the multi-axis property grid descriptor for the given entity.
    pub fn build_property_descriptor(
        &mut self,
        rect: Rect,
        world: &World,
        entity: Entity,
        registry: &InspectorComponentRegistry,
    ) -> Result<PropertyGridDesc, InspectorError> {
        self.shell
            .property_panel
            .build_descriptor(rect, world, entity, registry)
    }

    /// Dispatches a keyboard shortcut chord through the scoped shortcut router.
    #[must_use]
    pub fn dispatch_shortcut(
        &self,
        chord: InputChord,
        phase: TriggerPhase,
    ) -> ShortcutDispatchOutcome {
        self.shell.shortcuts.dispatch(chord, phase)
    }

    /// Routes a pointer event through the primary 3D viewport arbiter.
    pub fn route_viewport_pointer(
        &mut self,
        pos: UiVec2,
        action: ViewportPointerAction,
    ) -> ViewportPointerOutcome {
        self.shell.viewport.route_pointer(pos, action)
    }

    /// Returns a read-only reference to the active dock layout.
    #[must_use]
    pub const fn dock_layout(&self) -> &EditorDockLayout {
        &self.shell.dock_layout
    }

    /// Replaces the active dock layout.
    pub fn set_dock_layout(&mut self, layout: EditorDockLayout) {
        self.shell.dock_layout = layout;
    }

    /// Starts a coalesced Gizmo drag transaction on an entity component field.
    ///
    /// Subsequent [`Self::update_gizmo_drag`] calls share the returned [`MergeKey`]
    /// so continuous multi-frame drags collapse into a single Undo entry.
    pub fn begin_gizmo_drag(
        &mut self,
        entity: Entity,
        component: impl Into<String>,
        field: impl Into<String>,
    ) -> Result<MergeKey, InspectorError> {
        if !matches!(self.shell.pie.state(), PieState::Editing) {
            return Err(InspectorError::InvalidPieState {
                expected: "Editing",
                actual: pie_state_label(self.shell.pie.state()),
            });
        }
        self.next_gizmo_drag_session_id = self.next_gizmo_drag_session_id.saturating_add(1);
        let key = MergeKey::new(
            entity.to_bits().get(),
            component,
            field,
            self.next_gizmo_drag_session_id,
        );
        self.active_gizmo_drag = Some(key.clone());
        Ok(key)
    }

    /// Applies an incremental Gizmo drag value to [`World`] and coalesces it into
    /// the active Undo transaction via [`MergeKey`].
    pub fn update_gizmo_drag(
        &mut self,
        world: &mut World,
        registry: &InspectorComponentRegistry,
        entity: Entity,
        new_value: FieldValue,
    ) -> Result<(), InspectorError> {
        if !matches!(self.shell.pie.state(), PieState::Editing) {
            return Err(InspectorError::InvalidPieState {
                expected: "Editing",
                actual: pie_state_label(self.shell.pie.state()),
            });
        }
        let key = self
            .active_gizmo_drag
            .clone()
            .ok_or(InspectorError::InvalidPieState {
                expected: "active gizmo drag",
                actual: "no active gizmo drag",
            })?;
        if key.entity_bits != entity.to_bits().get() {
            return Err(InspectorError::EntityNotFound {
                entity_bits: entity.to_bits().get(),
            });
        }
        let label = format!("Gizmo drag {}.{}", key.component, key.field);
        self.shell.undo.apply_and_record(
            &self.shell.active_scene_id,
            world,
            registry,
            entity,
            &key.component,
            &key.field,
            new_value,
            Some(key.clone()),
            label,
        )
    }

    /// Finalizes the active Gizmo drag transaction and returns its [`MergeKey`].
    pub fn end_gizmo_drag(&mut self) -> Option<MergeKey> {
        self.active_gizmo_drag.take()
    }

    /// Undoes the most recent editing command in the active scene.
    pub fn undo(
        &mut self,
        world: &mut World,
        registry: &InspectorComponentRegistry,
    ) -> Result<Option<FieldEditCommand>, InspectorError> {
        if !matches!(self.shell.pie.state(), PieState::Editing) {
            return Err(InspectorError::InvalidPieState {
                expected: "Editing",
                actual: pie_state_label(self.shell.pie.state()),
            });
        }
        self.shell
            .undo
            .undo(&self.shell.active_scene_id, world, registry)
    }

    /// Redoes the most recently undone editing command in the active scene.
    pub fn redo(
        &mut self,
        world: &mut World,
        registry: &InspectorComponentRegistry,
    ) -> Result<Option<FieldEditCommand>, InspectorError> {
        if !matches!(self.shell.pie.state(), PieState::Editing) {
            return Err(InspectorError::InvalidPieState {
                expected: "Editing",
                actual: pie_state_label(self.shell.pie.state()),
            });
        }
        self.shell
            .undo
            .redo(&self.shell.active_scene_id, world, registry)
    }

    /// Enters PIE mode, capturing a `.scene.ron` auto-snapshot and isolating a play [`EngineApp`].
    pub fn enter_pie(
        &mut self,
        editing_app: &EngineApp,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
        participants: &mut [&mut dyn PieParticipant],
    ) -> Result<EngineApp, InspectorError> {
        let current_undo_len = self.undo_len();
        let play_app = self.shell.pie.enter(
            editing_app,
            inspector,
            spawner,
            participants,
            current_undo_len,
        )?;
        self.last_auto_snapshot_ron = self.shell.pie.auto_snapshot_ron().map(str::to_owned);
        self.active_gizmo_drag = None;
        self.shell.viewport.set_pie_passthrough_enabled(true);
        Ok(play_app)
    }

    /// Steps gameplay logic behind the editing-mode halt gate and `catch_unwind` guard.
    ///
    /// When the controller is not in [`PieState::Playing`], `step_fn` is never invoked
    /// and [`PlayStepGateOutcome::Halted`] is returned explicitly.
    pub fn step_play_guarded<F>(
        &mut self,
        play_app: &mut EngineApp,
        step_fn: F,
    ) -> Result<PlayStepGateOutcome, InspectorError>
    where
        F: FnOnce(&mut EngineApp),
    {
        if !matches!(self.shell.pie.state(), PieState::Playing) {
            return Ok(PlayStepGateOutcome::Halted {
                state: self.shell.pie.state().clone(),
            });
        }

        match self.shell.pie.step_play_guarded(play_app, step_fn)? {
            PieStepOutcome::Completed => Ok(PlayStepGateOutcome::Stepped),
            PieStepOutcome::Panicked { reason } => Ok(PlayStepGateOutcome::Panicked { reason }),
        }
    }

    /// Exits PIE (normal or post-panic), verifies zero-leak rollback, and triggers
    /// [`EditorHealth::Tainted`] with forced `.scene.ron` auto-snapshot reload on leak.
    pub fn exit_pie(
        &mut self,
        editing_app: &mut EngineApp,
        play_app: EngineApp,
        inspector: &InspectorComponentRegistry,
        spawner: &ComponentRegistry,
        participants: &mut [&mut dyn PieParticipant],
    ) -> Result<EditorPieExitSummary, InspectorError> {
        let current_undo_len = self.undo_len();
        let mut report = self.shell.pie.exit(
            editing_app,
            play_app,
            inspector,
            spawner,
            participants,
            current_undo_len,
        )?;

        let mut forced_taint_reload = false;
        if report.is_zero_leak() {
            self.health = EditorHealth::Healthy;
        } else {
            let reason = build_taint_reason(&report);
            self.health = EditorHealth::Tainted { reason };

            if let Some(scene_ron) = self.last_auto_snapshot_ron.as_deref() {
                let parsed = SceneAsset::from_ron_str("pie_taint_recovery.scene.ron", scene_ron)?;
                let _ = inspector.restore_world_scene(editing_app.world_mut(), &parsed, spawner)?;
                report.reloaded_from_auto_snapshot = true;
                report.post_exit_world_hash = compute_app_world_hash(editing_app, inspector);
                report.world_hash_matched =
                    report.post_exit_world_hash == report.pre_enter_world_hash;
                forced_taint_reload = true;
            }
        }

        self.shell.viewport.set_pie_passthrough_enabled(false);
        self.shell.hierarchy.sync_from_world(editing_app.world());
        Ok(EditorPieExitSummary {
            report,
            health: self.health.clone(),
            forced_taint_reload,
        })
    }

    /// Binds a read-only observer viewport for runtime PIE inspection.
    pub fn bind_observer_viewport(&mut self, viewport_id: u64, label: impl Into<String>) {
        self.observer_viewports.insert(viewport_id, label.into());
    }

    /// Unbinds a previously registered observer viewport.
    pub fn unbind_observer_viewport(&mut self, viewport_id: u64) -> bool {
        self.observer_viewports.remove(&viewport_id).is_some()
    }

    /// Returns all bound observer viewport identifiers in ascending deterministic order.
    #[must_use]
    pub fn bound_observer_viewport_ids(&self) -> Vec<u64> {
        self.observer_viewports.keys().copied().collect()
    }

    /// Captures a read-only runtime snapshot of entity attributes and bounding boxes
    /// from `play_app` for a bound observer viewport during PIE.
    ///
    /// Taking `&self` guarantees read-only access and prevents any mutation of the
    /// editing-state Undo stack.
    pub fn observe_play_viewport(
        &self,
        viewport_id: u64,
        play_app: &EngineApp,
        registry: &InspectorComponentRegistry,
    ) -> Result<ViewportObservationSnapshot, InspectorError> {
        if !matches!(self.shell.pie.state(), PieState::Playing) {
            return Err(InspectorError::InvalidPieState {
                expected: "Playing",
                actual: pie_state_label(self.shell.pie.state()),
            });
        }
        let label = self.observer_viewports.get(&viewport_id).ok_or_else(|| {
            InspectorError::LayoutValidation {
                message: format!("observer viewport {viewport_id} is not bound"),
            }
        })?;

        let world = play_app.world();
        let sorted_entities = world.entities_sorted();
        let mut entities = Vec::with_capacity(sorted_entities.len());
        for entity in sorted_entities {
            let snapshot = registry.inspect_entity(world, entity)?;
            let bounds = extract_entity_bounds(world, entity, &snapshot);
            entities.push(ViewportEntityObservation {
                entity_bits: snapshot.entity_bits,
                snapshot,
                bounds,
            });
        }

        Ok(ViewportObservationSnapshot {
            viewport_id,
            label: label.clone(),
            tick: play_app.tick(),
            entities,
        })
    }

    /// Resets all editor shell state, health status, observer viewports, and active drags.
    pub fn reset(&mut self) {
        self.shell.reset();
        self.health = EditorHealth::Healthy;
        self.last_auto_snapshot_ron = None;
        self.observer_viewports.clear();
        self.active_gizmo_drag = None;
    }
}

const fn pie_state_label(state: &PieState) -> &'static str {
    match state {
        PieState::Editing => "Editing",
        PieState::Playing => "Playing",
        PieState::Aborted { .. } => "Aborted",
    }
}

fn build_taint_reason(report: &PieExitReport) -> String {
    let mut reasons = Vec::new();
    if !report.world_hash_matched {
        reasons.push("world_hash_mismatch".to_owned());
    }
    if !report.undo_stack_unpolluted {
        reasons.push("undo_stack_polluted".to_owned());
    }
    if !report.participants_clean {
        if report.leaked_participants.is_empty() {
            reasons.push("participants_dirty".to_owned());
        } else {
            reasons.push(format!(
                "leaked_participants=[{}]",
                report.leaked_participants.join(",")
            ));
        }
    }
    if reasons.is_empty() {
        "unknown_taint".to_owned()
    } else {
        reasons.join("; ")
    }
}

fn extract_entity_bounds(world: &World, entity: Entity, snapshot: &EntitySnapshot) -> EntityBounds {
    if let Ok(global_tf) = world.get::<GlobalTransform>(entity) {
        return bounds_from_center_and_scale(global_tf.translation(), global_tf.scale());
    }
    if let Ok(local_tf) = world.get::<Transform>(entity) {
        return bounds_from_center_and_scale(local_tf.translation, local_tf.scale);
    }

    let mut center = Vec3::ZERO;
    let mut scale = Vec3::ONE;
    for comp in &snapshot.components {
        for field in &comp.fields {
            if (field.name == "position" || field.name == "translation")
                && let SerializedFieldValue::Vec3([x, y, z]) = field.value
            {
                center = Vec3::new(x, y, z);
            } else if field.name == "scale" {
                match field.value {
                    SerializedFieldValue::F32(s) => scale = Vec3::splat(s),
                    SerializedFieldValue::F64(s) => scale = Vec3::splat(s as f32),
                    SerializedFieldValue::Vec3([x, y, z]) => scale = Vec3::new(x, y, z),
                    _ => {}
                }
            }
        }
    }

    bounds_from_center_and_scale(center, scale)
}

fn bounds_from_center_and_scale(center: Vec3, scale: Vec3) -> EntityBounds {
    let half = scale.abs() * 0.5;
    EntityBounds {
        min: [center.x - half.x, center.y - half.y, center.z - half.z],
        max: [center.x + half.x, center.y + half.y, center.z + half.z],
    }
}

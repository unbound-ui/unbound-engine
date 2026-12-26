use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use unbound_3d_host::{HostDiagnosticsSnapshot, Viewport3DHostController};
use unbound_3d_render::render_graph::{PassChannelRemap, PassInspectionTarget};
use unbound_3d_ui::DebugInspectorAction;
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
use crate::protocol::{
    R4InspectionViewState, R4RenderDiagnosticsSummary, R5FeatureStateSnapshot,
    R5RenderDiagnosticsSummary, compute_app_world_hash,
};
use crate::registry::{EntitySnapshot, InspectorComponentRegistry};
#[allow(deprecated)]
use crate::undo::{FieldEditCommand, MergeKey};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EditorHealth {
    Healthy,
    Tainted { reason: String },
}

impl EditorHealth {
    #[must_use]
    pub const fn is_healthy(&self) -> bool {
        matches!(self, Self::Healthy)
    }

    #[must_use]
    pub const fn is_tainted(&self) -> bool {
        matches!(self, Self::Tainted { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlayStepGateOutcome {
    Stepped,
    Panicked { reason: String },
    Halted { state: PieState },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditorPieExitSummary {
    pub report: PieExitReport,
    pub health: EditorHealth,
    pub forced_taint_reload: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EntityBounds {
    pub min: [f32; 3],
    pub max: [f32; 3],
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewportEntityObservation {
    pub entity_bits: u64,
    pub snapshot: EntitySnapshot,
    pub bounds: EntityBounds,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewportObservationSnapshot {
    pub viewport_id: u64,
    pub label: String,
    pub tick: u64,
    pub entities: Vec<ViewportEntityObservation>,
}

#[allow(deprecated)]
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

    #[must_use]
    pub const fn host_profile(&self) -> HostProfile {
        self.shell.host_profile()
    }

    #[must_use]
    pub const fn host_capabilities(&self) -> HostCapabilities {
        self.shell.host_capabilities()
    }

    #[must_use]
    pub const fn is_pie_passthrough_enabled(&self) -> bool {
        self.shell.viewport.is_pie_passthrough_enabled()
    }

    #[must_use]
    pub const fn is_pie_viewport_passthrough_active(&self) -> bool {
        self.shell.viewport.is_bare_surface_passthrough_active()
    }

    pub fn set_viewport_focused(&mut self, focused: bool) {
        self.shell.viewport.set_viewport_focused(focused);
    }

    pub fn route_viewport_wheel(&mut self, pos: UiVec2) -> ViewportWheelOutcome {
        self.shell.viewport.route_wheel_and_sync(pos)
    }

    pub fn mount_viewport_scope(
        &self,
        view: &mut ViewBuilder<'_>,
        build: impl FnOnce(&mut ViewBuilder<'_>),
    ) {
        self.shell.viewport.mount_viewport_scope(view, build);
    }

    #[must_use]
    pub const fn shell(&self) -> &EditorShell {
        &self.shell
    }

    #[must_use]
    pub fn shell_mut(&mut self) -> &mut EditorShell {
        &mut self.shell
    }

    #[must_use]
    pub fn active_scene_id(&self) -> &str {
        &self.shell.active_scene_id
    }

    pub fn set_active_scene_id(&mut self, scene_id: impl Into<String>) {
        self.shell.active_scene_id = scene_id.into();
        self.active_gizmo_drag = None;
    }

    #[must_use]
    pub const fn health(&self) -> &EditorHealth {
        &self.health
    }

    pub fn clear_tainted(&mut self) {
        self.health = EditorHealth::Healthy;
    }

    #[must_use]
    pub const fn pie_state(&self) -> &PieState {
        self.shell.pie.state()
    }

    #[must_use]
    pub const fn is_playing(&self) -> bool {
        self.shell.pie.is_playing()
    }

    #[must_use]
    pub fn undo_len(&self) -> usize {
        self.shell
            .undo
            .stack(&self.shell.active_scene_id)
            .map_or(0, |stack| stack.undo_len())
    }

    #[must_use]
    pub fn redo_len(&self) -> usize {
        self.shell
            .undo
            .stack(&self.shell.active_scene_id)
            .map_or(0, |stack| stack.redo_len())
    }

    pub fn sync_hierarchy(&mut self, world: &World) {
        self.shell.hierarchy.sync_from_world(world);
    }

    pub fn select_entity(&mut self, entity_bits: u64, modifiers: TreeSelectionModifiers) -> bool {
        self.shell.hierarchy.select_entity(entity_bits, modifiers)
    }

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

    #[must_use]
    pub fn dispatch_shortcut(
        &self,
        chord: InputChord,
        phase: TriggerPhase,
    ) -> ShortcutDispatchOutcome {
        self.shell.shortcuts.dispatch(chord, phase)
    }

    pub fn route_viewport_pointer(
        &mut self,
        pos: UiVec2,
        action: ViewportPointerAction,
    ) -> ViewportPointerOutcome {
        self.shell.viewport.route_pointer(pos, action)
    }

    #[must_use]
    pub const fn dock_layout(&self) -> &EditorDockLayout {
        &self.shell.dock_layout
    }

    pub fn set_dock_layout(&mut self, layout: EditorDockLayout) {
        self.shell.dock_layout = layout;
    }

    pub fn sync_debug_inspector(&mut self, host: &Viewport3DHostController) {
        self.shell.sync_debug_inspector(host);
    }

    pub fn apply_debug_inspector_action(
        &mut self,
        action: &DebugInspectorAction,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.shell.apply_debug_inspector_action(action, host)
    }

    pub fn handle_debug_inspector_hit(
        &mut self,
        base_node_id: u64,
        hit_node_id: u64,
        host: &Viewport3DHostController,
    ) -> Option<DebugInspectorAction> {
        self.shell
            .handle_debug_inspector_hit(base_node_id, hit_node_id, host)
    }

    #[must_use]
    pub const fn debug_inspection_mip_level(&self) -> u32 {
        self.shell.debug_inspection_mip_level()
    }

    pub fn set_debug_inspection_mip_level(
        &mut self,
        mip_level: u32,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.shell.set_debug_inspection_mip_level(mip_level, host)
    }

    #[must_use]
    pub const fn debug_inspection_remap_override(&self) -> Option<PassChannelRemap> {
        self.shell.debug_inspection_remap_override()
    }

    pub fn set_debug_inspection_remap_override(
        &mut self,
        remap: Option<PassChannelRemap>,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.shell.set_debug_inspection_remap_override(remap, host)
    }

    pub fn set_debug_pass_inspection(
        &mut self,
        target: Option<PassInspectionTarget>,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.shell.set_debug_pass_inspection(target, host)
    }

    pub fn inspect_octahedral_normal(
        &mut self,
        pass_name: impl Into<String>,
        canvas_name: impl Into<String>,
        mip_level: u32,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.shell
            .inspect_octahedral_normal(pass_name, canvas_name, mip_level, host)
    }

    pub fn inspect_hiz_mip(
        &mut self,
        pass_name: impl Into<String>,
        canvas_name: impl Into<String>,
        mip_level: u32,
        host: &Viewport3DHostController,
    ) -> Result<(), String> {
        self.shell
            .inspect_hiz_mip(pass_name, canvas_name, mip_level, host)
    }

    #[must_use]
    pub const fn active_debug_inspection(&self) -> Option<&R4InspectionViewState> {
        self.shell.active_debug_inspection()
    }

    #[must_use]
    pub const fn debug_host_diagnostics(&self) -> Option<&HostDiagnosticsSnapshot> {
        self.shell.debug_host_diagnostics()
    }

    #[must_use]
    pub fn r4_diagnostics_summary(&self) -> R4RenderDiagnosticsSummary {
        self.shell.r4_diagnostics_summary()
    }

    pub fn set_r5_feature_state(&mut self, state: R5FeatureStateSnapshot) {
        self.shell.set_r5_feature_state(state);
    }

    #[must_use]
    pub fn r5_diagnostics_summary(&self) -> R5RenderDiagnosticsSummary {
        self.shell.r5_diagnostics_summary()
    }

    #[allow(deprecated)]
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

    #[allow(deprecated)]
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

    #[allow(deprecated)]
    pub fn end_gizmo_drag(&mut self) -> Option<MergeKey> {
        self.active_gizmo_drag.take()
    }

    #[allow(deprecated)]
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

    #[allow(deprecated)]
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

    pub fn bind_observer_viewport(&mut self, viewport_id: u64, label: impl Into<String>) {
        self.observer_viewports.insert(viewport_id, label.into());
    }

    pub fn unbind_observer_viewport(&mut self, viewport_id: u64) -> bool {
        self.observer_viewports.remove(&viewport_id).is_some()
    }

    #[must_use]
    pub fn bound_observer_viewport_ids(&self) -> Vec<u64> {
        self.observer_viewports.keys().copied().collect()
    }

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

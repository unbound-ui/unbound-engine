use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_animation::{AnimNotifyPhase, EntityAnimationEvent};
use unbound_engine_audio::{
    AttenuationCurve, AudioBus, AudioCommandEvent, AudioPlayRequest, AudioSource,
    SpatialAudioParams,
};
use unbound_engine_core::{
    Blake3Hasher, EngineApp, Entity, EventReaderCursor, GlobalTransform, Mat4, PieParticipant,
    Quat, SystemContext, Transform, Vec3, Vec4,
};
use unbound_engine_input::{
    ActiveInputDevice, GamepadFamily, HapticCommand, InputRuntime, PromptGlyphStyle,
};
use unbound_engine_physics::{PhysicsWorld, QueryFilterConfig};
use unbound_engine_render::{
    CameraObstacleQuery, CameraProjection, RetainedRenderWorld, SharedWorldDomainDiagnostics,
    SharedWorldStatePool, SpringArmState, ViewportBridge, ViewportRole,
};
#[cfg(any(feature = "debug-overlay", feature = "editor"))]
use unbound_engine_render::{
    FogMode, GiBaseSource, SsgiTraceMode, VolumetricCloudQuality, VolumetricFogTier,
};
use unbound_engine_ui::{UiInputSourceKind, UiRuntime};

pub const ANIM_EVENT_BRIDGE_SYSTEM_ORDER: i32 = 0;
pub const INPUT_UI_SYNC_BRIDGE_SYSTEM_ORDER: i32 = 1001;

const DEFAULT_SPATIAL_MIN_DISTANCE: f32 = 1.0;
const DEFAULT_SPATIAL_MAX_DISTANCE: f32 = 30.0;

#[derive(Clone, Copy)]
pub struct PhysicsCameraObstacleAdapter<'a> {
    physics: &'a PhysicsWorld,
    filter: QueryFilterConfig,
}

impl fmt::Debug for PhysicsCameraObstacleAdapter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhysicsCameraObstacleAdapter")
            .field("filter", &self.filter)
            .finish_non_exhaustive()
    }
}

impl<'a> PhysicsCameraObstacleAdapter<'a> {
    #[must_use]
    pub const fn new(physics: &'a PhysicsWorld, exclude_character: Option<Entity>) -> Self {
        Self {
            physics,
            filter: QueryFilterConfig::camera_obstacles(exclude_character),
        }
    }

    #[must_use]
    pub const fn with_filter(physics: &'a PhysicsWorld, filter: QueryFilterConfig) -> Self {
        Self { physics, filter }
    }

    #[must_use]
    pub const fn filter(&self) -> &QueryFilterConfig {
        &self.filter
    }
}

impl CameraObstacleQuery for PhysicsCameraObstacleAdapter<'_> {
    fn sphere_cast(
        &self,
        origin: Vec3,
        direction: Vec3,
        max_distance: f32,
        probe_radius: f32,
    ) -> Option<f32> {
        self.physics.camera_sphere_cast_distance(
            origin,
            direction,
            max_distance,
            probe_radius,
            &self.filter,
        )
    }
}

pub fn resolve_spring_arm_with_physics(
    spring_arm: &mut SpringArmState,
    physics: &PhysicsWorld,
    exclude_character: Option<Entity>,
    anchor: Vec3,
    arm_direction: Vec3,
    delta_seconds: f32,
) -> Vec3 {
    let adapter = PhysicsCameraObstacleAdapter::new(physics, exclude_character);
    spring_arm.resolve(anchor, arm_direction, delta_seconds, &adapter)
}

#[inline]
fn look_at_rh_mat4(eye: Vec3, center: Vec3, up: Vec3) -> Mat4 {
    let f = (center - eye).normalize();
    let s = f.cross(up).normalize();
    let u = s.cross(f);
    Mat4::from_cols(
        Vec4::new(s.x, u.x, -f.x, 0.0),
        Vec4::new(s.y, u.y, -f.y, 0.0),
        Vec4::new(s.z, u.z, -f.z, 0.0),
        Vec4::new(-s.dot(eye), -u.dot(eye), f.dot(eye), 1.0),
    )
}

#[inline]
fn perspective_rh_zero_to_one_mat4(fov_y_rad: f32, aspect: f32, near: f32, far: f32) -> Mat4 {
    let (sin_fov, cos_fov) = (0.5 * fov_y_rad).sin_cos();
    let h = cos_fov / sin_fov;
    let w = h / aspect;
    let r = far / (near - far);
    Mat4::from_cols(
        Vec4::new(w, 0.0, 0.0, 0.0),
        Vec4::new(0.0, h, 0.0, 0.0),
        Vec4::new(0.0, 0.0, r, -1.0),
        Vec4::new(0.0, 0.0, r * near, 0.0),
    )
}

#[inline]
fn orthographic_rh_zero_to_one_mat4(
    left: f32,
    right: f32,
    bottom: f32,
    top: f32,
    near: f32,
    far: f32,
) -> Mat4 {
    let rct = 1.0 / (right - left);
    let tcb = 1.0 / (top - bottom);
    let ncf = 1.0 / (near - far);
    Mat4::from_cols(
        Vec4::new(2.0 * rct, 0.0, 0.0, 0.0),
        Vec4::new(0.0, 2.0 * tcb, 0.0, 0.0),
        Vec4::new(0.0, 0.0, ncf, 0.0),
        Vec4::new(
            -(right + left) * rct,
            -(top + bottom) * tcb,
            near * ncf,
            1.0,
        ),
    )
}

#[must_use]
pub fn camera_state_view_proj(
    position: Vec3,
    target: Vec3,
    up: Vec3,
    near: f32,
    far: f32,
    projection: CameraProjection,
    aspect_ratio: f32,
) -> Mat4 {
    let safe_aspect = if aspect_ratio.is_finite() && aspect_ratio > 1e-4 {
        aspect_ratio
    } else {
        16.0 / 9.0
    };
    let safe_near = if near.is_finite() && near > 1e-4 {
        near
    } else {
        0.1
    };
    let safe_far = if far.is_finite() && far > safe_near + 1e-3 {
        far
    } else {
        safe_near + 200.0
    };
    let safe_up = if up.is_finite() && up.length_squared() > 1e-6 {
        up.normalize()
    } else {
        Vec3::Y
    };
    let safe_target = if (target - position).length_squared() > 1e-8 {
        target
    } else {
        position + Vec3::NEG_Z
    };

    let view = look_at_rh_mat4(position, safe_target, safe_up);
    let proj = match projection {
        CameraProjection::Perspective { fov_y_rad } => {
            let safe_fov = if fov_y_rad.is_finite() && fov_y_rad > 1e-3 && fov_y_rad < 3.1 {
                fov_y_rad
            } else {
                std::f32::consts::FRAC_PI_4
            };
            perspective_rh_zero_to_one_mat4(safe_fov, safe_aspect, safe_near, safe_far)
        }
        CameraProjection::Orthographic { half_height } => {
            let hh = if half_height.is_finite() && half_height > 1e-4 {
                half_height
            } else {
                5.0
            };
            let hw = hh * safe_aspect;
            orthographic_rh_zero_to_one_mat4(-hw, hw, -hh, hh, safe_near, safe_far)
        }
    };
    proj * view
}

pub fn sync_camera_state_to_ui(
    ui: &mut UiRuntime,
    position: Vec3,
    target: Vec3,
    up: Vec3,
    near: f32,
    far: f32,
    projection: CameraProjection,
) -> Mat4 {
    let aspect = if ui.viewport_size.y > 0.0 {
        ui.viewport_size.x / ui.viewport_size.y
    } else {
        16.0 / 9.0
    };
    let view_proj = camera_state_view_proj(position, target, up, near, far, projection, aspect);
    ui.active_view_proj = Some(view_proj);
    view_proj
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AnimEventPhaseFilter {
    #[default]
    InstantOrBegin,
    InstantOnly,
    BeginOnly,
    TickOnly,
    EndOnly,
    Any,
}

impl AnimEventPhaseFilter {
    #[must_use]
    pub const fn matches(self, phase: &AnimNotifyPhase) -> bool {
        match self {
            Self::InstantOrBegin => {
                matches!(
                    phase,
                    AnimNotifyPhase::Instant | AnimNotifyPhase::Begin { .. }
                )
            }
            Self::InstantOnly => matches!(phase, AnimNotifyPhase::Instant),
            Self::BeginOnly => matches!(phase, AnimNotifyPhase::Begin { .. }),
            Self::TickOnly => matches!(phase, AnimNotifyPhase::Tick { .. }),
            Self::EndOnly => matches!(phase, AnimNotifyPhase::End { .. }),
            Self::Any => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum BridgeAction {
    PlayAudio {
        cue_id: String,
        bus: AudioBus,
        spatial_from_entity: bool,
        volume_scale: f32,
        pitch: f32,
    },
    TriggerHaptic {
        command: HapticCommand,
    },
    ApplyImpulse {
        impulse: Vec3,
        use_entity_forward: bool,
    },
    RecordTelemetry,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AnimEventBridgeTable {
    routes: BTreeMap<String, Vec<BridgeAction>>,
    phase_filters: BTreeMap<String, AnimEventPhaseFilter>,
}

impl AnimEventBridgeTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            routes: BTreeMap::new(),
            phase_filters: BTreeMap::new(),
        }
    }

    pub fn register(&mut self, event_id: impl Into<String>, action: BridgeAction) -> &mut Self {
        self.routes.entry(event_id.into()).or_default().push(action);
        self
    }

    pub fn register_many(
        &mut self,
        event_id: impl Into<String>,
        actions: impl IntoIterator<Item = BridgeAction>,
    ) -> &mut Self {
        self.routes
            .entry(event_id.into())
            .or_default()
            .extend(actions);
        self
    }

    #[must_use]
    pub fn with_action(mut self, event_id: impl Into<String>, action: BridgeAction) -> Self {
        self.register(event_id, action);
        self
    }

    #[must_use]
    pub fn with_phase_filter(
        mut self,
        event_id: impl Into<String>,
        filter: AnimEventPhaseFilter,
    ) -> Self {
        self.set_phase_filter(event_id, filter);
        self
    }

    pub fn set_phase_filter(
        &mut self,
        event_id: impl Into<String>,
        filter: AnimEventPhaseFilter,
    ) -> &mut Self {
        self.phase_filters.insert(event_id.into(), filter);
        self
    }

    #[must_use]
    pub fn phase_filter(&self, event_id: &str) -> AnimEventPhaseFilter {
        self.phase_filters
            .get(event_id)
            .copied()
            .unwrap_or(AnimEventPhaseFilter::InstantOrBegin)
    }

    #[must_use]
    pub fn actions_for(&self, event_id: &str) -> Option<&[BridgeAction]> {
        self.routes.get(event_id).map(Vec::as_slice)
    }

    #[must_use]
    pub const fn routes(&self) -> &BTreeMap<String, Vec<BridgeAction>> {
        &self.routes
    }

    pub fn clear(&mut self) {
        self.routes.clear();
        self.phase_filters.clear();
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.routes.len()
    }
}

#[derive(Debug, Clone)]
struct AnimEventBridgePieSnapshot {
    events_consumed: u64,
    events_matched: u64,
    audio_commands_emitted: u64,
    haptics_submitted: u64,
    impulses_applied: u64,
    telemetry_records: u64,
    telemetry_by_event: BTreeMap<String, u64>,
    next_audio_event_seq: u32,
    cursor: EventReaderCursor<EntityAnimationEvent>,
}

#[derive(Debug, Clone, Default)]
pub struct AnimEventBridgeState {
    pub events_consumed: u64,
    pub events_matched: u64,
    pub audio_commands_emitted: u64,
    pub haptics_submitted: u64,
    pub impulses_applied: u64,
    pub telemetry_records: u64,
    pub telemetry_by_event: BTreeMap<String, u64>,
    pub next_audio_event_seq: u32,
    cursor: EventReaderCursor<EntityAnimationEvent>,
    pie_snapshot: Option<AnimEventBridgePieSnapshot>,
}

impl PartialEq for AnimEventBridgeState {
    fn eq(&self, other: &Self) -> bool {
        self.events_consumed == other.events_consumed
            && self.events_matched == other.events_matched
            && self.audio_commands_emitted == other.audio_commands_emitted
            && self.haptics_submitted == other.haptics_submitted
            && self.impulses_applied == other.impulses_applied
            && self.telemetry_records == other.telemetry_records
            && self.telemetry_by_event == other.telemetry_by_event
            && self.next_audio_event_seq == other.next_audio_event_seq
            && self.cursor == other.cursor
    }
}

impl Eq for AnimEventBridgeState {}

impl AnimEventBridgeState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            events_consumed: 0,
            events_matched: 0,
            audio_commands_emitted: 0,
            haptics_submitted: 0,
            impulses_applied: 0,
            telemetry_records: 0,
            telemetry_by_event: BTreeMap::new(),
            next_audio_event_seq: 0,
            cursor: EventReaderCursor::new(),
            pie_snapshot: None,
        }
    }

    pub fn reset(&mut self) {
        self.events_consumed = 0;
        self.events_matched = 0;
        self.audio_commands_emitted = 0;
        self.haptics_submitted = 0;
        self.impulses_applied = 0;
        self.telemetry_records = 0;
        self.telemetry_by_event.clear();
        self.next_audio_event_seq = 0;
        self.cursor.reset();
    }

    #[must_use]
    pub fn is_pie_clean(&self) -> bool {
        self.events_consumed == 0
            && self.events_matched == 0
            && self.audio_commands_emitted == 0
            && self.haptics_submitted == 0
            && self.impulses_applied == 0
            && self.telemetry_records == 0
            && self.telemetry_by_event.is_empty()
            && self.next_audio_event_seq == 0
    }

    #[must_use]
    pub const fn cursor(&self) -> EventReaderCursor<EntityAnimationEvent> {
        self.cursor
    }

    #[must_use]
    pub fn telemetry_count_for(&self, event_id: &str) -> u64 {
        self.telemetry_by_event.get(event_id).copied().unwrap_or(0)
    }
}

impl PieParticipant for AnimEventBridgeState {
    fn participant_name(&self) -> &'static str {
        "anim_event_bridge"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(AnimEventBridgePieSnapshot {
            events_consumed: self.events_consumed,
            events_matched: self.events_matched,
            audio_commands_emitted: self.audio_commands_emitted,
            haptics_submitted: self.haptics_submitted,
            impulses_applied: self.impulses_applied,
            telemetry_records: self.telemetry_records,
            telemetry_by_event: self.telemetry_by_event.clone(),
            next_audio_event_seq: self.next_audio_event_seq,
            cursor: self.cursor,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.events_consumed = saved.events_consumed;
            self.events_matched = saved.events_matched;
            self.audio_commands_emitted = saved.audio_commands_emitted;
            self.haptics_submitted = saved.haptics_submitted;
            self.impulses_applied = saved.impulses_applied;
            self.telemetry_records = saved.telemetry_records;
            self.telemetry_by_event = saved.telemetry_by_event;
            self.next_audio_event_seq = saved.next_audio_event_seq;
            self.cursor = saved.cursor;
        } else {
            self.reset();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("unbound.engine.anim_event_bridge.v1");
        hasher.write_u64(self.events_consumed);
        hasher.write_u64(self.events_matched);
        hasher.write_u64(self.audio_commands_emitted);
        hasher.write_u64(self.haptics_submitted);
        hasher.write_u64(self.impulses_applied);
        hasher.write_u64(self.telemetry_records);
        hasher.write_u32(self.next_audio_event_seq);
        hasher.write_u64(self.cursor.next_sequence());
        hasher.write_u64(self.cursor.missed_count());
        hasher.write_u64(self.cursor.read_total());
        hasher.write_u64(self.telemetry_by_event.len() as u64);
        for (event_id, &count) in &self.telemetry_by_event {
            hasher.write_str(event_id);
            hasher.write_u64(count);
        }
        hasher.finalize()
    }
}

fn resolve_entity_world_position(ctx: &SystemContext<'_>, entity: Entity) -> Option<Vec3> {
    if let Ok(global) = ctx.world.get::<GlobalTransform>(entity) {
        let pos = global.matrix().w_axis.truncate();
        if pos.is_finite() {
            return Some(pos);
        }
    }
    if let Ok(transform) = ctx.world.get::<Transform>(entity)
        && transform.translation.is_finite()
    {
        return Some(transform.translation);
    }
    None
}

fn resolve_entity_world_rotation(ctx: &SystemContext<'_>, entity: Entity) -> Quat {
    if let Ok(transform) = ctx.world.get::<Transform>(entity)
        && transform.rotation.is_finite()
        && transform.rotation.length_squared() > 1e-6
    {
        return transform.rotation.normalize();
    }
    if let Ok(global) = ctx.world.get::<GlobalTransform>(entity) {
        let (_, rotation, _) = global.matrix().to_scale_rotation_translation();
        if rotation.is_finite() && rotation.length_squared() > 1e-6 {
            return rotation.normalize();
        }
    }
    Quat::IDENTITY
}

pub fn dispatch_animation_events_system(ctx: &mut SystemContext<'_>) {
    let events: Vec<EntityAnimationEvent> =
        if let Some(state) = ctx.resources.get_mut::<AnimEventBridgeState>() {
            state
                .cursor
                .read_from_registry(ctx.events)
                .cloned()
                .collect()
        } else {
            ctx.events
                .read::<EntityAnimationEvent>()
                .into_iter()
                .cloned()
                .collect()
        };

    if events.is_empty() {
        return;
    }

    let matched_dispatches: Vec<(EntityAnimationEvent, Vec<BridgeAction>)> = {
        let Some(table) = ctx.resources.get::<AnimEventBridgeTable>() else {
            if let Some(state) = ctx.resources.get_mut::<AnimEventBridgeState>() {
                state.events_consumed = state.events_consumed.saturating_add(events.len() as u64);
            }
            return;
        };

        if table.is_empty() {
            if let Some(state) = ctx.resources.get_mut::<AnimEventBridgeState>() {
                state.events_consumed = state.events_consumed.saturating_add(events.len() as u64);
            }
            return;
        }

        let mut list = Vec::new();
        for ev in &events {
            if !table.phase_filter(&ev.event_id).matches(&ev.phase) {
                continue;
            }
            if let Some(actions) = table.actions_for(&ev.event_id)
                && !actions.is_empty()
            {
                list.push((ev.clone(), actions.to_vec()));
            }
        }
        list
    };

    let mut pending_audio: Vec<AudioCommandEvent> = Vec::new();
    let mut pending_haptics: Vec<(u64, HapticCommand)> = Vec::new();
    let mut pending_impulses: Vec<(Entity, Vec3)> = Vec::new();
    let mut telemetry_hits: Vec<String> = Vec::new();

    let mut next_seq = ctx
        .resources
        .get::<AnimEventBridgeState>()
        .map_or(0, |state| state.next_audio_event_seq);

    for (ev, actions) in &matched_dispatches {
        for action in actions {
            match action {
                BridgeAction::PlayAudio {
                    cue_id,
                    bus,
                    spatial_from_entity,
                    volume_scale,
                    pitch,
                } => {
                    let mut request = AudioPlayRequest::new(
                        cue_id.clone(),
                        *bus,
                        AudioSource::file(cue_id.clone(), None),
                    )
                    .with_volume(*volume_scale)
                    .with_pitch(*pitch);
                    if *spatial_from_entity
                        && let Some(position) = resolve_entity_world_position(ctx, ev.entity)
                    {
                        request = request.with_spatial(SpatialAudioParams::new(
                            position,
                            DEFAULT_SPATIAL_MIN_DISTANCE,
                            DEFAULT_SPATIAL_MAX_DISTANCE,
                            AttenuationCurve::InverseDistance,
                        ));
                    }
                    let event_seq = next_seq;
                    next_seq = next_seq.saturating_add(1);
                    pending_audio.push(AudioCommandEvent::play(ev.sim_tick, event_seq, request));
                }
                BridgeAction::TriggerHaptic { command } => {
                    pending_haptics.push((ev.sim_tick, *command));
                }
                BridgeAction::ApplyImpulse {
                    impulse,
                    use_entity_forward,
                } => {
                    let world_impulse = if *use_entity_forward {
                        let rotation = resolve_entity_world_rotation(ctx, ev.entity);
                        let rotated = rotation * *impulse;
                        if rotated.is_finite() {
                            rotated
                        } else {
                            *impulse
                        }
                    } else {
                        *impulse
                    };
                    pending_impulses.push((ev.entity, world_impulse));
                }
                BridgeAction::RecordTelemetry => {
                    telemetry_hits.push(ev.event_id.clone());
                }
            }
        }
    }

    let audio_count = pending_audio.len() as u64;
    for audio_ev in pending_audio {
        ctx.events.send(audio_ev);
    }

    let mut haptics_count = 0_u64;
    if !pending_haptics.is_empty()
        && let Some(input) = ctx.resources.get_mut::<InputRuntime>()
    {
        for (tick, command) in pending_haptics {
            input.submit_haptic(tick, command);
            haptics_count = haptics_count.saturating_add(1);
        }
    }

    let mut impulses_count = 0_u64;
    if !pending_impulses.is_empty()
        && let Some(physics) = ctx.resources.get_mut::<PhysicsWorld>()
    {
        for (entity, impulse) in pending_impulses {
            if physics.apply_impulse(entity, impulse).is_ok() {
                impulses_count = impulses_count.saturating_add(1);
            }
        }
    }

    if let Some(state) = ctx.resources.get_mut::<AnimEventBridgeState>() {
        state.events_consumed = state.events_consumed.saturating_add(events.len() as u64);
        state.events_matched = state
            .events_matched
            .saturating_add(matched_dispatches.len() as u64);
        state.audio_commands_emitted = state.audio_commands_emitted.saturating_add(audio_count);
        state.haptics_submitted = state.haptics_submitted.saturating_add(haptics_count);
        state.impulses_applied = state.impulses_applied.saturating_add(impulses_count);
        state.next_audio_event_seq = next_seq;
        for event_id in telemetry_hits {
            state.telemetry_records = state.telemetry_records.saturating_add(1);
            let counter = state.telemetry_by_event.entry(event_id).or_insert(0);
            *counter = counter.saturating_add(1);
        }
    }
}

#[must_use]
pub const fn active_device_to_ui_input_source(device: ActiveInputDevice) -> UiInputSourceKind {
    match device {
        ActiveInputDevice::KeyboardMouse => UiInputSourceKind::KeyboardMouse,
        ActiveInputDevice::Gamepad { .. } => UiInputSourceKind::Gamepad,
    }
}

#[must_use]
pub const fn active_device_to_prompt_glyph_source(device: ActiveInputDevice) -> UiInputSourceKind {
    match device {
        ActiveInputDevice::KeyboardMouse => UiInputSourceKind::KeyboardMouse,
        ActiveInputDevice::Gamepad {
            family: GamepadFamily::Xbox,
            ..
        } => UiInputSourceKind::Xbox,
        ActiveInputDevice::Gamepad {
            family: GamepadFamily::PlayStation,
            ..
        } => UiInputSourceKind::PlayStation,
        ActiveInputDevice::Gamepad {
            family: GamepadFamily::Nintendo,
            ..
        } => UiInputSourceKind::Nintendo,
        ActiveInputDevice::Gamepad {
            family: GamepadFamily::Generic,
            ..
        } => UiInputSourceKind::GenericGamepad,
    }
}

#[must_use]
pub const fn prompt_glyph_family_tag(style: PromptGlyphStyle) -> &'static str {
    match style {
        PromptGlyphStyle::KeyboardMouse => "KeyboardMouse",
        PromptGlyphStyle::Gamepad(GamepadFamily::Xbox) => "Xbox",
        PromptGlyphStyle::Gamepad(GamepadFamily::PlayStation) => "PlayStation",
        PromptGlyphStyle::Gamepad(GamepadFamily::Nintendo) => "Nintendo",
        PromptGlyphStyle::Gamepad(GamepadFamily::Generic) => "Generic",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PromptGlyphPieSnapshot {
    input_source: UiInputSourceKind,
    style: PromptGlyphStyle,
    family_tag: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct ActivePromptGlyphState {
    pub input_source: UiInputSourceKind,
    pub style: PromptGlyphStyle,
    pub family_tag: &'static str,
    pie_snapshot: Option<PromptGlyphPieSnapshot>,
}

pub type BridgeActivePromptGlyphState = ActivePromptGlyphState;

impl PartialEq for ActivePromptGlyphState {
    fn eq(&self, other: &Self) -> bool {
        self.input_source == other.input_source
            && self.style == other.style
            && self.family_tag == other.family_tag
    }
}

impl Eq for ActivePromptGlyphState {}

impl Default for ActivePromptGlyphState {
    fn default() -> Self {
        Self::from_device(ActiveInputDevice::KeyboardMouse)
    }
}

impl ActivePromptGlyphState {
    #[must_use]
    pub const fn from_device(device: ActiveInputDevice) -> Self {
        let style = PromptGlyphStyle::from_device(device);
        Self {
            input_source: active_device_to_ui_input_source(device),
            style,
            family_tag: prompt_glyph_family_tag(style),
            pie_snapshot: None,
        }
    }

    pub fn set_device(&mut self, device: ActiveInputDevice) {
        let next = Self::from_device(device);
        self.input_source = next.input_source;
        self.style = next.style;
        self.family_tag = next.family_tag;
    }
}

impl PieParticipant for ActivePromptGlyphState {
    fn participant_name(&self) -> &'static str {
        "bridge_prompt_glyph"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(PromptGlyphPieSnapshot {
            input_source: self.input_source,
            style: self.style,
            family_tag: self.family_tag,
        });
    }

    fn reset_pie_state(&mut self) {
        let reset = Self::default();
        self.input_source = reset.input_source;
        self.style = reset.style;
        self.family_tag = reset.family_tag;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.input_source = saved.input_source;
            self.style = saved.style;
            self.family_tag = saved.family_tag;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("unbound.engine.bridge_prompt_glyph.v1");
        let source_tag: u8 = match self.input_source {
            UiInputSourceKind::Keyboard => 0,
            UiInputSourceKind::Mouse => 1,
            UiInputSourceKind::KeyboardMouse => 2,
            UiInputSourceKind::Gamepad => 3,
            UiInputSourceKind::Xbox => 4,
            UiInputSourceKind::PlayStation => 5,
            UiInputSourceKind::Nintendo => 6,
            UiInputSourceKind::GenericGamepad => 7,
            UiInputSourceKind::Touch => 8,
        };
        hasher.write_bytes(&[source_tag]);
        hasher.write_str(self.family_tag);
        hasher.finalize()
    }
}

pub fn sync_input_device_to_ui_system(ctx: &mut SystemContext<'_>) {
    if !ctx.resources.contains::<UiRuntime>() {
        return;
    }

    let target_device = {
        let Some(input) = ctx.resources.get_mut::<InputRuntime>() else {
            return;
        };
        let events = input.device_tracker.drain_device_change_events();
        if let Some(last) = events.last() {
            Some(last.current)
        } else {
            let active = input.active_device();
            let expected = ActivePromptGlyphState::from_device(active);
            let stored = ctx.resources.get::<ActivePromptGlyphState>().copied();
            if stored != Some(expected) {
                Some(active)
            } else {
                None
            }
        }
    };

    let Some(device) = target_device else {
        return;
    };

    let next_state = ActivePromptGlyphState::from_device(device);
    let glyph_source = active_device_to_prompt_glyph_source(device);

    if let Some(ui) = ctx.resources.get_mut::<UiRuntime>() {
        ui.stack.set_input_source(next_state.input_source);
        ui.prompt_glyphs.set_active_source(glyph_source);
    }

    if let Some(state) = ctx.resources.get_mut::<ActivePromptGlyphState>() {
        state.input_source = next_state.input_source;
        state.style = next_state.style;
        state.family_tag = next_state.family_tag;
    } else {
        ctx.resources.insert(next_state);
    }
}

pub fn sync_r4_render_state_to_viewport(app: &EngineApp, viewport: &ViewportBridge) -> bool {
    let Some(retained) = app.resources().get::<RetainedRenderWorld>() else {
        return false;
    };
    viewport.sync_r4_from_retained(retained)
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub fn sync_viewport_r4_to_debug_overlay(
    viewport: &ViewportBridge,
    overlay: &mut unbound_engine_inspector::DebugOverlayState,
) -> unbound_engine_inspector::R4RenderDiagnosticsSummary {
    overlay.sync_viewport_debug_panel(viewport.controller());
    overlay.r4_diagnostics_summary()
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub fn inspect_viewport_octahedral_normal(
    viewport: &ViewportBridge,
    overlay: &mut unbound_engine_inspector::DebugOverlayState,
    pass_name: impl Into<String>,
    canvas_name: impl Into<String>,
    mip_level: u32,
) -> Result<(), String> {
    overlay.inspect_octahedral_normal(pass_name, canvas_name, mip_level, viewport.controller())
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub fn inspect_viewport_hiz_mip(
    viewport: &ViewportBridge,
    overlay: &mut unbound_engine_inspector::DebugOverlayState,
    pass_name: impl Into<String>,
    canvas_name: impl Into<String>,
    mip_level: u32,
) -> Result<(), String> {
    overlay.inspect_hiz_mip(pass_name, canvas_name, mip_level, viewport.controller())
}

pub fn sync_r5_render_state_to_viewport(app: &EngineApp, viewport: &ViewportBridge) -> bool {
    let Some(retained) = app.resources().get::<RetainedRenderWorld>() else {
        return false;
    };
    viewport.sync_r5_from_retained(retained)
}

pub fn configure_viewport_role_routing(
    viewport: &ViewportBridge,
    role: ViewportRole,
    scene_domain_id: u64,
) {
    viewport.set_viewport_role(role);
    viewport.set_scene_domain_id(scene_domain_id);
}

#[must_use]
pub fn register_viewport_role_in_world_state(
    viewport: &ViewportBridge,
    world_state: &SharedWorldStatePool,
    device_raw: u64,
    role: ViewportRole,
    scene_domain_id: u64,
) -> ViewportRole {
    configure_viewport_role_routing(viewport, role, scene_domain_id);
    world_state.register_viewport(device_raw, scene_domain_id, viewport.viewport_id(), role)
}

pub fn unregister_viewport_from_world_state(
    viewport: &ViewportBridge,
    world_state: &SharedWorldStatePool,
    device_raw: u64,
) -> Option<unbound_gpu::ViewportId> {
    world_state.unregister_viewport(device_raw, viewport.viewport_id())
}

#[must_use]
pub fn viewport_world_domain_diagnostics(
    viewport: &ViewportBridge,
    device_raw: u64,
) -> SharedWorldDomainDiagnostics {
    viewport
        .shared_world_state()
        .domain_diagnostics(device_raw, viewport.scene_domain_id())
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
fn format_fog_mode(mode: FogMode) -> String {
    match mode {
        FogMode::AnalyticOnly => "AnalyticOnly".to_owned(),
        FogMode::VolumetricOnly => "VolumetricOnly".to_owned(),
        FogMode::VolumetricWithDistantHeightFog { fog_far } => {
            format!("VolumetricWithDistantHeightFog({fog_far:.1}m)")
        }
    }
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
const fn format_ssgi_trace_mode(mode: SsgiTraceMode) -> &'static str {
    match mode {
        SsgiTraceMode::HiZ => "HiZ",
        SsgiTraceMode::LinearFallback => "LinearFallback",
    }
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
const fn format_gi_base_source(source: GiBaseSource) -> &'static str {
    match source {
        GiBaseSource::Ddgi => "DDGI",
        GiBaseSource::Sh9Probe => "SH9",
    }
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
const fn format_volumetric_fog_tier(tier: VolumetricFogTier) -> &'static str {
    match tier {
        VolumetricFogTier::LavapipeCi => "LavapipeCi",
        VolumetricFogTier::Preview => "Preview",
        VolumetricFogTier::Studio => "Studio",
        VolumetricFogTier::Ultra => "Ultra",
    }
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
const fn format_volumetric_cloud_quality(quality: VolumetricCloudQuality) -> &'static str {
    match quality {
        VolumetricCloudQuality::LavapipeCi => "LavapipeCi",
        VolumetricCloudQuality::Preview => "Preview",
        VolumetricCloudQuality::Studio => "Studio",
        VolumetricCloudQuality::Ultra => "Ultra",
    }
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
#[must_use]
pub fn build_viewport_r5_feature_snapshot(
    viewport: &ViewportBridge,
    device_raw: u64,
) -> unbound_engine_inspector::R5FeatureStateSnapshot {
    build_viewport_r5_feature_snapshot_with_pool(
        viewport,
        viewport.shared_world_state(),
        device_raw,
    )
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
#[must_use]
pub fn build_viewport_r5_feature_snapshot_with_pool(
    viewport: &ViewportBridge,
    world_state: &SharedWorldStatePool,
    device_raw: u64,
) -> unbound_engine_inspector::R5FeatureStateSnapshot {
    let r5 = viewport.r5_state();
    let assembly = viewport.r5_assembly_config();
    let scene_domain_id = viewport.scene_domain_id();
    let domain = world_state.domain_diagnostics(device_raw, scene_domain_id);
    let decal_cluster_enabled = r5.decal_cluster.as_ref().is_some_and(|cfg| cfg.enabled);

    unbound_engine_inspector::R5FeatureStateSnapshot {
        hiz_cull_enabled: r5.hiz_cull.as_ref().is_some_and(|cfg| cfg.enabled),
        hiz_cull_revision: r5.hiz_cull_revision,
        decal_cluster_enabled,
        decal_max_active: r5
            .decal_cluster
            .as_ref()
            .map_or(0, |cfg| cfg.max_active_decals),
        decal_cluster_revision: r5.decal_cluster_revision,
        ddgi_enabled: r5.ddgi.as_ref().is_some_and(|cfg| cfg.enabled),
        ddgi_cascade_count: r5.ddgi.as_ref().map_or(0, |cfg| cfg.cascades.len()),
        ddgi_revision: r5.ddgi_revision,
        ssgi_enabled: r5.ssgi.as_ref().is_some_and(|cfg| cfg.enabled),
        ssgi_trace_mode: r5
            .ssgi
            .as_ref()
            .map(|cfg| format_ssgi_trace_mode(cfg.trace_mode).to_owned()),
        ssgi_base_source: r5
            .ssgi
            .as_ref()
            .map(|cfg| format_gi_base_source(cfg.base_source).to_owned()),
        ssgi_ray_count: r5.ssgi.as_ref().map_or(0, |cfg| cfg.ray_count),
        ssgi_revision: r5.ssgi_revision,
        volumetric_fog_enabled: r5.volumetric_fog.as_ref().is_some_and(|cfg| cfg.enabled),
        volumetric_fog_tier: r5
            .volumetric_fog
            .as_ref()
            .map(|cfg| format_volumetric_fog_tier(cfg.tier).to_owned()),
        effective_fog_mode: format_fog_mode(r5.effective_fog_mode()),
        volumetric_fog_revision: r5.volumetric_fog_revision,
        volumetric_cloud_enabled: r5.volumetric_cloud.as_ref().is_some_and(|cfg| cfg.enabled),
        volumetric_cloud_quality: r5
            .volumetric_cloud
            .as_ref()
            .map(|cfg| format_volumetric_cloud_quality(cfg.quality).to_owned()),
        volumetric_cloud_revision: r5.volumetric_cloud_revision,
        compute_vfx_enabled: r5.compute_vfx.as_ref().is_some_and(|cfg| cfg.enabled),
        compute_vfx_max_particles: r5.compute_vfx.as_ref().map_or(0, |cfg| cfg.max_particles),
        compute_vfx_revision: r5.compute_vfx_revision,
        stencil_bit_table: unbound_engine_inspector::R5StencilBitTableSnapshot::from_state(
            assembly.stencil_bit_table_enabled,
            assembly.stencil_write_groups.len(),
            assembly.decal_receiver_mask.map(|mask| mask.raw()),
            decal_cluster_enabled,
        ),
        viewport_routing: unbound_engine_inspector::R5ViewportRoutingDiagnostics {
            viewport_id: viewport.viewport_id().raw(),
            viewport_role: viewport.viewport_role(),
            scene_domain_id,
            primary_viewport_id: domain.primary_viewport_id,
            registered_viewports: domain.registered_viewports,
            published_canvases: domain.published_canvases,
            last_publish_frame: domain.last_publish_frame,
            invalidation_count: domain.invalidation_count,
        },
    }
}

#[cfg(any(feature = "debug-overlay", feature = "editor"))]
pub fn sync_viewport_r5_to_debug_overlay(
    viewport: &ViewportBridge,
    device_raw: u64,
    overlay: &mut unbound_engine_inspector::DebugOverlayState,
) -> unbound_engine_inspector::R5RenderDiagnosticsSummary {
    overlay.sync_viewport_debug_panel(viewport.controller());
    overlay.set_r5_feature_state(build_viewport_r5_feature_snapshot(viewport, device_raw));
    overlay.r5_diagnostics_summary()
}

use glam::Mat4;
use unbound_engine_core::{
    Blake3Hasher, DeterministicHasher, DirtyDomain, EngineApp, Entity, GlobalTransform,
    PieParticipant, Plugin, Stage, SystemContext, Transform, World,
};

use crate::blend_tree::BlendSampleWeight;
use crate::event_track::{AnimEventPayload, AnimNotifyPhase};
use crate::graph_compiler::EmittedGraphEvent;
use crate::graph_runtime::AnimGraphRuntime;
use crate::mixer::{AnimationPlayer, FiredAnimationEvent, LayerBlendMode, PlaybackMode};
use crate::pose::{BoneSocketSet, SkeletonPose};
use crate::root_motion::{RootMotionConfig, RootMotionDelta};
use crate::skeleton::{BoundsMode, Skeleton};
use crate::state_machine::{AnimParamValue, AnimStateMachine, AnimStateNode};
use crate::tween::{MaterialTweenParams, TweenPlayer, TweenTarget, TweenValue};

#[derive(Debug, Clone, PartialEq)]
pub struct EntityAnimationEvent {
    pub entity: Entity,
    pub sim_tick: u64,
    pub layer_index: usize,
    pub clip_index: usize,
    pub event_id: String,
    pub payload: AnimEventPayload,
    pub phase: AnimNotifyPhase,
}

impl EntityAnimationEvent {
    #[must_use]
    pub fn from_fired(entity: Entity, sim_tick: u64, fired: FiredAnimationEvent) -> Self {
        Self {
            entity,
            sim_tick,
            layer_index: fired.layer_index,
            clip_index: fired.clip_index,
            event_id: fired.event_id,
            payload: fired.payload,
            phase: fired.phase,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
struct AnimatedSkeletonPieSnapshot {
    player: AnimationPlayer,
    pose: SkeletonPose,
    sockets: BoneSocketSet,
    last_root_motion: RootMotionDelta,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnimatedSkeleton {
    pub skeleton: Skeleton,
    pub player: AnimationPlayer,
    pub pose: SkeletonPose,
    pub sockets: BoneSocketSet,
    pub bounds_mode: BoundsMode,
    pub root_motion_config: Option<RootMotionConfig>,
    pub last_root_motion: RootMotionDelta,
    pub state_machine: Option<AnimStateMachine>,
    pub state_machine_layer: usize,
    pub anim_graph: Option<AnimGraphRuntime>,
    pie_snapshot: Option<Box<AnimatedSkeletonPieSnapshot>>,
}

impl AnimatedSkeleton {
    #[must_use]
    pub fn new(skeleton: Skeleton, player: AnimationPlayer) -> Self {
        let pose = SkeletonPose::from_skeleton(&skeleton);
        Self {
            skeleton,
            player,
            pose,
            sockets: BoneSocketSet::new(),
            bounds_mode: BoundsMode::default(),
            root_motion_config: None,
            last_root_motion: RootMotionDelta::ZERO,
            state_machine: None,
            state_machine_layer: 0,
            anim_graph: None,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn with_root_motion(mut self, config: RootMotionConfig) -> Self {
        self.root_motion_config = Some(config);
        self
    }

    #[must_use]
    pub fn with_state_machine(mut self, state_machine: AnimStateMachine) -> Self {
        self.state_machine = Some(state_machine);
        self.state_machine_layer = 0;
        self
    }

    #[must_use]
    pub fn with_state_machine_on_layer(
        mut self,
        state_machine: AnimStateMachine,
        layer_index: usize,
    ) -> Self {
        self.state_machine = Some(state_machine);
        self.state_machine_layer = layer_index;
        self
    }

    #[must_use]
    pub const fn state_machine(&self) -> Option<&AnimStateMachine> {
        self.state_machine.as_ref()
    }

    pub const fn state_machine_mut(&mut self) -> Option<&mut AnimStateMachine> {
        self.state_machine.as_mut()
    }

    #[must_use]
    pub const fn state_machine_layer(&self) -> usize {
        self.state_machine_layer
    }

    pub fn set_state_machine(&mut self, state_machine: Option<AnimStateMachine>) {
        self.state_machine = state_machine;
    }

    pub const fn set_state_machine_layer(&mut self, layer_index: usize) {
        self.state_machine_layer = layer_index;
    }

    #[must_use]
    pub fn with_anim_graph(mut self, anim_graph: AnimGraphRuntime) -> Self {
        self.anim_graph = Some(anim_graph);
        self
    }

    #[must_use]
    pub const fn anim_graph(&self) -> Option<&AnimGraphRuntime> {
        self.anim_graph.as_ref()
    }

    pub const fn anim_graph_mut(&mut self) -> Option<&mut AnimGraphRuntime> {
        self.anim_graph.as_mut()
    }

    pub fn set_anim_graph(&mut self, anim_graph: Option<AnimGraphRuntime>) {
        self.anim_graph = anim_graph;
    }

    pub fn take_root_motion(&mut self) -> RootMotionDelta {
        let delta = self.last_root_motion;
        self.last_root_motion = RootMotionDelta::ZERO;
        delta
    }

    pub fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(AnimatedSkeletonPieSnapshot {
            player: self.player.clone(),
            pose: self.pose.clone(),
            sockets: self.sockets.clone(),
            last_root_motion: self.last_root_motion,
        }));
        if let Some(sm) = self.state_machine.as_mut() {
            sm.capture_pie_snapshot();
        }
        if let Some(graph) = self.anim_graph.as_mut() {
            graph.capture_pie_snapshot();
        }
    }

    pub fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.player = snapshot.player;
            self.pose = snapshot.pose;
            self.sockets = snapshot.sockets;
            self.last_root_motion = snapshot.last_root_motion;
        }
        if let Some(sm) = self.state_machine.as_mut() {
            sm.restore_pie_snapshot();
        }
        if let Some(graph) = self.anim_graph.as_mut() {
            graph.restore_pie_snapshot();
        }
    }

    pub fn reset_pie_state(&mut self) {
        let _ = self.reset_pie_state_with_events();
    }

    pub fn reset_pie_state_with_events(&mut self) -> Vec<FiredAnimationEvent> {
        let mut ended = self.player.reset_runtime_with_events();
        self.pose.reset_to_bind_pose(&self.skeleton, Mat4::IDENTITY);
        self.sockets.reset_runtime();
        let _ = self.sockets.update_all(&self.skeleton, &self.pose);
        self.last_root_motion = RootMotionDelta::ZERO;
        if let Some(sm) = self.state_machine.as_mut() {
            sm.reset_pie_state();
        }
        if let Some(graph) = self.anim_graph.as_mut() {
            ended.extend(graph.reset_pie_state_with_events(self.player.clips(), &self.skeleton));
        }
        ended
    }

    #[must_use]
    pub fn blake3_state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&self.pose.blake3_hash());
        hasher.write_bytes(&self.player.state_hash());
        for v in self.last_root_motion.delta_translation.to_array() {
            hasher.write_f32(v);
        }
        hasher.write_f32(self.last_root_motion.delta_yaw);
        for v in self.last_root_motion.delta_rotation.to_array() {
            hasher.write_f32(v);
        }
        hasher.write_u64(self.sockets.len() as u64);
        for (name, socket) in self.sockets.sockets() {
            hasher.write_str(name);
            match socket.resolved_bone_index() {
                Some(idx) => {
                    hasher.write_bool(true);
                    hasher.write_u64(idx as u64);
                }
                None => hasher.write_bool(false),
            }
            for val in socket.world_matrix().to_cols_array() {
                hasher.write_f32(val);
            }
        }
        hasher.write_u64(self.state_machine_layer as u64);
        match self.state_machine.as_ref() {
            Some(sm) => {
                hasher.write_bool(true);
                hasher.write_bytes(&sm.state_hash());
            }
            None => hasher.write_bool(false),
        }
        if let Some(graph) = self.anim_graph.as_ref() {
            hasher.write_bytes(b"ANGP");
            hasher.write_bytes(&graph.blake3_state_hash());
        }
        hasher.finalize()
    }
}

impl PieParticipant for AnimatedSkeleton {
    fn participant_name(&self) -> &'static str {
        "animated_skeleton"
    }

    fn capture_pie_snapshot(&mut self) {
        Self::capture_pie_snapshot(self);
    }

    fn reset_pie_state(&mut self) {
        Self::reset_pie_state(self);
    }

    fn restore_pie_snapshot(&mut self) {
        Self::restore_pie_snapshot(self);
    }

    fn state_hash(&self) -> [u8; 32] {
        self.blake3_state_hash()
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AnimationPlugin;

impl Plugin for AnimationPlugin {
    fn name(&self) -> &'static str {
        "unbound_engine_animation"
    }

    fn build(&self, app: &mut EngineApp) {
        app.register_event::<EntityAnimationEvent>();
        app.add_system(
            Stage::FixedUpdate,
            "animation_fixed_step",
            animation_fixed_step_system,
        );
        app.add_system(
            Stage::Update,
            "animation_update_interpolate",
            animation_update_interpolate_system,
        );
    }
}

pub fn capture_animation_pie_snapshot(world: &mut World) {
    let anim_entities = world.query_entities_sorted::<&AnimatedSkeleton>();
    for entity in anim_entities {
        if let Ok(mut anim) = world.get_mut::<AnimatedSkeleton>(entity) {
            anim.capture_pie_snapshot();
        }
    }
}

pub fn restore_animation_pie_snapshot(world: &mut World) {
    let anim_entities = world.query_entities_sorted::<&AnimatedSkeleton>();
    for entity in anim_entities {
        if let Ok(mut anim) = world.get_mut::<AnimatedSkeleton>(entity) {
            anim.restore_pie_snapshot();
        }
    }
}

pub fn reset_animation_pie_state(world: &mut World) {
    let _ = reset_animation_pie_state_with_events(world, 0);
}

pub fn reset_animation_pie_state_with_events(
    world: &mut World,
    sim_tick: u64,
) -> Vec<EntityAnimationEvent> {
    let mut ended_events = Vec::new();
    let anim_entities = world.query_entities_sorted::<&AnimatedSkeleton>();
    for entity in anim_entities {
        if let Ok(mut anim) = world.get_mut::<AnimatedSkeleton>(entity) {
            for ev in anim.reset_pie_state_with_events() {
                ended_events.push(EntityAnimationEvent::from_fired(entity, sim_tick, ev));
            }
        }
    }

    let tween_entities = world.query_entities_sorted::<&TweenPlayer>();
    for entity in tween_entities {
        if let Ok(mut tween_player) = world.get_mut::<TweenPlayer>(entity) {
            tween_player.reset_all();
        }
    }
    ended_events
}

#[must_use]
pub fn animation_runtime_state_hash(world: &World) -> u64 {
    let mut hasher = DeterministicHasher::new();

    let anim_entities = world.query_entities_sorted::<&AnimatedSkeleton>();
    hasher.write_u64(anim_entities.len() as u64);
    for entity in anim_entities {
        hasher.write_u64(entity.to_bits().get());
        if let Ok(anim) = world.get::<AnimatedSkeleton>(entity) {
            hasher.write_u64(anim.pose.state_hash());
            hasher.write_u64(anim.player.layers().len() as u64);
            for layer in anim.player.layers() {
                hasher.write_f32(layer.weight);
                hasher.write_u32(match layer.blend_mode {
                    LayerBlendMode::Override => 0,
                    LayerBlendMode::Additive => 1,
                });
                hasher.write_u64(layer.slots().len() as u64);
                for slot in layer.slots() {
                    hasher.write_u64(slot.clip_index as u64);
                    hasher.write_f32(slot.time);
                    hasher.write_f32(slot.weight);
                    hasher.write_u32(u32::from(slot.is_fading_out()));
                    let active_notifies = slot.event_cursor().active_notifies();
                    hasher.write_u64(active_notifies.len() as u64);
                    for &notify_id in active_notifies {
                        hasher.write_u64(notify_id);
                    }
                }
            }
            hasher.write_vec3(anim.last_root_motion.delta_translation);
            hasher.write_f32(anim.last_root_motion.delta_yaw);
            hasher.write_u64(anim.sockets.len() as u64);
            for (name, socket) in anim.sockets.sockets() {
                hasher.write_u64(name.len() as u64);
                hasher.write_bytes(name.as_bytes());
                for val in socket.world_matrix().to_cols_array() {
                    hasher.write_f32(val);
                }
            }
            if let Some(sm) = anim.state_machine.as_ref().filter(|sm| !sm.is_empty()) {
                hasher.write_u64(anim.state_machine_layer as u64);
                hasher.write_bytes(&sm.state_hash());
            }
            if let Some(graph) = anim.anim_graph.as_ref() {
                hasher.write_bytes(b"ANGP");
                hasher.write_bytes(&graph.blake3_state_hash());
            }
        }
    }

    let tween_entities = world.query_entities_sorted::<&TweenPlayer>();
    hasher.write_u64(tween_entities.len() as u64);
    for entity in tween_entities {
        hasher.write_u64(entity.to_bits().get());
        if let Ok(tween_player) = world.get::<TweenPlayer>(entity) {
            hasher.write_u64(tween_player.tweens().len() as u64);
            for tween in tween_player.tweens() {
                hasher.write_f32(tween.progress());
                hasher.write_u32(u32::from(tween.is_finished()));
            }
        }
    }

    hasher.finish()
}

fn resolve_state_node_playback(
    sm: &AnimStateMachine,
    node: &AnimStateNode,
    blend_weights: &mut Vec<BlendSampleWeight>,
) -> (usize, PlaybackMode, f32) {
    let mode = if node.looping {
        PlaybackMode::Loop
    } else {
        PlaybackMode::OnceClamp
    };
    if let Some((param_name, space)) = &node.blend_space {
        let param_value = sm
            .param(param_name)
            .and_then(AnimParamValue::as_float)
            .unwrap_or(0.0);
        space.evaluate_weights_into(param_value, blend_weights);
        if let Some(best) = blend_weights.iter().max_by(|a, b| {
            a.weight
                .total_cmp(&b.weight)
                .then_with(|| b.clip_index.cmp(&a.clip_index))
        }) {
            return (best.clip_index, mode, best.speed * node.speed);
        }
    }
    (node.clip_index, mode, node.speed)
}

fn emit_state_node_events(
    player: &mut AnimationPlayer,
    layer_index: usize,
    clip_index: usize,
    events: &[(String, AnimEventPayload)],
) {
    for (event_id, payload) in events {
        player.push_layer_event(
            layer_index,
            FiredAnimationEvent {
                layer_index,
                clip_index,
                event_id: event_id.clone(),
                payload: payload.clone(),
                phase: AnimNotifyPhase::Instant,
            },
        );
    }
}

#[derive(Debug, Default)]
struct AnimationSystemScratch {
    tween_entities: Vec<Entity>,
    anim_entities: Vec<Entity>,
    layer_weight_updates: Vec<(usize, f32)>,
    pending_events: Vec<FiredAnimationEvent>,
    graph_state_events: Vec<EmittedGraphEvent>,
    blend_weights: Vec<BlendSampleWeight>,
}

fn step_state_machine_into_player(
    sm: &mut AnimStateMachine,
    layer_index: usize,
    dt: f32,
    player: &mut AnimationPlayer,
    blend_weights: &mut Vec<BlendSampleWeight>,
) {
    if sm.is_empty() {
        return;
    }
    let layer_has_slots = player
        .layers()
        .get(layer_index)
        .is_some_and(|layer| !layer.slots().is_empty());
    if !layer_has_slots && let Some(current_node) = sm.current_node() {
        let (clip_index, mode, speed) =
            resolve_state_node_playback(sm, current_node, blend_weights);
        let _ = player.play(layer_index, clip_index, mode, speed);
        emit_state_node_events(player, layer_index, clip_index, &current_node.enter_events);
    }

    if let Some(transition) = sm.step(dt) {
        if let Some(from_node) = sm.node(&transition.from) {
            let (from_clip, _, _) = resolve_state_node_playback(sm, from_node, blend_weights);
            emit_state_node_events(player, layer_index, from_clip, &from_node.exit_events);
        }
        if let Some(target_node) = sm.node(&transition.to) {
            let (clip_index, mode, speed) =
                resolve_state_node_playback(sm, target_node, blend_weights);
            let _ = player.crossfade(layer_index, clip_index, transition.duration, mode, speed);
            emit_state_node_events(player, layer_index, clip_index, &target_node.enter_events);
        }
    }
}

fn resolve_entity_world_matrix(world: &World, entity: Entity) -> Mat4 {
    if let Ok(global) = world.get::<GlobalTransform>(entity) {
        return global.matrix();
    }
    if let Ok(local) = world.get::<Transform>(entity) {
        return local.to_matrix();
    }
    Mat4::IDENTITY
}

pub fn animation_fixed_step_system(ctx: &mut SystemContext<'_>) {
    let dt = ctx.time.fixed_dt;
    let tick = ctx.time.tick;
    let scratch = ctx
        .resources
        .get_or_insert_default::<AnimationSystemScratch>();

    scratch.tween_entities.clear();
    let tween_entities = ctx.world.query_entities_cached::<&TweenPlayer>();
    scratch.tween_entities.extend_from_slice(tween_entities);

    for &entity in &scratch.tween_entities {
        scratch.layer_weight_updates.clear();
        let mut transform_changed = false;
        let mut material_changed = false;

        if let Ok(mut player) = ctx.world.get_mut::<TweenPlayer>(entity) {
            player.advance_all(dt);
            for tween in player.tweens() {
                if let (TweenTarget::LayerWeight(layer_idx), TweenValue::Scalar(weight)) =
                    (tween.target(), tween.current_value())
                {
                    scratch.layer_weight_updates.push((layer_idx, weight));
                }
            }
        }

        if let Ok(player) = ctx.world.get::<TweenPlayer>(entity) {
            if let Ok(mut transform) = ctx.world.get_mut::<Transform>(entity) {
                transform_changed = player.apply_to_transform(&mut transform);
            }
            if let Ok(mut material) = ctx.world.get_mut::<MaterialTweenParams>(entity) {
                material_changed = player.apply_to_material(&mut material);
            }
        }

        if !scratch.layer_weight_updates.is_empty()
            && let Ok(mut anim) = ctx.world.get_mut::<AnimatedSkeleton>(entity)
        {
            for &(layer_idx, weight) in &scratch.layer_weight_updates {
                let _ = anim.player.set_layer_weight(layer_idx, weight);
            }
            ctx.dirty.mark(DirtyDomain::Animation, entity);
        }

        if transform_changed {
            ctx.dirty.mark(DirtyDomain::Transform, entity);
        }
        if material_changed {
            ctx.dirty.mark(DirtyDomain::Animation, entity);
        }
    }

    scratch.anim_entities.clear();
    let anim_entities = ctx.world.query_entities_cached::<&AnimatedSkeleton>();
    scratch.anim_entities.extend_from_slice(anim_entities);

    for &entity in &scratch.anim_entities {
        let root_world = resolve_entity_world_matrix(ctx.world, entity);
        scratch.pending_events.clear();

        if let Ok(mut anim) = ctx.world.get_mut::<AnimatedSkeleton>(entity) {
            let AnimatedSkeleton {
                skeleton,
                player,
                pose,
                sockets,
                root_motion_config,
                last_root_motion,
                state_machine,
                state_machine_layer,
                anim_graph,
                ..
            } = &mut *anim;

            if let Some(graph) = anim_graph.as_mut() {
                let summary = graph.step_fixed_into(
                    skeleton,
                    player.clips(),
                    dt,
                    root_world,
                    *root_motion_config,
                    &mut scratch.pending_events,
                    &mut scratch.graph_state_events,
                );
                let _ = pose.commit_fixed_local_poses(skeleton, graph.pose().local_poses());
                pose.evaluate(skeleton, root_world);
                *last_root_motion = summary.root_motion;
            } else {
                if let Some(sm) = state_machine.as_mut() {
                    step_state_machine_into_player(
                        sm,
                        *state_machine_layer,
                        dt,
                        player,
                        &mut scratch.blend_weights,
                    );
                }

                if let Ok(rm_delta) = player.step_fixed_into(
                    dt,
                    skeleton,
                    pose,
                    root_world,
                    *root_motion_config,
                    &mut scratch.pending_events,
                ) {
                    *last_root_motion = rm_delta;
                }
            }
            let _ = sockets.update_all(skeleton, pose);
        }

        for ev in scratch.pending_events.drain(..) {
            ctx.events
                .send(EntityAnimationEvent::from_fired(entity, tick, ev));
        }
        ctx.dirty.mark(DirtyDomain::Animation, entity);
    }
}

pub fn animation_update_interpolate_system(ctx: &mut SystemContext<'_>) {
    let alpha = ctx.time.alpha;
    let scratch = ctx
        .resources
        .get_or_insert_default::<AnimationSystemScratch>();
    scratch.anim_entities.clear();
    let anim_entities = ctx.world.query_entities_cached::<&AnimatedSkeleton>();
    scratch.anim_entities.extend_from_slice(anim_entities);

    for &entity in &scratch.anim_entities {
        let root_world = resolve_entity_world_matrix(ctx.world, entity);
        if let Ok(mut anim) = ctx.world.get_mut::<AnimatedSkeleton>(entity) {
            let AnimatedSkeleton {
                skeleton,
                player,
                pose,
                sockets,
                ..
            } = &mut *anim;

            player.update_interpolated(skeleton, pose, alpha, root_world);
            let _ = sockets.update_all(skeleton, pose);
        }
    }
}

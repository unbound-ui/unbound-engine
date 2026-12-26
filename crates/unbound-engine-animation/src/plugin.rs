use glam::Mat4;
use unbound_engine_core::{
    DeterministicHasher, DirtyDomain, EngineApp, Entity, GlobalTransform, Plugin, Stage,
    SystemContext, Transform, World,
};

use crate::event_track::{AnimEventPayload, AnimNotifyPhase};
use crate::mixer::{AnimationPlayer, FiredAnimationEvent, LayerBlendMode};
use crate::pose::{BoneSocketSet, SkeletonPose};
use crate::root_motion::{RootMotionConfig, RootMotionDelta};
use crate::skeleton::{BoundsMode, Skeleton};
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
pub struct AnimatedSkeleton {
    pub skeleton: Skeleton,
    pub player: AnimationPlayer,
    pub pose: SkeletonPose,
    pub sockets: BoneSocketSet,
    pub bounds_mode: BoundsMode,
    pub root_motion_config: Option<RootMotionConfig>,
    pub last_root_motion: RootMotionDelta,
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
        }
    }

    #[must_use]
    pub const fn with_root_motion(mut self, config: RootMotionConfig) -> Self {
        self.root_motion_config = Some(config);
        self
    }

    pub fn take_root_motion(&mut self) -> RootMotionDelta {
        let delta = self.last_root_motion;
        self.last_root_motion = RootMotionDelta::ZERO;
        delta
    }

    pub fn reset_pie_state(&mut self) {
        let _ = self.reset_pie_state_with_events();
    }

    pub fn reset_pie_state_with_events(&mut self) -> Vec<FiredAnimationEvent> {
        let ended = self.player.reset_runtime_with_events();
        self.pose.reset_to_bind_pose(&self.skeleton, Mat4::IDENTITY);
        self.sockets.reset_runtime();
        let _ = self.sockets.update_all(&self.skeleton, &self.pose);
        self.last_root_motion = RootMotionDelta::ZERO;
        ended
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

fn resolve_entity_world_matrix(ctx: &SystemContext<'_>, entity: Entity) -> Mat4 {
    if let Ok(global) = ctx.world.get::<GlobalTransform>(entity) {
        return global.matrix();
    }
    if let Ok(local) = ctx.world.get::<Transform>(entity) {
        return local.to_matrix();
    }
    Mat4::IDENTITY
}

pub fn animation_fixed_step_system(ctx: &mut SystemContext<'_>) {
    let dt = ctx.time.fixed_dt;
    let tick = ctx.time.tick;

    let tween_entities = ctx.world.query_entities_sorted::<&TweenPlayer>();
    for entity in tween_entities {
        let mut layer_weight_updates: Vec<(usize, f32)> = Vec::new();
        let mut transform_changed = false;
        let mut material_changed = false;

        if let Ok(mut player) = ctx.world.get_mut::<TweenPlayer>(entity) {
            player.advance_all(dt);
            for tween in player.tweens() {
                if let (TweenTarget::LayerWeight(layer_idx), TweenValue::Scalar(weight)) =
                    (tween.target(), tween.current_value())
                {
                    layer_weight_updates.push((layer_idx, weight));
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

        if !layer_weight_updates.is_empty()
            && let Ok(mut anim) = ctx.world.get_mut::<AnimatedSkeleton>(entity)
        {
            for (layer_idx, weight) in layer_weight_updates {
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

    let anim_entities = ctx.world.query_entities_sorted::<&AnimatedSkeleton>();
    for entity in anim_entities {
        let root_world = resolve_entity_world_matrix(ctx, entity);
        let mut pending_events = Vec::new();

        if let Ok(mut anim) = ctx.world.get_mut::<AnimatedSkeleton>(entity) {
            let AnimatedSkeleton {
                skeleton,
                player,
                pose,
                sockets,
                root_motion_config,
                last_root_motion,
                ..
            } = &mut *anim;

            if let Ok((fired, rm_delta)) = player.step_fixed_with_root_motion(
                dt,
                skeleton,
                pose,
                root_world,
                *root_motion_config,
            ) {
                pending_events = fired;
                *last_root_motion = rm_delta;
            }
            let _ = sockets.update_all(skeleton, pose);
        }

        for ev in pending_events {
            ctx.events
                .send(EntityAnimationEvent::from_fired(entity, tick, ev));
        }
        ctx.dirty.mark(DirtyDomain::Animation, entity);
    }
}

pub fn animation_update_interpolate_system(ctx: &mut SystemContext<'_>) {
    let alpha = ctx.time.alpha;
    let anim_entities = ctx.world.query_entities_sorted::<&AnimatedSkeleton>();

    for entity in anim_entities {
        let root_world = resolve_entity_world_matrix(ctx, entity);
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

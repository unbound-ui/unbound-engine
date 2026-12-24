//! ECS 四阶段主循环集成：`AnimatedSkeleton` 组件、`EntityAnimationEvent` 与 `AnimationPlugin`。

use glam::Mat4;
use unbound_engine_core::{
    DirtyDomain, EngineApp, Entity, GlobalTransform, Plugin, Stage, SystemContext, Transform,
};

use crate::mixer::{AnimationPlayer, FiredAnimationEvent};
use crate::pose::{BoneSocketSet, SkeletonPose};
use crate::skeleton::{BoundsMode, Skeleton};
use crate::tween::{MaterialTweenParams, TweenPlayer, TweenTarget, TweenValue};

/// 带实体与仿真 Tick 标识的确定性动画事件，在 `FixedUpdate` 阶段写入 `EventRegistry`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityAnimationEvent {
    /// 触发事件的实体。
    pub entity: Entity,
    /// 触发时的固定仿真 Tick。
    pub sim_tick: u64,
    /// 触发该事件的动画层索引。
    pub layer_index: usize,
    /// 触发该事件的剪辑索引。
    pub clip_index: usize,
    /// 英文事件标识符。
    pub event_id: String,
}

impl EntityAnimationEvent {
    /// 由层事件与实体/Tick 上下文构造实体级动画事件。
    #[must_use]
    pub fn from_fired(entity: Entity, sim_tick: u64, fired: FiredAnimationEvent) -> Self {
        Self {
            entity,
            sim_tick,
            layer_index: fired.layer_index,
            clip_index: fired.clip_index,
            event_id: fired.event_id,
        }
    }
}

/// 挂载到实体上的骨骼动画聚合组件，避免将整棵骨骼树展开为海量 ECS 实体。
#[derive(Debug, Clone, PartialEq)]
pub struct AnimatedSkeleton {
    /// 静态骨骼层级与 IBM 定义。
    pub skeleton: Skeleton,
    /// 分层播放器（Crossfade + Bone Mask）。
    pub player: AnimationPlayer,
    /// 紧凑姿态缓冲（局部/模型/世界/蒙皮/法线矩阵）。
    pub pose: SkeletonPose,
    /// 命名骨骼挂点集合。
    pub sockets: BoneSocketSet,
    /// 视锥剔除包围盒模式（供下游 GPU 蒙皮桥接使用）。
    pub bounds_mode: BoundsMode,
}

impl AnimatedSkeleton {
    /// 基于骨骼与播放器构造组件，自动初始化 bind pose 姿态。
    #[must_use]
    pub fn new(skeleton: Skeleton, player: AnimationPlayer) -> Self {
        let pose = SkeletonPose::from_skeleton(&skeleton);
        Self {
            skeleton,
            player,
            pose,
            sockets: BoneSocketSet::new(),
            bounds_mode: BoundsMode::default(),
        }
    }
}

/// 动画子系统插件：向 `EngineApp` 注册 `FixedUpdate` 确定性步进与 `Update` 插值系统。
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

/// 解析实体当前世界矩阵（优先 `GlobalTransform`，其次 `Transform`，否则单位矩阵）。
fn resolve_entity_world_matrix(ctx: &SystemContext<'_>, entity: Entity) -> Mat4 {
    if let Ok(global) = ctx.world.get::<GlobalTransform>(entity) {
        return global.matrix();
    }
    if let Ok(local) = ctx.world.get::<Transform>(entity) {
        return local.to_matrix();
    }
    Mat4::IDENTITY
}

/// `FixedUpdate` 确定性动画步进系统：推进补间、推进分层播放器、更新挂点并派发事件。
pub fn animation_fixed_step_system(ctx: &mut SystemContext<'_>) {
    let dt = ctx.time.fixed_dt;
    let tick = ctx.time.tick;

    // 1. 按实体 ID 升序确定性推进全部补间组件，并应用至 Transform / MaterialTweenParams / 动画层权重。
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

    // 2. 按实体 ID 升序确定性推进全部骨骼动画组件并更新 BoneSocket。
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
                ..
            } = &mut *anim;

            if let Ok(fired) = player.step_fixed(dt, skeleton, pose, root_world) {
                pending_events = fired;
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

/// `Update` 阶段高刷插值系统：按 `time.alpha` 同源插值骨骼姿态并同步刷新 `BoneSocket`。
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

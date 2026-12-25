//! ECS 四阶段主循环集成：`AnimatedSkeleton` 组件、`EntityAnimationEvent`、Root Motion 同步与 PIE 复位。

use glam::Mat4;
use unbound_engine_core::{
    DeterministicHasher, DirtyDomain, EngineApp, Entity, GlobalTransform, Plugin, Stage,
    SystemContext, Transform, World,
};

use crate::mixer::{AnimationPlayer, FiredAnimationEvent, LayerBlendMode};
use crate::pose::{BoneSocketSet, SkeletonPose};
use crate::root_motion::{RootMotionConfig, RootMotionDelta};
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
    /// 可选 Root Motion 提取配置（开启后自动归零模型根水平位移/偏航并输出局部增量）。
    pub root_motion_config: Option<RootMotionConfig>,
    /// 最近一次 `FixedUpdate` 提取出的单帧局部 Root Motion 增量（可直接旋至世界系喂给 KCC）。
    pub last_root_motion: RootMotionDelta,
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
            root_motion_config: None,
            last_root_motion: RootMotionDelta::ZERO,
        }
    }

    /// 启用指定配置的 Root Motion 确定性提取。
    #[must_use]
    pub const fn with_root_motion(mut self, config: RootMotionConfig) -> Self {
        self.root_motion_config = Some(config);
        self
    }

    /// 取出并清零最近一帧提取的局部 Root Motion 增量（供组合层消费喂给 KCC）。
    pub fn take_root_motion(&mut self) -> RootMotionDelta {
        let delta = self.last_root_motion;
        self.last_root_motion = RootMotionDelta::ZERO;
        delta
    }

    /// 清零该实体的动画运行态（播放槽位、姿态缓冲、挂点缓存与 Root Motion 残留），
    /// 保留静态骨骼、剪辑库、层配置与挂点定义，供 PIE 退出或回滚调用。
    pub fn reset_pie_state(&mut self) {
        self.player.reset_runtime();
        self.pose.reset_to_bind_pose(&self.skeleton, Mat4::IDENTITY);
        self.sockets.reset_runtime();
        let _ = self.sockets.update_all(&self.skeleton, &self.pose);
        self.last_root_motion = RootMotionDelta::ZERO;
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

/// 清零 `World` 内全部动画与补间组件的运行态，防止 PIE 试玩态向编辑态泄漏状态。
pub fn reset_animation_pie_state(world: &mut World) {
    let anim_entities = world.query_entities_sorted::<&AnimatedSkeleton>();
    for entity in anim_entities {
        if let Ok(mut anim) = world.get_mut::<AnimatedSkeleton>(entity) {
            anim.reset_pie_state();
        }
    }

    let tween_entities = world.query_entities_sorted::<&TweenPlayer>();
    for entity in tween_entities {
        if let Ok(mut tween_player) = world.get_mut::<TweenPlayer>(entity) {
            tween_player.reset_all();
        }
    }
}

/// 计算 `World` 内全部动画子系统运行态的确定性哈希（供 PIE 一致性校验与无头回放诊断）。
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

/// `FixedUpdate` 确定性动画步进系统：推进补间、推进分层播放器、提取 Root Motion、同帧更新挂点并派发事件。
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

    // 2. 按实体 ID 升序确定性推进全部骨骼动画组件、提取 Root Motion 并在同一 tick 同步更新 BoneSocket。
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

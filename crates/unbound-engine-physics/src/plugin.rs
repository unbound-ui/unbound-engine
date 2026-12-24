//! 物理子系统 `EngineApp` 插件接入（固定步长 `Stage::FixedUpdate`）。

use crate::kcc::{KccConfig, KccInput, KccState};
use crate::types::{CollisionEvent, PhysicsConfig, SensorEvent};
use crate::world::PhysicsWorld;
use unbound_engine_core::{EngineApp, Plugin, Stage, SystemContext};

/// 物理子系统插件：将 `PhysicsWorld` 注册至 `EngineApp` 并在 `FixedUpdate` 阶段推进仿真。
#[derive(Debug, Default, Clone)]
pub struct PhysicsPlugin {
    /// 物理世界初始化配置。
    pub config: PhysicsConfig,
}

impl PhysicsPlugin {
    /// 使用指定配置构造物理插件。
    #[must_use]
    pub const fn new(config: PhysicsConfig) -> Self {
        Self { config }
    }
}

impl Plugin for PhysicsPlugin {
    fn name(&self) -> &'static str {
        "unbound_engine_physics"
    }

    fn build(&self, app: &mut EngineApp) {
        app.insert_resource(PhysicsWorld::new(self.config.clone()));
        app.register_event::<CollisionEvent>();
        app.register_event::<SensorEvent>();
        app.add_system_with_order(
            Stage::FixedUpdate,
            0,
            "physics_fixed_step",
            physics_fixed_step,
        );
    }
}

/// `Stage::FixedUpdate` 固定步长物理系统。
///
/// 严格执行 4 步单向管线：
/// 1. 按确定性 `Entity` 顺序对账 ECS 增删改、清理孤儿句柄并推入外力；
/// 2. 驱动所有挂载 `KccConfig` + `KccInput` + `KccState` 的运动学角色；
/// 3. 以 `ctx.time.fixed_dt` 执行一次物理求解并收集有序事件；
/// 4. 单向回写动态/运动学刚体位姿至 `Transform` 并派发碰撞与触发器事件。
pub fn physics_fixed_step(ctx: &mut SystemContext<'_>) {
    let dt = ctx.time.fixed_dt;
    let Some(physics) = ctx.resources.get_mut::<PhysicsWorld>() else {
        return;
    };

    // 第 1 步：对账增删与同步运动学/外力命令。
    physics.sync_from_ecs(ctx.world, ctx.dirty);

    // 第 2 步：按确定性 Entity 顺序驱动运动学角色控制器（KCC）。
    let kcc_entities = ctx
        .world
        .query_entities_sorted::<(&KccConfig, &KccInput, &KccState)>();
    for entity in kcc_entities {
        let config = match ctx.world.get::<KccConfig>(entity) {
            Ok(c) => (*c).clone(),
            Err(_) => continue,
        };
        let input = match ctx.world.get::<KccInput>(entity) {
            Ok(i) => *i,
            Err(_) => continue,
        };
        let mut state = match ctx.world.get::<KccState>(entity) {
            Ok(s) => (*s).clone(),
            Err(_) => continue,
        };

        if physics
            .move_character(
                entity,
                &config,
                &mut state,
                input.desired_translation,
                input.jump_pressed,
                dt,
            )
            .is_ok()
        {
            if let Ok(mut world_state) = ctx.world.get_mut::<KccState>(entity) {
                *world_state = state;
            }
            if let Ok(mut world_input) = ctx.world.get_mut::<KccInput>(entity) {
                world_input.jump_pressed = false;
            }
        }
    }

    // 第 3 步：固定步长推进物理管线。
    let events = physics.step(dt);

    // 第 4 步：单向回写 Transform 与派发有序事件。
    physics.sync_to_ecs(ctx.world, ctx.dirty);
    PhysicsWorld::dispatch_events(events, ctx.events);
}

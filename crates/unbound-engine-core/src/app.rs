//! 四阶段固定步长主循环（`Init -> FixedUpdate -> Update -> RenderExtract`）与极简插件外壳。

use std::collections::BTreeMap;

use crate::dirty::DirtySet;
use crate::ecs::World;
use crate::events::{EventOverflowPolicy, EventRegistry};
use crate::resources::Resources;
use crate::time::{FixedTimestepClock, TimeContext};

/// 引擎主循环四个严格有序的调度阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    /// 初始化阶段：在首次运行前执行一次。
    Init,
    /// 固定步长仿真阶段：确定性玩法、物理、导航与状态推进仅允许在此阶段执行。
    FixedUpdate,
    /// 每帧表现阶段：非确定性表现插值、镜头平滑与暂停态 UI 动画在此阶段执行。
    Update,
    /// 渲染提取阶段：读取插值因子 `alpha` 并向渲染层输出只读快照。
    RenderExtract,
}

/// 传递给每个系统的统一可变上下文。
pub struct SystemContext<'a> {
    /// ECS 世界容器。
    pub world: &'a mut World,
    /// 全局类型安全资源容器。
    pub resources: &'a mut Resources,
    /// 双缓冲类型化事件注册表。
    pub events: &'a mut EventRegistry,
    /// 按域变更追踪脏实体集合。
    pub dirty: &'a mut DirtySet,
    /// 当前帧/仿真步只读时间上下文。
    pub time: TimeContext,
}

/// 可注册到调度阶段的确定性系统抽象。
pub trait System: Send + Sync {
    /// 返回系统名称（用于调试日志与性能剖析）。
    fn name(&self) -> &'static str;

    /// 执行一次系统逻辑。
    fn run(&mut self, ctx: &mut SystemContext<'_>);
}

struct FnSystem<F> {
    name: &'static str,
    func: F,
}

impl<F> System for FnSystem<F>
where
    F: FnMut(&mut SystemContext<'_>) + Send + Sync,
{
    fn name(&self) -> &'static str {
        self.name
    }

    fn run(&mut self, ctx: &mut SystemContext<'_>) {
        (self.func)(ctx);
    }
}

struct RegisteredSystem {
    order: i32,
    sequence: usize,
    system: Box<dyn System>,
}

/// 子系统模块化装配插件契约。
pub trait Plugin {
    /// 返回插件名称。
    fn name(&self) -> &'static str;

    /// 将资源、事件与阶段系统注册到 [`EngineApp`] 中。
    fn build(&self, app: &mut EngineApp);
}

/// 单帧主循环推进结果摘要。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FrameReport {
    /// 本帧实际执行的 `FixedUpdate` 次数。
    pub fixed_steps: u32,
    /// 帧末用于渲染插值的归一化因子（`[0.0, 1.0]`）。
    pub alpha: f32,
    /// 帧末累计固定仿真 Tick 数。
    pub tick: u64,
    /// 累计已完成的渲染帧总数。
    pub frame_count: u64,
}

/// 极简纯 CPU 引擎应用外壳与四阶段固定步长调度器。
pub struct EngineApp {
    world: World,
    resources: Resources,
    events: EventRegistry,
    dirty: DirtySet,
    clock: FixedTimestepClock,
    stages: BTreeMap<Stage, Vec<RegisteredSystem>>,
    next_sequence: usize,
    initialized: bool,
    frame_count: u64,
}

impl Default for EngineApp {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineApp {
    /// 创建采用默认固定步长（`1/60s`、`max_frame_dt = 0.1s`）的引擎应用外壳。
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(FixedTimestepClock::default())
    }

    /// 以指定固定时间步时钟创建引擎应用外壳。
    #[must_use]
    pub fn with_clock(clock: FixedTimestepClock) -> Self {
        Self {
            world: World::new(),
            resources: Resources::new(),
            events: EventRegistry::new(),
            dirty: DirtySet::new(),
            clock,
            stages: BTreeMap::new(),
            next_sequence: 0,
            initialized: false,
            frame_count: 0,
        }
    }

    /// 安装一个插件模块。
    pub fn add_plugin(&mut self, plugin: impl Plugin) -> &mut Self {
        plugin.build(self);
        self
    }

    /// 向全局资源容器写入资源。
    pub fn insert_resource<T: Send + Sync + 'static>(&mut self, resource: T) -> &mut Self {
        let _ = self.resources.insert(resource);
        self
    }

    /// 显式注册一种类型化双缓冲事件通道。
    pub fn register_event<T: Send + Sync + 'static>(&mut self) -> &mut Self {
        self.events.register::<T>();
        self
    }

    /// 显式注册或更新指定事件通道的容量上限与背压溢出策略。
    pub fn register_event_with_policy<T: Send + Sync + 'static>(
        &mut self,
        max_capacity: Option<usize>,
        policy: EventOverflowPolicy,
    ) -> &mut Self {
        self.events.register_with_policy::<T>(max_capacity, policy);
        self
    }

    /// 统一复位应用外壳中的瞬态事件总线（含遥测）与脏实体集合（供 PIE 退出回滚调用）。
    pub fn reset_pie_transient_state(&mut self) {
        self.events.reset_all_pie();
        self.dirty.clear_all();
    }

    /// 以默认优先级（`0`）向指定阶段注册闭包系统。
    pub fn add_system<F>(&mut self, stage: Stage, name: &'static str, func: F) -> &mut Self
    where
        F: FnMut(&mut SystemContext<'_>) + Send + Sync + 'static,
    {
        self.add_system_with_order(stage, 0, name, func)
    }

    /// 以显式优先级 `order`（升序执行，同优先级按注册先后确定性执行）注册闭包系统。
    pub fn add_system_with_order<F>(
        &mut self,
        stage: Stage,
        order: i32,
        name: &'static str,
        func: F,
    ) -> &mut Self
    where
        F: FnMut(&mut SystemContext<'_>) + Send + Sync + 'static,
    {
        self.add_boxed_system(stage, order, Box::new(FnSystem { name, func }))
    }

    /// 注册实现了 [`System`] 契约的具名系统对象。
    pub fn add_boxed_system(
        &mut self,
        stage: Stage,
        order: i32,
        system: Box<dyn System>,
    ) -> &mut Self {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        let list = self.stages.entry(stage).or_default();
        list.push(RegisteredSystem {
            order,
            sequence,
            system,
        });
        list.sort_by_key(|item| (item.order, item.sequence));
        self
    }

    /// 显式触发一次 `Init` 阶段（若已初始化则幂等跳过）。
    pub fn initialize(&mut self) {
        if self.initialized {
            return;
        }
        self.initialized = true;
        let time = TimeContext {
            fixed_dt: self.clock.fixed_dt(),
            frame_dt: 0.0,
            unscaled_dt: 0.0,
            alpha: 0.0,
            tick: self.clock.step_count(),
            is_first_fixed_tick_in_frame: false,
            fixed_steps_this_frame: 0,
        };
        self.run_stage(Stage::Init, time);
    }

    /// 推进一帧完整主循环：`Init`（首次）-> `FixedUpdate`（0..N 次）-> `Update` -> `RenderExtract`，
    /// 并在帧末自动翻转双缓冲事件队列。
    pub fn step_frame(&mut self, delta_seconds: f32) -> FrameReport {
        self.initialize();

        let clamped_unscaled = if delta_seconds.is_finite() && delta_seconds > 0.0 {
            delta_seconds.min(self.clock.max_frame_dt())
        } else {
            0.0
        };
        let scaled_dt = (clamped_unscaled * self.clock.time_scale()).min(self.clock.max_frame_dt());

        let tick_before = self.clock.step_count();
        let fixed_steps = self.clock.advance(delta_seconds);
        let alpha = self.clock.alpha();

        for step_idx in 0..fixed_steps {
            let current_tick = tick_before.saturating_add(u64::from(step_idx) + 1);
            let time = TimeContext {
                fixed_dt: self.clock.fixed_dt(),
                frame_dt: scaled_dt,
                unscaled_dt: clamped_unscaled,
                alpha,
                tick: current_tick,
                is_first_fixed_tick_in_frame: step_idx == 0,
                fixed_steps_this_frame: fixed_steps,
            };
            self.run_stage(Stage::FixedUpdate, time);
        }

        let post_time = TimeContext {
            fixed_dt: self.clock.fixed_dt(),
            frame_dt: scaled_dt,
            unscaled_dt: clamped_unscaled,
            alpha,
            tick: self.clock.step_count(),
            is_first_fixed_tick_in_frame: false,
            fixed_steps_this_frame: fixed_steps,
        };
        self.run_stage(Stage::Update, post_time);
        self.run_stage(Stage::RenderExtract, post_time);

        self.events.swap_all();
        self.frame_count = self.frame_count.saturating_add(1);

        FrameReport {
            fixed_steps,
            alpha,
            tick: self.clock.step_count(),
            frame_count: self.frame_count,
        }
    }

    /// 以纯确定性无头方式精确推进 `ticks` 个固定仿真步（每步完整执行一次 `FixedUpdate` -> `Update` -> `RenderExtract`）。
    pub fn step_fixed_ticks(&mut self, ticks: u32) {
        self.initialize();
        let fixed_dt = self.clock.fixed_dt();
        for _ in 0..ticks {
            self.clock.advance_one_fixed_step();
            let current_tick = self.clock.step_count();
            let fixed_time = TimeContext {
                fixed_dt,
                frame_dt: fixed_dt,
                unscaled_dt: fixed_dt,
                alpha: 0.0,
                tick: current_tick,
                is_first_fixed_tick_in_frame: true,
                fixed_steps_this_frame: 1,
            };
            self.run_stage(Stage::FixedUpdate, fixed_time);
            let post_time = TimeContext {
                is_first_fixed_tick_in_frame: false,
                ..fixed_time
            };
            self.run_stage(Stage::Update, post_time);
            self.run_stage(Stage::RenderExtract, post_time);
            self.events.swap_all();
            self.frame_count = self.frame_count.saturating_add(1);
        }
    }

    fn run_stage(&mut self, stage: Stage, time: TimeContext) {
        let Some(mut systems) = self.stages.remove(&stage) else {
            return;
        };
        for entry in &mut systems {
            let mut ctx = SystemContext {
                world: &mut self.world,
                resources: &mut self.resources,
                events: &mut self.events,
                dirty: &mut self.dirty,
                time,
            };
            entry.system.run(&mut ctx);
        }
        self.stages.insert(stage, systems);
    }

    /// 返回 ECS 世界只读引用。
    #[must_use]
    pub const fn world(&self) -> &World {
        &self.world
    }

    /// 返回 ECS 世界可变引用。
    #[must_use]
    pub fn world_mut(&mut self) -> &mut World {
        &mut self.world
    }

    /// 返回全局资源容器只读引用。
    #[must_use]
    pub const fn resources(&self) -> &Resources {
        &self.resources
    }

    /// 返回全局资源容器可变引用。
    #[must_use]
    pub fn resources_mut(&mut self) -> &mut Resources {
        &mut self.resources
    }

    /// 返回事件注册表只读引用。
    #[must_use]
    pub const fn events(&self) -> &EventRegistry {
        &self.events
    }

    /// 返回事件注册表可变引用。
    #[must_use]
    pub fn events_mut(&mut self) -> &mut EventRegistry {
        &mut self.events
    }

    /// 返回脏实体集合只读引用。
    #[must_use]
    pub const fn dirty(&self) -> &DirtySet {
        &self.dirty
    }

    /// 返回脏实体集合可变引用。
    #[must_use]
    pub fn dirty_mut(&mut self) -> &mut DirtySet {
        &mut self.dirty
    }

    /// 返回固定时间步时钟只读引用。
    #[must_use]
    pub const fn clock(&self) -> &FixedTimestepClock {
        &self.clock
    }

    /// 返回固定时间步时钟可变引用。
    #[must_use]
    pub fn clock_mut(&mut self) -> &mut FixedTimestepClock {
        &mut self.clock
    }

    /// 返回当前累计固定仿真 Tick 计数。
    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.clock.step_count()
    }

    /// 返回当前累计渲染帧计数。
    #[must_use]
    pub const fn frame_count(&self) -> u64 {
        self.frame_count
    }
}

#[cfg(test)]
mod tests {
    use super::{EngineApp, Plugin, Stage};

    #[derive(Default)]
    struct StageTrace(Vec<&'static str>);

    struct TracePlugin;

    impl Plugin for TracePlugin {
        fn name(&self) -> &'static str {
            "trace_plugin"
        }

        fn build(&self, app: &mut EngineApp) {
            app.insert_resource(StageTrace::default())
                .add_system(Stage::Init, "init", |ctx| {
                    ctx.resources
                        .get_mut::<StageTrace>()
                        .expect("trace")
                        .0
                        .push("init");
                })
                .add_system_with_order(Stage::FixedUpdate, 10, "fixed_late", |ctx| {
                    ctx.resources
                        .get_mut::<StageTrace>()
                        .expect("trace")
                        .0
                        .push("fixed_late");
                })
                .add_system_with_order(Stage::FixedUpdate, -10, "fixed_early", |ctx| {
                    ctx.resources
                        .get_mut::<StageTrace>()
                        .expect("trace")
                        .0
                        .push("fixed_early");
                })
                .add_system(Stage::Update, "update", |ctx| {
                    ctx.resources
                        .get_mut::<StageTrace>()
                        .expect("trace")
                        .0
                        .push("update");
                })
                .add_system(Stage::RenderExtract, "render_extract", |ctx| {
                    ctx.resources
                        .get_mut::<StageTrace>()
                        .expect("trace")
                        .0
                        .push("render_extract");
                });
        }
    }

    #[test]
    fn engine_app_executes_four_stages_in_strict_deterministic_order() {
        let mut app = EngineApp::new();
        app.add_plugin(TracePlugin);

        let report = app.step_frame(1.0 / 60.0);
        assert_eq!(report.fixed_steps, 1);
        assert_eq!(report.tick, 1);
        assert!(report.alpha >= 0.0 && report.alpha <= 1.0);

        let trace = &app.resources().get::<StageTrace>().expect("trace").0;
        assert_eq!(
            trace.as_slice(),
            &[
                "init",
                "fixed_early",
                "fixed_late",
                "update",
                "render_extract"
            ]
        );

        let second = app.step_frame(0.008);
        assert_eq!(second.fixed_steps, 0);
        assert!(second.alpha > 0.4);
        let trace2 = &app.resources().get::<StageTrace>().expect("trace").0;
        assert_eq!(
            trace2.as_slice(),
            &[
                "init",
                "fixed_early",
                "fixed_late",
                "update",
                "render_extract",
                "update",
                "render_extract",
            ]
        );
    }
}

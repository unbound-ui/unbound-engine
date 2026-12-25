//! 四阶段固定步长主循环（`Init -> FixedUpdate -> Update -> RenderExtract`）与极简插件外壳。

use std::collections::BTreeMap;

use crate::dirty::DirtySet;
use crate::ecs::World;
use crate::events::{EventOverflowPolicy, EventRegistry};
use crate::hash::Blake3Hasher;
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

impl Stage {
    /// 按严格执行顺序排列的全部四个调度阶段。
    pub const ALL: [Self; 4] = [
        Self::Init,
        Self::FixedUpdate,
        Self::Update,
        Self::RenderExtract,
    ];

    /// 返回阶段稳定英文标识名（用于调度诊断与哈希计算）。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Init => "Init",
            Self::FixedUpdate => "FixedUpdate",
            Self::Update => "Update",
            Self::RenderExtract => "RenderExtract",
        }
    }
}

/// 调度图中单个已注册系统的只读元数据描述符。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemDescriptor {
    /// 所属调度阶段。
    pub stage: Stage,
    /// 显式排序优先级（升序执行）。
    pub order: i32,
    /// 全局注册顺序号（同优先级时按升序确定性打破平局）。
    pub sequence: usize,
    /// 系统名称。
    pub name: &'static str,
}

/// 同一调度阶段内的重复系统名诊断记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateSystemDiagnostic {
    /// 出现重复命名的调度阶段。
    pub stage: Stage,
    /// 重复的系统名称。
    pub name: &'static str,
    /// 该名称在当前阶段中出现的总次数（`>= 2`）。
    pub count: usize,
}

/// `EngineApp` 调度图的只读确定性诊断快照（零 `HashMap`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleDiagnostics {
    /// 全部阶段已注册系统总数。
    pub total_systems: usize,
    /// 当前未注册任何系统的空阶段列表（按 [`Stage::ALL`] 升序）。
    pub empty_stages: Vec<Stage>,
    /// 同一阶段内存在重复名称的系统诊断明细（按 `(stage, name)` 升序）。
    pub duplicate_names_in_stage: Vec<DuplicateSystemDiagnostic>,
    /// 各阶段按实际确定性执行顺序排列的系统描述符表。
    pub systems_by_stage: BTreeMap<Stage, Vec<SystemDescriptor>>,
}

impl ScheduleDiagnostics {
    /// 是否检测到同阶段重复系统名。
    #[must_use]
    pub fn has_duplicates(&self) -> bool {
        !self.duplicate_names_in_stage.is_empty()
    }

    /// 判断指定阶段当前是否为空阶段。
    #[must_use]
    pub fn is_stage_empty(&self, stage: Stage) -> bool {
        self.empty_stages.contains(&stage)
    }

    /// 返回指定阶段按确定性执行顺序排列的系统名称列表。
    #[must_use]
    pub fn stage_system_names(&self, stage: Stage) -> Vec<&'static str> {
        self.systems_by_stage
            .get(&stage)
            .map(|list| list.iter().map(|desc| desc.name).collect())
            .unwrap_or_default()
    }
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

/// RAII 阶段回写守卫：即使系统在执行期间发生 panic（例如 mid-PIE panic），
/// 也能在栈展开时将已取出的阶段系统列表原样归还至调度表，避免系统丢失。
struct StageRestoreGuard<'a> {
    stages: &'a mut BTreeMap<Stage, Vec<RegisteredSystem>>,
    stage: Stage,
    systems: Option<Vec<RegisteredSystem>>,
}

impl Drop for StageRestoreGuard<'_> {
    fn drop(&mut self) {
        if let Some(systems) = self.systems.take() {
            self.stages.insert(self.stage, systems);
        }
    }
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

    /// 统一复位应用外壳中的瞬态事件总线（含遥测）、脏实体集合与 ECS 查询缓存/生命周期日志（供 PIE 退出回滚调用）。
    pub fn reset_pie_transient_state(&mut self) {
        self.events.reset_all_pie();
        self.dirty.clear_all();
        self.world.reset_pie_transient_state();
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

    /// 返回指定阶段当前已注册的系统数量。
    #[must_use]
    pub fn stage_system_count(&self, stage: Stage) -> usize {
        self.stages.get(&stage).map_or(0, Vec::len)
    }

    /// 返回全部四个阶段已注册的系统总数。
    #[must_use]
    pub fn total_system_count(&self) -> usize {
        self.stages.values().map(Vec::len).sum()
    }

    /// 返回指定阶段按确定性执行顺序排列的系统名称列表。
    #[must_use]
    pub fn stage_system_names(&self, stage: Stage) -> Vec<&'static str> {
        self.stages
            .get(&stage)
            .map(|list| list.iter().map(|entry| entry.system.name()).collect())
            .unwrap_or_default()
    }

    /// 生成当前四阶段调度图的完整确定性诊断快照（含空阶段、执行顺序与同阶段重复命名统计）。
    #[must_use]
    pub fn schedule_diagnostics(&self) -> ScheduleDiagnostics {
        let mut total_systems = 0_usize;
        let mut empty_stages = Vec::new();
        let mut duplicate_names_in_stage = Vec::new();
        let mut systems_by_stage = BTreeMap::new();

        for stage in Stage::ALL {
            let entries = self.stages.get(&stage).map(Vec::as_slice).unwrap_or(&[]);
            if entries.is_empty() {
                empty_stages.push(stage);
                systems_by_stage.insert(stage, Vec::new());
                continue;
            }

            total_systems = total_systems.saturating_add(entries.len());
            let mut name_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
            let mut descriptors = Vec::with_capacity(entries.len());

            for entry in entries {
                let name = entry.system.name();
                *name_counts.entry(name).or_insert(0) += 1;
                descriptors.push(SystemDescriptor {
                    stage,
                    order: entry.order,
                    sequence: entry.sequence,
                    name,
                });
            }

            for (name, count) in name_counts {
                if count >= 2 {
                    duplicate_names_in_stage.push(DuplicateSystemDiagnostic { stage, name, count });
                }
            }

            systems_by_stage.insert(stage, descriptors);
        }

        ScheduleDiagnostics {
            total_systems,
            empty_stages,
            duplicate_names_in_stage,
            systems_by_stage,
        }
    }

    /// 计算当前四阶段调度拓扑与确定性排序的 `BLAKE3` 指纹（供双跑调度一致性回归校验）。
    #[must_use]
    pub fn schedule_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        for stage in Stage::ALL {
            hasher.write_str(stage.as_str());
            let entries = self.stages.get(&stage).map(Vec::as_slice).unwrap_or(&[]);
            hasher.write_u64(entries.len() as u64);
            for entry in entries {
                hasher.write_i32(entry.order);
                hasher.write_u64(entry.sequence as u64);
                hasher.write_str(entry.system.name());
            }
        }
        hasher.finalize()
    }

    /// 判断 `Init` 阶段是否已执行完毕。
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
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

        let tick_before = self.clock.step_count();
        let substep = self.clock.advance_substeps(delta_seconds);
        let fixed_steps = substep.steps;
        let alpha = substep.alpha;
        let clamped_unscaled = substep.unscaled_dt;
        let scaled_dt = substep.scaled_dt;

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
        let Some(systems) = self.stages.remove(&stage) else {
            return;
        };
        let mut guard = StageRestoreGuard {
            stages: &mut self.stages,
            stage,
            systems: Some(systems),
        };
        if let Some(entries) = guard.systems.as_mut() {
            for entry in entries {
                let mut ctx = SystemContext {
                    world: &mut self.world,
                    resources: &mut self.resources,
                    events: &mut self.events,
                    dirty: &mut self.dirty,
                    time,
                };
                entry.system.run(&mut ctx);
            }
        }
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
    use std::panic::{AssertUnwindSafe, catch_unwind};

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

    #[test]
    fn schedule_diagnostics_reports_empty_stages_duplicates_and_extreme_order_ties() {
        let mut app = EngineApp::new();
        app.insert_resource(StageTrace::default())
            .add_system_with_order(Stage::FixedUpdate, i32::MAX, "tail", |ctx| {
                ctx.resources
                    .get_mut::<StageTrace>()
                    .expect("trace")
                    .0
                    .push("tail");
            })
            .add_system_with_order(Stage::FixedUpdate, 0, "dup", |ctx| {
                ctx.resources
                    .get_mut::<StageTrace>()
                    .expect("trace")
                    .0
                    .push("dup_1");
            })
            .add_system_with_order(Stage::FixedUpdate, 0, "dup", |ctx| {
                ctx.resources
                    .get_mut::<StageTrace>()
                    .expect("trace")
                    .0
                    .push("dup_2");
            })
            .add_system_with_order(Stage::FixedUpdate, i32::MIN, "head", |ctx| {
                ctx.resources
                    .get_mut::<StageTrace>()
                    .expect("trace")
                    .0
                    .push("head");
            });

        let diag = app.schedule_diagnostics();
        assert_eq!(diag.total_systems, 4);
        assert_eq!(
            diag.empty_stages,
            vec![Stage::Init, Stage::Update, Stage::RenderExtract]
        );
        assert!(diag.is_stage_empty(Stage::Init));
        assert!(!diag.is_stage_empty(Stage::FixedUpdate));
        assert!(diag.has_duplicates());
        assert_eq!(diag.duplicate_names_in_stage.len(), 1);
        assert_eq!(diag.duplicate_names_in_stage[0].stage, Stage::FixedUpdate);
        assert_eq!(diag.duplicate_names_in_stage[0].name, "dup");
        assert_eq!(diag.duplicate_names_in_stage[0].count, 2);
        assert_eq!(
            diag.stage_system_names(Stage::FixedUpdate),
            vec!["head", "dup", "dup", "tail"]
        );

        app.step_fixed_ticks(1);
        let trace = &app.resources().get::<StageTrace>().expect("trace").0;
        assert_eq!(trace.as_slice(), &["head", "dup_1", "dup_2", "tail"]);
    }

    #[test]
    fn mid_stage_panic_preserves_registered_systems_via_restore_guard() {
        let mut app = EngineApp::new();
        app.insert_resource(0_u32)
            .add_system_with_order(Stage::FixedUpdate, -1, "inc_and_maybe_panic", |ctx| {
                let counter = ctx.resources.get_mut::<u32>().expect("counter");
                *counter += 1;
                if *counter == 1 {
                    panic!("simulated mid-stage panic");
                }
            })
            .add_system_with_order(Stage::FixedUpdate, 1, "post_system", |ctx| {
                let counter = ctx.resources.get_mut::<u32>().expect("counter");
                *counter += 10;
            });

        let res = catch_unwind(AssertUnwindSafe(|| {
            app.step_fixed_ticks(1);
        }));
        assert!(res.is_err());
        assert_eq!(app.stage_system_count(Stage::FixedUpdate), 2);
        assert_eq!(
            app.stage_system_names(Stage::FixedUpdate),
            vec!["inc_and_maybe_panic", "post_system"]
        );

        // 下一次调度应完整恢复执行两个系统。
        app.step_fixed_ticks(1);
        assert_eq!(*app.resources().get::<u32>().expect("counter"), 12);
    }
}

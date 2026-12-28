use std::collections::{BTreeMap, BTreeSet};

use crate::dirty::DirtySet;
use crate::ecs::World;
use crate::events::{EventOverflowPolicy, EventRegistry};
use crate::hash::Blake3Hasher;
use crate::resources::Resources;
use crate::schedule_dag::{ScheduleDag, ScheduleDagError, SchedulePlan, ScheduleTieBreak};
use crate::time::{FixedTimestepClock, TimeContext};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stage {
    Init,
    FixedUpdate,
    Update,
    RenderExtract,
}

impl Stage {
    pub const COUNT: usize = 4;

    pub const ALL: [Self; Self::COUNT] = [
        Self::Init,
        Self::FixedUpdate,
        Self::Update,
        Self::RenderExtract,
    ];

    #[inline]
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Init => 0,
            Self::FixedUpdate => 1,
            Self::Update => 2,
            Self::RenderExtract => 3,
        }
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemDescriptor {
    pub stage: Stage,
    pub order: i32,
    pub sequence: usize,
    pub name: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateSystemDiagnostic {
    pub stage: Stage,
    pub name: &'static str,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleDiagnostics {
    pub total_systems: usize,
    pub empty_stages: Vec<Stage>,
    pub duplicate_names_in_stage: Vec<DuplicateSystemDiagnostic>,
    pub systems_by_stage: BTreeMap<Stage, Vec<SystemDescriptor>>,
}

impl ScheduleDiagnostics {
    #[must_use]
    pub fn has_duplicates(&self) -> bool {
        !self.duplicate_names_in_stage.is_empty()
    }

    #[must_use]
    pub fn is_stage_empty(&self, stage: Stage) -> bool {
        self.empty_stages.contains(&stage)
    }

    #[must_use]
    pub fn stage_system_names(&self, stage: Stage) -> Vec<&'static str> {
        self.systems_by_stage
            .get(&stage)
            .map(|list| list.iter().map(|desc| desc.name).collect())
            .unwrap_or_default()
    }
}

pub struct SystemContext<'a> {
    pub world: &'a mut World,
    pub resources: &'a mut Resources,
    pub events: &'a mut EventRegistry,
    pub dirty: &'a mut DirtySet,
    pub time: TimeContext,
}

pub trait System: Send + Sync {
    fn name(&self) -> &'static str;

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

struct StageRestoreGuard<'a> {
    slot: &'a mut Vec<RegisteredSystem>,
    systems: Vec<RegisteredSystem>,
}

impl Drop for StageRestoreGuard<'_> {
    fn drop(&mut self) {
        *self.slot = std::mem::take(&mut self.systems);
    }
}

pub trait Plugin {
    fn name(&self) -> &'static str;

    fn build(&self, app: &mut EngineApp);
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FrameReport {
    pub fixed_steps: u32,
    pub alpha: f32,
    pub tick: u64,
    pub frame_count: u64,
}

pub struct EngineApp {
    world: World,
    resources: Resources,
    events: EventRegistry,
    dirty: DirtySet,
    clock: FixedTimestepClock,
    stages: [Vec<RegisteredSystem>; Stage::COUNT],
    stage_dependencies: [BTreeSet<(&'static str, &'static str)>; Stage::COUNT],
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
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(FixedTimestepClock::default())
    }

    #[must_use]
    pub fn with_clock(clock: FixedTimestepClock) -> Self {
        Self {
            world: World::new(),
            resources: Resources::new(),
            events: EventRegistry::new(),
            dirty: DirtySet::new(),
            clock,
            stages: std::array::from_fn(|_| Vec::new()),
            stage_dependencies: std::array::from_fn(|_| BTreeSet::new()),
            next_sequence: 0,
            initialized: false,
            frame_count: 0,
        }
    }

    pub fn add_plugin(&mut self, plugin: impl Plugin) -> &mut Self {
        plugin.build(self);
        self
    }

    pub fn insert_resource<T: Send + Sync + 'static>(&mut self, resource: T) -> &mut Self {
        let _ = self.resources.insert(resource);
        self
    }

    pub fn register_event<T: Send + Sync + 'static>(&mut self) -> &mut Self {
        self.events.register::<T>();
        self
    }

    pub fn register_event_with_policy<T: Send + Sync + 'static>(
        &mut self,
        max_capacity: Option<usize>,
        policy: EventOverflowPolicy,
    ) -> &mut Self {
        self.events.register_with_policy::<T>(max_capacity, policy);
        self
    }

    pub fn reset_pie_transient_state(&mut self) {
        self.events.reset_all_pie();
        self.dirty.clear_all();
        self.world.reset_pie_transient_state();
    }

    pub fn add_system<F>(&mut self, stage: Stage, name: &'static str, func: F) -> &mut Self
    where
        F: FnMut(&mut SystemContext<'_>) + Send + Sync + 'static,
    {
        self.add_system_with_order(stage, 0, name, func)
    }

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

    pub fn add_boxed_system(
        &mut self,
        stage: Stage,
        order: i32,
        system: Box<dyn System>,
    ) -> &mut Self {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        let list = &mut self.stages[stage.index()];
        list.push(RegisteredSystem {
            order,
            sequence,
            system,
        });
        list.sort_by_key(|item| (item.order, item.sequence));
        self
    }

    pub fn add_system_dependency(
        &mut self,
        stage: Stage,
        before: &'static str,
        after: &'static str,
    ) -> &mut Self {
        self.stage_dependencies[stage.index()].insert((before, after));
        self
    }

    pub fn stage_schedule_dag(&self, stage: Stage) -> Result<ScheduleDag, ScheduleDagError> {
        let mut dag = ScheduleDag::new();
        for entry in &self.stages[stage.index()] {
            dag.add_system_with_order(entry.system.name(), entry.order)?;
        }
        for &(before, after) in &self.stage_dependencies[stage.index()] {
            let _ = dag.add_dependency(before, after);
        }
        Ok(dag)
    }

    pub fn compile_stage_schedule(
        &self,
        stage: Stage,
        tie_break: ScheduleTieBreak,
    ) -> Result<SchedulePlan, ScheduleDagError> {
        let dag = self.stage_schedule_dag(stage)?;
        dag.compile_with_tie_break(tie_break)
    }

    pub fn apply_stage_schedule_dag(
        &mut self,
        stage: Stage,
        tie_break: ScheduleTieBreak,
    ) -> Result<SchedulePlan, ScheduleDagError> {
        let plan = self.compile_stage_schedule(stage, tie_break)?;
        let entries = std::mem::take(&mut self.stages[stage.index()]);
        let mut by_name: BTreeMap<&'static str, RegisteredSystem> = BTreeMap::new();
        for entry in entries {
            by_name.insert(entry.system.name(), entry);
        }
        let mut reordered = Vec::with_capacity(plan.ordered_systems.len());
        for name in &plan.ordered_systems {
            if let Some(entry) = by_name.remove(name.as_str()) {
                reordered.push(entry);
            }
        }
        self.stages[stage.index()] = reordered;
        Ok(plan)
    }

    pub fn apply_all_stage_schedules(
        &mut self,
        tie_break: ScheduleTieBreak,
    ) -> Result<BTreeMap<Stage, SchedulePlan>, ScheduleDagError> {
        let mut plans = BTreeMap::new();
        for stage in Stage::ALL {
            let plan = self.compile_stage_schedule(stage, tie_break)?;
            plans.insert(stage, plan);
        }
        for (stage, plan) in &plans {
            let entries = std::mem::take(&mut self.stages[stage.index()]);
            let mut by_name: BTreeMap<&'static str, RegisteredSystem> = BTreeMap::new();
            for entry in entries {
                by_name.insert(entry.system.name(), entry);
            }
            let mut reordered = Vec::with_capacity(plan.ordered_systems.len());
            for name in &plan.ordered_systems {
                if let Some(entry) = by_name.remove(name.as_str()) {
                    reordered.push(entry);
                }
            }
            self.stages[stage.index()] = reordered;
        }
        Ok(plans)
    }

    #[must_use]
    pub fn stage_system_count(&self, stage: Stage) -> usize {
        self.stages[stage.index()].len()
    }

    #[must_use]
    pub fn total_system_count(&self) -> usize {
        self.stages.iter().map(Vec::len).sum()
    }

    #[must_use]
    pub fn stage_system_names(&self, stage: Stage) -> Vec<&'static str> {
        self.stages[stage.index()]
            .iter()
            .map(|entry| entry.system.name())
            .collect()
    }

    #[must_use]
    pub fn schedule_diagnostics(&self) -> ScheduleDiagnostics {
        let mut total_systems = 0_usize;
        let mut empty_stages = Vec::new();
        let mut duplicate_names_in_stage = Vec::new();
        let mut systems_by_stage = BTreeMap::new();

        for stage in Stage::ALL {
            let entries = self.stages[stage.index()].as_slice();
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

    #[must_use]
    pub fn schedule_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        for stage in Stage::ALL {
            hasher.write_str(stage.as_str());
            let entries = self.stages[stage.index()].as_slice();
            hasher.write_u64(entries.len() as u64);
            for entry in entries {
                hasher.write_i32(entry.order);
                hasher.write_u64(entry.sequence as u64);
                hasher.write_str(entry.system.name());
            }
            let deps = &self.stage_dependencies[stage.index()];
            if !deps.is_empty() {
                hasher.write_u64(deps.len() as u64);
                for &(before, after) in deps {
                    hasher.write_str(before);
                    hasher.write_str(after);
                }
            }
        }
        hasher.finalize()
    }

    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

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
        let idx = stage.index();
        if self.stages[idx].is_empty() {
            return;
        }
        let systems = std::mem::take(&mut self.stages[idx]);
        let mut guard = StageRestoreGuard {
            slot: &mut self.stages[idx],
            systems,
        };
        for entry in &mut guard.systems {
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

    #[must_use]
    pub const fn world(&self) -> &World {
        &self.world
    }

    #[must_use]
    pub fn world_mut(&mut self) -> &mut World {
        &mut self.world
    }

    #[must_use]
    pub const fn resources(&self) -> &Resources {
        &self.resources
    }

    #[must_use]
    pub fn resources_mut(&mut self) -> &mut Resources {
        &mut self.resources
    }

    #[must_use]
    pub const fn events(&self) -> &EventRegistry {
        &self.events
    }

    #[must_use]
    pub fn events_mut(&mut self) -> &mut EventRegistry {
        &mut self.events
    }

    #[must_use]
    pub const fn dirty(&self) -> &DirtySet {
        &self.dirty
    }

    #[must_use]
    pub fn dirty_mut(&mut self) -> &mut DirtySet {
        &mut self.dirty
    }

    #[must_use]
    pub const fn clock(&self) -> &FixedTimestepClock {
        &self.clock
    }

    #[must_use]
    pub fn clock_mut(&mut self) -> &mut FixedTimestepClock {
        &mut self.clock
    }

    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.clock.step_count()
    }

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

        app.step_fixed_ticks(1);
        assert_eq!(*app.resources().get::<u32>().expect("counter"), 12);
    }

    #[test]
    fn stage_indices_cover_fixed_array_slots_deterministically() {
        assert_eq!(Stage::ALL.len(), Stage::COUNT);
        for (expected_idx, stage) in Stage::ALL.iter().enumerate() {
            assert_eq!(stage.index(), expected_idx);
        }
    }
}

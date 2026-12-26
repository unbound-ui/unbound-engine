use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use unbound_engine_core::timer::{CooldownId, TimerTrigger};
use unbound_engine_core::{
    BehaviorTreeBuilder, BehaviorTreeRunner, Blackboard, BlackboardKey, BtGuardContext,
    BtParallelPolicy, BtRepeatMode, BtStatus, BtTickContext, CooldownPool, DeterministicTimer,
    FsmEvent, FsmState, GameplayTag, ModifierId, ModifierOp, StatId, StatModifier, StatSet,
    StateMachine, TimerPool, TransitionOutcome,
};

struct ThreadCountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static THREAD_ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

#[inline]
fn record_alloc() {
    let _ = COUNTING_ENABLED.try_with(|enabled| {
        if enabled.get() {
            let _ = THREAD_ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
        }
    });
}

unsafe impl GlobalAlloc for ThreadCountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc();
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc();
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc();
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: ThreadCountingAllocator = ThreadCountingAllocator;

fn measure_thread_allocations<F: FnOnce()>(f: F) -> usize {
    THREAD_ALLOCATIONS.with(|count| count.set(0));
    COUNTING_ENABLED.with(|enabled| enabled.set(true));
    f();
    COUNTING_ENABLED.with(|enabled| enabled.set(false));
    THREAD_ALLOCATIONS.with(Cell::get)
}

#[test]
fn stat_set_tick_into_zero_alloc_and_bitwise_identical() {
    let attack = StatId::new("attack").expect("attack stat");
    let defense = StatId::new("defense").expect("defense stat");
    let speed = StatId::new("move_speed").expect("speed stat");

    let build_stats = || {
        let mut stats = StatSet::new();
        stats.set_base(attack.clone(), 100.0).expect("base attack");
        stats.set_base(defense.clone(), 50.0).expect("base defense");
        stats.set_base(speed.clone(), 6.5).expect("base speed");

        let id1 = stats.allocate_modifier_id();
        stats
            .add_modifier(
                StatModifier::permanent(id1, attack.clone(), ModifierOp::Additive, 15.0)
                    .expect("perm add"),
            )
            .expect("add");
        let id2 = stats.allocate_modifier_id();
        stats
            .add_modifier(
                StatModifier::timed(id2, attack.clone(), ModifierOp::Multiplicative, 1.25, 0.5)
                    .expect("timed mul"),
            )
            .expect("add");
        let id3 = stats.allocate_modifier_id();
        stats
            .add_modifier(
                StatModifier::timed(id3, attack.clone(), ModifierOp::Override, 250.0, 0.25)
                    .expect("timed ov low")
                    .with_priority(1),
            )
            .expect("add");
        let id4 = stats.allocate_modifier_id();
        stats
            .add_modifier(
                StatModifier::timed(id4, attack.clone(), ModifierOp::Override, 400.0, 0.25)
                    .expect("timed ov high")
                    .with_priority(5),
            )
            .expect("add");
        let id5 = stats.allocate_modifier_id();
        stats
            .add_modifier(
                StatModifier::timed(id5, defense.clone(), ModifierOp::Additive, 30.0, 0.75)
                    .expect("timed def"),
            )
            .expect("add");
        let id6 = stats.allocate_modifier_id();
        stats
            .add_modifier(
                StatModifier::timed(id6, speed.clone(), ModifierOp::Multiplicative, 1.5, 0.5)
                    .expect("timed speed"),
            )
            .expect("add");
        stats
    };

    let mut stats_legacy = build_stats();
    let mut stats_fast = build_stats();
    let mut expired_buf: Vec<ModifierId> = Vec::with_capacity(16);

    let steps = [0.1, 0.15, 0.1, 0.15, 0.1, 0.15, 0.1, 0.2];
    for &dt in &steps {
        let legacy_expired = stats_legacy.tick(dt).expect("legacy tick");
        let allocs = measure_thread_allocations(|| {
            stats_fast
                .tick_into(dt, &mut expired_buf)
                .expect("fast tick_into");
        });
        assert_eq!(
            allocs, 0,
            "StatSet::tick_into allocated {allocs} times on dt={dt}"
        );
        assert_eq!(expired_buf, legacy_expired);
        assert_eq!(stats_fast, stats_legacy);
        assert_eq!(stats_fast.state_hash(), stats_legacy.state_hash());
        for stat in [&attack, &defense, &speed] {
            assert_eq!(
                stats_fast.get_value(stat).map(f64::to_bits),
                stats_legacy.get_value(stat).map(f64::to_bits),
            );
        }
    }
}

#[test]
fn timer_pool_and_cooldown_pool_tick_into_zero_alloc_and_bitwise_identical() {
    let build_timers = || {
        let mut pool = TimerPool::new();
        let _ = pool.schedule_once(0.3, "boss_spawn").expect("once");
        let _ = pool.schedule_repeating(0.2, "dot_pulse").expect("rep 1");
        let _ = pool.schedule_repeating(0.5, "regen_tick").expect("rep 2");
        pool
    };

    let mut pool_legacy = build_timers();
    let mut pool_fast = build_timers();
    let mut trigger_buf: Vec<TimerTrigger> = Vec::with_capacity(16);

    for _ in 0..20 {
        let dt = 0.1;
        let legacy_events = pool_legacy.tick(dt).expect("legacy timer tick");
        let allocs = measure_thread_allocations(|| {
            pool_fast
                .tick_into(dt, &mut trigger_buf)
                .expect("fast timer tick_into");
            for trigger in &trigger_buf {
                let tag = pool_fast.get(trigger.id).map(DeterministicTimer::tag);
                assert!(tag.is_some());
            }
        });
        assert_eq!(
            allocs, 0,
            "TimerPool::tick_into allocated {allocs} times in steady state"
        );
        assert_eq!(trigger_buf.len(), legacy_events.len());
        for (fast_trig, legacy_ev) in trigger_buf.iter().zip(legacy_events.iter()) {
            assert_eq!(fast_trig.id, legacy_ev.id);
            assert_eq!(fast_trig.mode, legacy_ev.mode);
            assert_eq!(fast_trig.trigger_count, legacy_ev.trigger_count);
            assert_eq!(fast_trig.total_triggers, legacy_ev.total_triggers);
            assert_eq!(fast_trig.completed, legacy_ev.completed);
            assert_eq!(
                pool_fast.get(fast_trig.id).map(DeterministicTimer::tag),
                Some(legacy_ev.tag.as_str())
            );
        }
        assert_eq!(pool_fast, pool_legacy);
        assert_eq!(pool_fast.state_hash(), pool_legacy.state_hash());
    }

    let build_cooldowns = || {
        let mut cds = CooldownPool::new();
        cds.register("dash", 0.3).expect("dash");
        cds.register("fireball", 0.5).expect("fireball");
        cds.register("parry", 0.2).expect("parry");
        cds.register("blink", 0.7).expect("blink");
        assert!(cds.try_use("dash").expect("use dash"));
        assert!(cds.try_use("fireball").expect("use fireball"));
        assert!(cds.try_use("parry").expect("use parry"));
        assert!(cds.try_use("blink").expect("use blink"));
        cds
    };

    let mut cd_legacy = build_cooldowns();
    let mut cd_fast = build_cooldowns();
    let mut cd_with = build_cooldowns();
    let mut ready_buf: Vec<CooldownId> = Vec::with_capacity(16);

    for _ in 0..10 {
        let dt = 0.1;
        let legacy_ready = cd_legacy.tick(dt).expect("legacy cd tick");
        let allocs_into = measure_thread_allocations(|| {
            cd_fast
                .tick_into(dt, &mut ready_buf)
                .expect("fast cd tick_into");
            for &id in &ready_buf {
                assert!(cd_fast.key(id).is_some());
            }
        });
        assert_eq!(
            allocs_into, 0,
            "CooldownPool::tick_into allocated {allocs_into} times"
        );
        assert_eq!(ready_buf.len(), legacy_ready.len());
        for (&id, legacy_key) in ready_buf.iter().zip(legacy_ready.iter()) {
            assert_eq!(cd_fast.key(id), Some(legacy_key.as_str()));
        }

        let mut with_count = 0_usize;
        let allocs_with = measure_thread_allocations(|| {
            with_count = cd_with
                .tick_with(dt, |key| {
                    assert!(!key.is_empty());
                })
                .expect("cd tick_with");
        });
        assert_eq!(
            allocs_with, 0,
            "CooldownPool::tick_with allocated {allocs_with} times"
        );
        assert_eq!(with_count, legacy_ready.len());
        assert_eq!(cd_fast, cd_legacy);
        assert_eq!(cd_with, cd_legacy);
        assert_eq!(cd_fast.state_hash(), cd_legacy.state_hash());
        assert_eq!(cd_with.state_hash(), cd_legacy.state_hash());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CombatState {
    Idle,
    Windup,
    Active,
    Recover,
}

impl FsmState for CombatState {
    fn state_code(self) -> u64 {
        match self {
            Self::Idle => 1,
            Self::Windup => 2,
            Self::Active => 3,
            Self::Recover => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CombatEvent {
    Attack,
    Strike,
    Finish,
    Reset,
}

impl FsmEvent for CombatEvent {
    fn event_code(self) -> u64 {
        match self {
            Self::Attack => 10,
            Self::Strike => 11,
            Self::Finish => 12,
            Self::Reset => 13,
        }
    }
}

#[derive(Default)]
struct CombatCtx {
    stamina: u32,
    enter_hits: u32,
    exit_hits: u32,
    transition_hits: u32,
}

fn guard_has_stamina(_s: CombatState, _e: CombatEvent, ctx: &CombatCtx) -> bool {
    ctx.stamina >= 10
}

fn on_enter_hook(_s: CombatState, ctx: &mut CombatCtx) {
    ctx.enter_hits += 1;
}

fn on_exit_hook(_s: CombatState, ctx: &mut CombatCtx) {
    ctx.exit_hits += 1;
}

fn on_tx_hook(_from: CombatState, _e: CombatEvent, _to: CombatState, ctx: &mut CombatCtx) {
    ctx.transition_hits += 1;
}

#[test]
fn fsm_steady_state_tick_and_trigger_zero_alloc() {
    let build_fsm = || {
        let mut fsm = StateMachine::<CombatState, CombatEvent, CombatCtx>::new(CombatState::Idle)
            .with_trace_capacity(8);
        fsm.add_transition_with_hooks(
            CombatState::Idle,
            CombatEvent::Attack,
            CombatState::Windup,
            Some(guard_has_stamina),
            Some(on_tx_hook),
        )
        .expect("idle->windup");
        fsm.add_transition(CombatState::Windup, CombatEvent::Strike, CombatState::Active)
            .expect("windup->active");
        fsm.add_transition(
            CombatState::Active,
            CombatEvent::Finish,
            CombatState::Recover,
        )
        .expect("active->recover");
        fsm.add_transition(CombatState::Recover, CombatEvent::Reset, CombatState::Idle)
            .expect("recover->idle");
        fsm.on_enter(CombatState::Active, on_enter_hook)
            .on_exit(CombatState::Active, on_exit_hook);
        fsm
    };

    let mut fsm_ref = build_fsm();
    let mut fsm_fast = build_fsm();
    fsm_fast.reserve_trace();

    let mut ctx_ref = CombatCtx {
        stamina: 100,
        ..CombatCtx::default()
    };
    let mut ctx_fast = CombatCtx {
        stamina: 100,
        ..CombatCtx::default()
    };

    let cycle = [
        CombatEvent::Attack,
        CombatEvent::Strike,
        CombatEvent::Finish,
        CombatEvent::Reset,
    ];

    let allocs = measure_thread_allocations(|| {
        for round in 0..16 {
            for &ev in &cycle {
                fsm_fast.tick(1.0 / 60.0).expect("fsm tick");
                let out = fsm_fast.trigger(ev, &mut ctx_fast);
                assert!(matches!(out, TransitionOutcome::Transitioned(_)));
            }
            if round % 4 == 0 {
                let _ = fsm_fast.trigger(CombatEvent::Finish, &mut ctx_fast);
            }
        }
    });
    assert_eq!(
        allocs, 0,
        "StateMachine steady-state tick/trigger allocated {allocs} times"
    );

    for round in 0..16 {
        for &ev in &cycle {
            fsm_ref.tick(1.0 / 60.0).expect("fsm_ref tick");
            let _ = fsm_ref.trigger(ev, &mut ctx_ref);
        }
        if round % 4 == 0 {
            let _ = fsm_ref.trigger(CombatEvent::Finish, &mut ctx_ref);
        }
    }

    assert_eq!(fsm_fast.state_hash(), fsm_ref.state_hash());
    assert_eq!(fsm_fast.trace().len(), 8);
    assert_eq!(fsm_fast.trace(), fsm_ref.trace());
    assert_eq!(ctx_fast.enter_hits, ctx_ref.enter_hits);
    assert_eq!(ctx_fast.exit_hits, ctx_ref.exit_hits);
    assert_eq!(ctx_fast.transition_hits, ctx_ref.transition_hits);
}

struct BtKeys {
    progress: BlackboardKey<u64>,
    threat: BlackboardKey<f64>,
    alert: BlackboardKey<bool>,
    label: BlackboardKey<String>,
    tag: BlackboardKey<GameplayTag>,
    action_ticks: u64,
    guard_open: bool,
}

impl BtKeys {
    fn new() -> Self {
        Self {
            progress: BlackboardKey::new("ai.progress").expect("progress key"),
            threat: BlackboardKey::new("ai.threat").expect("threat key"),
            alert: BlackboardKey::new("ai.alert").expect("alert key"),
            label: BlackboardKey::new("ai.label").expect("label key"),
            tag: BlackboardKey::new("ai.tag").expect("tag key"),
            action_ticks: 0,
            guard_open: true,
        }
    }
}

fn bt_guard_open(ctx: &BtGuardContext<'_, BtKeys>) -> bool {
    let alert = ctx
        .blackboard
        .get(&ctx.user.alert)
        .expect("read alert")
        .unwrap_or(false);
    let has_tag = ctx
        .blackboard
        .get_tag(&ctx.user.tag)
        .expect("read tag")
        .is_some();
    ctx.user.guard_open && alert && has_tag
}

fn bt_act_channel(ctx: &mut BtTickContext<'_, BtKeys>) -> BtStatus {
    let progress = ctx
        .blackboard
        .get(&ctx.user.progress)
        .expect("read progress")
        .unwrap_or(0)
        + 1;
    ctx.blackboard
        .set(&ctx.user.progress, progress)
        .expect("write progress");
    let threat = ctx
        .blackboard
        .get(&ctx.user.threat)
        .expect("read threat")
        .unwrap_or(0.0)
        + ctx.dt;
    ctx.blackboard
        .set(&ctx.user.threat, threat)
        .expect("write threat");
    let label = if progress.is_multiple_of(2) {
        "patrol"
    } else {
        "engage"
    };
    ctx.blackboard
        .set_text(&ctx.user.label, label)
        .expect("write label");
    let current_label = ctx.blackboard.get_text(&ctx.user.label).expect("read label");
    assert_eq!(current_label, Some(label));
    ctx.user.action_ticks += 1;

    if progress >= 3 {
        ctx.blackboard
            .set(&ctx.user.progress, 0)
            .expect("reset progress");
        BtStatus::Success
    } else {
        BtStatus::Running
    }
}

fn bt_act_pulse(ctx: &mut BtTickContext<'_, BtKeys>) -> BtStatus {
    ctx.user.action_ticks += 1;
    BtStatus::Success
}

#[test]
fn behavior_tree_and_blackboard_steady_state_zero_alloc() {
    let build_runner = || {
        let mut b = BehaviorTreeBuilder::<BtKeys>::new();
        let channel = b.action("channel", bt_act_channel);
        let guarded = b.guard("guarded_channel", channel, bt_guard_open, true);
        let pulse = b.action("pulse", bt_act_pulse);
        let cd_pulse = b.cooldown("cd_pulse", pulse, 0.25, false);
        let par = b.parallel("par", vec![guarded, cd_pulse], BtParallelPolicy::RequireOne);
        let rep = b.repeater(
            "rep",
            par,
            BtRepeatMode::Count {
                max_iterations: 2,
                stop_on_failure: false,
            },
        );
        let tree = b.build(rep).expect("bt build");

        let keys = BtKeys::new();
        let mut bb = Blackboard::new();
        bb.set(&keys.progress, 0).expect("init progress");
        bb.set(&keys.threat, 0.0).expect("init threat");
        bb.set(&keys.alert, true).expect("init alert");
        bb.set(&keys.label, String::from("initialized_buffer"))
            .expect("init label");
        bb.set(
            &keys.tag,
            GameplayTag::new("ai.combat.ready").expect("valid tag"),
        )
        .expect("init tag");
        (BehaviorTreeRunner::new(tree, bb), keys)
    };

    let (mut runner_a, mut ctx_a) = build_runner();
    let (mut runner_b, mut ctx_b) = build_runner();

    let allocs = measure_thread_allocations(|| {
        for _ in 0..60 {
            let status = runner_a.tick(1.0 / 60.0, &mut ctx_a).expect("bt tick");
            assert!(matches!(
                status,
                BtStatus::Running | BtStatus::Success | BtStatus::Failure
            ));
        }
    });
    assert_eq!(
        allocs, 0,
        "BehaviorTreeRunner + Blackboard steady-state tick allocated {allocs} times"
    );

    for _ in 0..60 {
        let _ = runner_b.tick(1.0 / 60.0, &mut ctx_b).expect("bt tick b");
    }

    assert_eq!(runner_a.state_hash(), runner_b.state_hash());
    assert_eq!(ctx_a.action_ticks, ctx_b.action_ticks);
}
